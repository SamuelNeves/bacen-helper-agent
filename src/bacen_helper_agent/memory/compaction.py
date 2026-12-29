"""Citation-preserving compaction guard and Gemini 4 implicit-only cache prefix builder (SPEC-03 CTX-*)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from bacen_helper_agent.memory.profile_repository import contains_pii_or_secret
from bacen_helper_agent.memory.state_keys import (
    SESSION_ACTIVE_GCP_SERVICES,
    SESSION_ACTIVE_LANGUAGE,
    SESSION_CURRENT_TOPIC,
    SESSION_ROLLING_SUMMARY,
)
from bacen_helper_agent.schemas import CitedNormativoRef, RollingSummary, VigenciaStatus

GEMINI_4_IMPLICIT_CACHE_MIN_TOKENS: Final[int] = 4096
EXPLICIT_CACHE_DEFAULT_TTL_SECONDS: Final[int] = 1800

# Strictly forbidden tenant, session, and turn markers inside shared static cache prefixes (CTX-005 / AC-CTX-03)
FORBIDDEN_STATIC_PREFIX_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("user_state_prefix", re.compile(r"\buser:[a-zA-Z0-9_]+", re.IGNORECASE)),
    ("temp_state_prefix", re.compile(r"\btemp:[a-zA-Z0-9_]+", re.IGNORECASE)),
    ("session_state_prefix", re.compile(r"\bsession:[a-zA-Z0-9_]+", re.IGNORECASE)),
    ("rolling_summary_key", re.compile(rf"\b{SESSION_ROLLING_SUMMARY}\b", re.IGNORECASE)),
    ("active_language_key", re.compile(rf"\b{SESSION_ACTIVE_LANGUAGE}\b", re.IGNORECASE)),
    ("current_topic_key", re.compile(rf"\b{SESSION_CURRENT_TOPIC}\b", re.IGNORECASE)),
    ("active_gcp_services_key", re.compile(rf"\b{SESSION_ACTIVE_GCP_SERVICES}\b", re.IGNORECASE)),
    ("tenant_identifier", re.compile(r"\b(?:tenant_id|composite_user_id|subject_hash)\b", re.IGNORECASE)),
    ("untrusted_notes_delimiter", re.compile(r"<untrusted_institution_notes>", re.IGNORECASE)),
)

MAX_ESTABLISHED_CITATIONS: Final[int] = 50
MAX_RECOMMENDED_CONTROLS: Final[int] = 50
MAX_USER_CONSTRAINTS: Final[int] = 20
MAX_OPEN_QUESTIONS: Final[int] = 10
MAX_NARRATIVE_CHARS: Final[int] = 2000
MAX_CAVEAT_CHARS: Final[int] = 300


def _citation_key(ref: CitedNormativoRef) -> tuple[str, str]:
    return (ref.norm_id.strip().upper(), ref.article_ref.strip().lower())


def _combine_caveats(existing_caveat: str, incoming_caveat: str) -> str:
    left = existing_caveat.strip()
    right = incoming_caveat.strip()
    if not left:
        return right[:MAX_CAVEAT_CHARS]
    if not right or right.lower() in left.lower():
        return left[:MAX_CAVEAT_CHARS]
    if left.lower() in right.lower():
        return right[:MAX_CAVEAT_CHARS]
    combined = f"{left}; {right}"
    return combined[:MAX_CAVEAT_CHARS]


def _merge_citation_pair(
    authoritative: CitedNormativoRef,
    incoming: CitedNormativoRef,
    *,
    incoming_is_authoritative: bool,
) -> CitedNormativoRef:
    """Merge two citations for the same (norm_id, article_ref) without losing revocation or caveats."""
    preserved_caveat = _combine_caveats(authoritative.caveat, incoming.caveat)
    preserved_url = authoritative.canonical_url.strip() or incoming.canonical_url.strip()
    preserved_live = authoritative.live_verified or incoming.live_verified

    if incoming_is_authoritative:
        if incoming.vigencia_status == VigenciaStatus.REVOGADA:
            vigencia = VigenciaStatus.REVOGADA
        elif authoritative.vigencia_status == VigenciaStatus.REVOGADA and not incoming.live_verified:
            vigencia = VigenciaStatus.REVOGADA
        elif incoming.live_verified or not authoritative.live_verified:
            vigencia = incoming.vigencia_status
        else:
            vigencia = authoritative.vigencia_status
    else:
        # Candidate LLM summarizer output MUST NEVER weaken authoritative vigencia_status or caveat.
        vigencia = authoritative.vigencia_status
        preserved_live = authoritative.live_verified

    return authoritative.model_copy(
        update={
            "vigencia_status": vigencia,
            "live_verified": preserved_live,
            "canonical_url": preserved_url[:300],
            "caveat": preserved_caveat,
        }
    )


def _dedupe_strings(sequences: Sequence[Sequence[str]], *, max_items: int) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for seq in sequences:
        for item in seq:
            cleaned = item.strip()
            if not cleaned:
                continue
            folded = cleaned.lower()
            if folded not in seen:
                seen.add(folded)
                merged.append(cleaned)
                if len(merged) >= max_items:
                    return merged
    return merged


def merge_rolling_summary(
    prior: RollingSummary,
    candidate: RollingSummary,
    turn_citations: list[CitedNormativoRef],
    entity_constraints: list[str],
) -> RollingSummary:
    """Deterministically preserve citations, revocation caveats, and constraints across compaction.

    Implements SPEC-03 CTX-004 / AC-CTX-22:
    - Every ``(norm_id, article_ref, vigencia_status, caveat)`` present in ``prior`` or
      ``turn_citations`` MUST survive in ``established_citations``.
    - LLM summarizer ``candidate`` output cannot drop citations, erase caveats, or flip a
      ``REVOGADA`` normativo back to active.
    - All ``prior.user_constraints`` and ``entity_constraints`` are carried forward deterministically.
    """
    merged_citations: dict[tuple[str, str], CitedNormativoRef] = {}

    # 1. Seed with prior authoritative citations
    for ref in prior.established_citations:
        key = _citation_key(ref)
        if key in merged_citations:
            merged_citations[key] = _merge_citation_pair(
                merged_citations[key],
                ref,
                incoming_is_authoritative=True,
            )
        else:
            merged_citations[key] = ref.model_copy(deep=True)

    # 2. Merge current turn grounded citations (authoritative)
    for ref in turn_citations:
        key = _citation_key(ref)
        if key in merged_citations:
            merged_citations[key] = _merge_citation_pair(
                merged_citations[key],
                ref,
                incoming_is_authoritative=True,
            )
        else:
            merged_citations[key] = ref.model_copy(deep=True)

    # 3. Fold in any additional candidate citations without weakening authoritative records
    for ref in candidate.established_citations:
        key = _citation_key(ref)
        if key in merged_citations:
            merged_citations[key] = _merge_citation_pair(
                merged_citations[key],
                ref,
                incoming_is_authoritative=False,
            )
        else:
            merged_citations[key] = ref.model_copy(deep=True)

    preserved_citations = list(merged_citations.values())[:MAX_ESTABLISHED_CITATIONS]

    merged_controls = _dedupe_strings(
        (prior.recommended_control_ids, candidate.recommended_control_ids),
        max_items=MAX_RECOMMENDED_CONTROLS,
    )
    merged_constraints = _dedupe_strings(
        (prior.user_constraints, entity_constraints, candidate.user_constraints),
        max_items=MAX_USER_CONSTRAINTS,
    )
    merged_open_questions = _dedupe_strings(
        (candidate.open_questions or prior.open_questions,),
        max_items=MAX_OPEN_QUESTIONS,
    )

    narrative = candidate.narrative_digest.strip() or prior.narrative_digest.strip()
    turns_compacted = max(prior.turns_compacted + 1, candidate.turns_compacted)

    return RollingSummary(
        turns_compacted=turns_compacted,
        established_citations=preserved_citations,
        recommended_control_ids=merged_controls,
        user_constraints=merged_constraints,
        open_questions=merged_open_questions,
        narrative_digest=narrative[:MAX_NARRATIVE_CHARS],
    )


def should_enable_explicit_context_cache(model_id: str) -> bool:
    """Return True ONLY for Gemini 3.x models; False for all Gemini 4 models (implicit-only).

    Implements SPEC-03 CTX-005:
    - ``gemini-4-*`` (``gemini-4-neon``, ``gemini-4-carbon``, ``gemini-4-hydrogen``) support
      implicit prefix caching ONLY (>= 4,096 tokens, 95% read discount). Explicit
      ``ContextCacheConfig`` MUST NOT be enabled for Gemini 4.
    - ``gemini-3.*`` (e.g., ``gemini-3.8-flash``) supports explicit ``ContextCacheConfig``.
    """
    normalized = model_id.strip().lower()
    if "/" in normalized:
        normalized = normalized.rsplit("/", maxsplit=1)[-1]

    if normalized.startswith("gemini-4"):
        return False
    return normalized.startswith("gemini-3.")


def _assert_tenant_free_static_segment(segment_name: str, text: str) -> None:
    for rule_name, pattern in FORBIDDEN_STATIC_PREFIX_PATTERNS:
        if pattern.search(text):
            raise ValueError(
                f"CTX-005 VIOLATION: Forbidden tenant/session/turn marker ({rule_name}) "
                f"detected in static cache prefix segment '{segment_name}'."
            )

    pii_match = contains_pii_or_secret(text, check_injection=False)
    if pii_match is not None:
        raise ValueError(
            f"CTX-005 VIOLATION: Sensitive PII/credential pattern ({pii_match}) "
            f"detected in static cache prefix segment '{segment_name}'."
        )


def build_static_cache_prefix(
    role_instruction: str,
    corpus_version: str,
    catalog_version: str,
    sorted_tool_names: list[str],
    catalog_digest: str = "",
) -> str:
    """Build a deterministic, tenant-free static prompt prefix for Gemini 4 implicit caching.

    Implements SPEC-03 CTX-005 / AC-CTX-03 / AC-CTX-24:
    - Embeds ``corpus_version`` and ``control_catalog_version`` so version bumps automatically
      roll the cache prefix fingerprint.
    - Deterministically sorts and deduplicates tool names.
    - Asserts zero ``user:``, ``temp:``, ``rolling_summary``, tenant IDs, or PII leakage.
    """
    clean_instruction = role_instruction.strip()
    clean_corpus = corpus_version.strip()
    clean_catalog = catalog_version.strip()
    clean_digest = catalog_digest.strip()

    if not clean_instruction:
        raise ValueError("role_instruction must be non-empty.")
    if not clean_corpus:
        raise ValueError("corpus_version must be non-empty.")
    if not clean_catalog:
        raise ValueError("catalog_version must be non-empty.")

    _assert_tenant_free_static_segment("corpus_version", clean_corpus)
    _assert_tenant_free_static_segment("catalog_version", clean_catalog)
    _assert_tenant_free_static_segment("role_instruction", clean_instruction)
    if clean_digest:
        _assert_tenant_free_static_segment("catalog_digest", clean_digest)

    canonical_tools: list[str] = []
    for tool_name in sorted({name.strip() for name in sorted_tool_names if name.strip()}):
        _assert_tenant_free_static_segment("sorted_tool_names", tool_name)
        canonical_tools.append(tool_name)

    sections = [
        "[STATIC_CACHE_PREFIX_HEADER]",
        f"corpus_version={clean_corpus}",
        f"control_catalog_version={clean_catalog}",
        f"tools={', '.join(canonical_tools)}",
        "[/STATIC_CACHE_PREFIX_HEADER]",
        "",
        "[ROLE_INSTRUCTION]",
        clean_instruction,
        "[/ROLE_INSTRUCTION]",
    ]
    if clean_digest:
        sections.extend(
            [
                "",
                "[CONTROL_CATALOG_DIGEST]",
                clean_digest,
                "[/CONTROL_CATALOG_DIGEST]",
            ]
        )

    return "\n".join(sections)


def estimate_token_count(text: str) -> int:
    """Conservative deterministic token estimator (4 UTF-8 chars ~= 1 token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def meets_implicit_cache_floor(prefix: str) -> bool:
    """Return True if static prefix meets or exceeds the 4,096-token Gemini 4 implicit cache floor."""
    return estimate_token_count(prefix) >= GEMINI_4_IMPLICIT_CACHE_MIN_TOKENS


__all__ = [
    "EXPLICIT_CACHE_DEFAULT_TTL_SECONDS",
    "FORBIDDEN_STATIC_PREFIX_PATTERNS",
    "GEMINI_4_IMPLICIT_CACHE_MIN_TOKENS",
    "build_static_cache_prefix",
    "estimate_token_count",
    "meets_implicit_cache_floor",
    "merge_rolling_summary",
    "should_enable_explicit_context_cache",
]
