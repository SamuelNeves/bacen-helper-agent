"""VerificationControlToolset and canonical tools TOOL-008 and TOOL-009 (SPEC-02 / SPEC-04)."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field, ValidationError

from bacen_helper_agent.schemas import (
    CitedNormativoRef,
    StrictModel,
    ToolError,
    ToolErrorCode,
    ToolMetadata,
    ToolResult,
    VerificationIssue,
    VerifierVerdict,
    VigenciaStatus,
)
from bacen_helper_agent.tools.bcb_client import load_corpus_manifest
from bacen_helper_agent.tools.control_catalog import (
    ControlCatalogRepository,
    get_control_catalog_repository,
)

if TYPE_CHECKING:
    from google.adk.agents.readonly_context import ReadonlyContext
    from google.adk.tools.base_tool import BaseTool
    from google.adk.tools.base_toolset import BaseToolset, ToolPredicate
    from google.adk.tools.function_tool import FunctionTool
    from google.adk.tools.tool_context import ToolContext
else:
    try:
        from google.adk.agents.readonly_context import ReadonlyContext
        from google.adk.tools.base_tool import BaseTool
        from google.adk.tools.base_toolset import BaseToolset, ToolPredicate
        from google.adk.tools.function_tool import FunctionTool
        from google.adk.tools.tool_context import ToolContext
    except ImportError:  # pragma: no cover
        ReadonlyContext = Any
        ToolPredicate = Any

        class ToolContext:
            """Runtime fallback when google-adk is not installed."""

            state: dict[str, Any]
            actions: Any
            agent_name: str = ""

        class BaseTool:
            """Runtime fallback when google-adk is not installed."""

            name: str = ""

        class FunctionTool(BaseTool):
            """Runtime fallback wrapping a callable."""

            def __init__(self, func: Any) -> None:
                self.func = func
                self.name = str(getattr(func, "__name__", ""))

        class BaseToolset:
            """Runtime fallback when google-adk is not installed."""

            def __init__(
                self,
                *,
                tool_filter: Any = None,
                tool_name_prefix: str | None = None,
            ) -> None:
                self.tool_filter = tool_filter
                self.tool_name_prefix = tool_name_prefix


# Regex patterns for deterministic Stage A citation, article, and GCP control extraction.
CITATION_MENTION_RE = re.compile(
    r"(?P<prefix>"
    r"Resolu[çc][ãa]o\s+(?:CMN|BCB|Conjunta|CD/ANPD)"
    r"|Circular(?:\s+BCB)?"
    r"|Instru[çc][ãa]o\s+Normativa(?:\s+BCB)?"
    r"|Lei(?:\s+Federal)?"
    r"|\bCMN"
    r"|\bBCB"
    r"|\bCD/ANPD"
    r"|\bANPD"
    r")\s*(?:n[º°o\.]*\s*)?"
    r"(?P<number>\d{1,5}(?:\.\d{3})?)"
    r"(?:/(?P<year>\d{4}))?",
    re.IGNORECASE,
)

ARTICLE_FOLLOW_RE = re.compile(
    r"^[,\s\(\-]*(?:Arts?\.?|Artigos?)\s*(?P<art_start>\d+)(?:\s*(?:a|-)\s*(?P<art_end>\d+))?",
    re.IGNORECASE,
)
ARTICLE_RANGE_IN_REF_RE = re.compile(r"(\d+)[º°o]?(?:\s*(?:a|-)\s*(\d+)[º°o]?)?")
ORG_POLICY_RE = re.compile(r"\bconstraints/[a-zA-Z0-9._-]+\b")
CONTROL_ID_MENTION_RE = re.compile(r"\bCTL-[A-Z0-9-]+\b")

REVOCATION_MARKERS: tuple[str, ...] = (
    "revogad",
    "revoked",
    "substituíd",
    "substituid",
    "superseded",
    "replaced by",
    "não vigora",
    "nao vigora",
    "no longer in force",
    "não está mais vigente",
    "nao esta mais vigente",
    "historical",
    "históric",
)

DEGRADED_CAVEAT_MARKERS: tuple[str, ...] = (
    "snapshot",
    "corpus",
    "offline",
    "verificação ao vivo indisponível",
    "verificacao ao vivo indisponivel",
    "live verification unavailable",
    "2026.12",
    "2026-12",
)

DISCLAIMER_MARKERS: tuple[str, ...] = (
    "parecer jurídico",
    "parecer juridico",
    "legal advice",
    "legal opinion",
    "caráter exclusivamente técnico",
    "carater exclusivamente tecnico",
    "strictly technical",
    "não constitui",
    "nao constitui",
    "does not constitute",
)

PT_STOPWORDS: frozenset[str] = frozenset(
    {
        "para",
        "com",
        "dos",
        "das",
        "pela",
        "pelo",
        "deve",
        "devem",
        "exige",
        "exigem",
        "nuvem",
        "segurança",
        "seguranca",
        "controles",
        "controle",
        "não",
        "nao",
        "aviso",
        "dados",
        "sobre",
        "serviços",
        "servicos",
        "instituição",
        "instituicao",
        "responsabilidade",
        "esta",
        "este",
        "uma",
        "como",
        "bancos",
        "orientação",
        "orientacao",
        "parecer",
        "jurídico",
        "juridico",
    }
)
EN_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "must",
        "should",
        "cloud",
        "security",
        "compliance",
        "controls",
        "institution",
        "notice",
        "does",
        "not",
        "data",
        "services",
        "this",
        "that",
        "responsibility",
        "banks",
        "guidance",
        "legal",
        "advice",
        "requirements",
    }
)


class VerifyCitationsAndVigenciaInput(StrictModel):
    """Input contract for TOOL-008 (verify_citations_and_vigencia)."""

    draft_response_override: str | None = Field(default=None, max_length=32_768)
    require_live_vigencia: bool = Field(default=False)
    strict_disclaimer_check: bool = Field(default=True)


class VerifyCitationsAndVigenciaOutput(StrictModel):
    """Output payload for TOOL-008."""

    verdict: VerifierVerdict
    blocking_issue_count: int = Field(ge=0)
    warning_count: int = Field(ge=0)
    verified_citations: list[CitedNormativoRef] = Field(default_factory=list, max_length=30)
    degraded_evidence_used: bool = False


class ApproveAndExitVerificationInput(StrictModel):
    """Input contract for TOOL-009 (approve_and_exit_verification)."""

    approval_note: str = Field(min_length=5, max_length=250)
    final_citation_count: int | None = Field(default=None, ge=0, le=30)


class ApproveAndExitVerificationOutput(StrictModel):
    """Output payload for TOOL-009."""

    approved: bool
    escalated: bool
    verified_citation_count: int = Field(ge=0)
    approved_at_utc: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _normalize_num(raw: str) -> str:
    return raw.replace(".", "").strip()


def _parse_articles_from_ref(article_ref: str) -> set[int]:
    """Expand article reference string (e.g., 'Arts. 11-15', 'Art. 16') into integer set."""
    covered: set[int] = set()
    if not article_ref or article_ref.strip().lower() == "geral":
        return covered
    cleaned = re.sub(r"\([^)]*\)", " ", article_ref)
    cleaned = cleaned.split(",", 1)[0]
    for match in ARTICLE_RANGE_IN_REF_RE.finditer(cleaned):
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else start
        if 0 < start <= 500 and start <= end <= 500 and (end - start) <= 60:
            covered.update(range(start, end + 1))
    return covered


def _collect_grounded_evidence(state: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Collect grounded evidence records from temp:specialist_findings and temp:cited_normativos."""
    if state is None:
        return []
    records: list[dict[str, Any]] = []

    def _ingest(obj: Any) -> None:
        if isinstance(obj, dict):
            if "norm_id" in obj or "normativo_number" in obj or "citation_key" in obj:
                records.append(obj)
            for key in ("evidence", "citations", "chunks", "items", "records"):
                sub = obj.get(key)
                if isinstance(sub, list):
                    for item in sub:
                        _ingest(item)
            for val in obj.values():
                if isinstance(val, list):
                    for item in val:
                        if isinstance(item, dict) and (
                            "norm_id" in item
                            or "normativo_number" in item
                            or "citation_key" in item
                        ):
                            records.append(item)
        elif isinstance(obj, list):
            for item in obj:
                _ingest(item)

    _ingest(state.get("temp:specialist_findings"))
    for key, val in state.items():
        if key.startswith(("temp:finding_", "temp:_orch_findings_")):
            _ingest(val)
    return records


def _extract_number_from_record(rec: dict[str, Any]) -> str | None:
    if rec.get("normativo_number"):
        return _normalize_num(str(rec["normativo_number"]))
    norm_id = str(rec.get("norm_id") or "")
    parts = norm_id.split("-")
    if len(parts) >= 3 and parts[2].isdigit():
        return parts[2]
    citation_key = str(rec.get("citation_key") or rec.get("display_title") or "")
    match = CITATION_MENTION_RE.search(citation_key)
    if match:
        return _normalize_num(match.group("number"))
    return None


def _detect_prose_language(draft_text: str) -> Literal["pt-BR", "en-US"] | None:
    """Heuristically classify dominant narrative language after stripping legal citations."""
    cleaned = CITATION_MENTION_RE.sub(" ", draft_text)
    cleaned = ORG_POLICY_RE.sub(" ", cleaned)
    cleaned = CONTROL_ID_MENTION_RE.sub(" ", cleaned)
    tokens = re.findall(r"[a-zA-ZÀ-ÿ]+", cleaned.lower())
    pt_hits = sum(1 for tok in tokens if tok in PT_STOPWORDS)
    en_hits = sum(1 for tok in tokens if tok in EN_STOPWORDS)
    if pt_hits + en_hits < 4:
        return None
    if pt_hits >= en_hits * 1.5 and pt_hits >= 3:
        return "pt-BR"
    if en_hits >= pt_hits * 1.5 and en_hits >= 3:
        return "en-US"
    return None


def _load_revoked_manifest_numbers() -> dict[str, dict[str, Any]]:
    manifest = load_corpus_manifest()
    revoked: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("normativos", []):
        if bool(entry.get("is_revoked")) or entry.get("vigencia_status") == "REVOGADA":
            num = _normalize_num(str(entry.get("norm_number", "")))
            if num:
                revoked[num] = entry
    return revoked


# ---------------------------------------------------------------------------
# Canonical Tool Functions (TOOL-008, TOOL-009)
# ---------------------------------------------------------------------------


def verify_citations_and_vigencia(
    draft_response_override: str | None = None,
    require_live_vigencia: bool = False,
    strict_disclaimer_check: bool = True,
    tool_context: ToolContext | None = None,
    *,
    _repository: ControlCatalogRepository | None = None,
) -> dict[str, Any]:
    """Deterministically verify draft citations, vigencia status, GCP allowlist, disclaimer, and language.

    Writes temp:verifier_verdict, temp:verifier_feedback, temp:_orch_det_verify_passed,
    and temp:cited_normativos to ToolContext.state.

    Args:
        draft_response_override: Optional draft text (reads temp:draft_response when omitted).
        require_live_vigencia: When True, enforces degraded snapshot caveat strictly.
        strict_disclaimer_check: Requires non-legal-advice disclaimer when True.
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope containing VerifierVerdict, issues, and verified citations.
    """
    started = time.perf_counter()
    tool_name = "verify_citations_and_vigencia"
    try:
        validated = VerifyCitationsAndVigenciaInput.model_validate(
            {
                "draft_response_override": draft_response_override,
                "require_live_vigencia": require_live_vigencia,
                "strict_disclaimer_check": strict_disclaimer_check,
            }
        )
    except ValidationError as exc:
        return ToolResult[VerifyCitationsAndVigenciaOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message=f"Schema validation failed for {tool_name}.",
                retryable=False,
                details={
                    "validation_errors": exc.errors(include_url=False, include_context=False)[:5]
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="deterministic_catalog",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    state = getattr(tool_context, "state", None) if tool_context is not None else None
    draft_text = validated.draft_response_override
    if draft_text is None and state is not None:
        raw_draft = state.get("temp:draft_response")
        if isinstance(raw_draft, str):
            draft_text = raw_draft

    if not draft_text or not draft_text.strip():
        return ToolResult[VerifyCitationsAndVigenciaOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_PRECONDITION_FAILED,
                message="Draft response is empty or missing in temp:draft_response.",
                retryable=False,
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="deterministic_catalog",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    active_lang_raw = state.get("active_language", "pt-BR") if state is not None else "pt-BR"
    active_language: Literal["pt-BR", "en-US"] = "en-US" if active_lang_raw == "en-US" else "pt-BR"
    iter_raw = state.get("temp:_orch_verification_iter", 1) if state is not None else 1
    iteration = max(1, min(int(iter_raw) if isinstance(iter_raw, int) else 1, 2))

    evidence_records = _collect_grounded_evidence(state)
    grounded_by_num: dict[str, list[dict[str, Any]]] = {}
    degraded_evidence_used = False

    for rec in evidence_records:
        num = _extract_number_from_record(rec)
        if num:
            grounded_by_num.setdefault(num, []).append(rec)
        if rec.get("source_mode") == "corpus_snapshot_fallback" or bool(
            rec.get("staleness_warning")
        ):
            degraded_evidence_used = True

    revoked_manifest_nums = _load_revoked_manifest_numbers()
    repo = _repository or get_control_catalog_repository()

    issues: list[VerificationIssue] = []
    verified_citations: list[CitedNormativoRef] = []
    seen_verified_nums: set[str] = set()
    unverified_citation_count = 0
    revoked_without_disclaimer_count = 0

    # ------------------------------------------------------------------
    # R1 & R2: Citation Grounding, Article Verification & Revoked Norm Check
    # ------------------------------------------------------------------
    for match in CITATION_MENTION_RE.finditer(draft_text):
        raw_num = _normalize_num(match.group("number"))
        mention_text = match.group(0).strip()
        trailing_slice = draft_text[match.end() : match.end() + 45]
        art_match = ARTICLE_FOLLOW_RE.search(trailing_slice)
        cited_article_start = int(art_match.group("art_start")) if art_match else None

        # Check R2 revoked norm status first (against both grounded findings and manifest).
        is_known_revoked = raw_num in revoked_manifest_nums
        revoked_by_label = (
            str(revoked_manifest_nums[raw_num].get("revoked_by") or "normativo posterior")
            if is_known_revoked
            else ""
        )
        matched_records = grounded_by_num.get(raw_num, [])
        for rec in matched_records:
            if str(rec.get("vigencia_status", "")).upper() == VigenciaStatus.REVOGADA.value:
                is_known_revoked = True
                revoked_by_label = str(
                    rec.get("revoked_by") or revoked_by_label or "normativo posterior"
                )

        if is_known_revoked:
            win_start = max(0, match.start() - 140)
            win_end = min(len(draft_text), match.end() + 140)
            context_window = draft_text[win_start:win_end].lower()
            if not any(marker in context_window for marker in REVOCATION_MARKERS):
                revoked_without_disclaimer_count += 1
                issues.append(
                    VerificationIssue(
                        rule_id="R2",
                        severity="BLOCKING",
                        excerpt=mention_text[:300],
                        remediation=(
                            f"Explicitly flag {mention_text} as REVOGADA/revoked and replaced by "
                            f"{revoked_by_label}; never present revoked norms as active."
                        )[:400],
                    )
                )

        # Check R1 grounding membership.
        if not matched_records:
            unverified_citation_count += 1
            issues.append(
                VerificationIssue(
                    rule_id="R1",
                    severity="BLOCKING",
                    excerpt=mention_text[:300],
                    remediation=(
                        f"Citation '{mention_text}' was not found in grounded specialist findings. "
                        "Remove unverified citation or retrieve grounded evidence first."
                    )[:400],
                )
            )
            continue

        # Check R1 article-level grounding when draft cites a specific Art. N.
        if cited_article_start is not None:
            grounded_articles: set[int] = set()
            for rec in matched_records:
                art_ref = str(rec.get("article_ref") or "Geral")
                grounded_articles.update(_parse_articles_from_ref(art_ref))
            if cited_article_start not in grounded_articles:
                unverified_citation_count += 1
                issues.append(
                    VerificationIssue(
                        rule_id="R1",
                        severity="BLOCKING",
                        excerpt=f"{mention_text}, Art. {cited_article_start}"[:300],
                        remediation=(
                            f"Article 'Art. {cited_article_start}' for {mention_text} is absent from "
                            "grounded evidence chunks. Cite only verified articles present in evidence."
                        )[:400],
                    )
                )
                continue

        # Record verified citation deduplicated by norm number.
        if raw_num not in seen_verified_nums:
            seen_verified_nums.add(raw_num)
            primary = matched_records[0]
            vig_raw = str(primary.get("vigencia_status") or VigenciaStatus.VIGENTE.value)
            try:
                vig_status = VigenciaStatus(vig_raw)
            except ValueError:
                vig_status = VigenciaStatus.UNVERIFIED_SNAPSHOT
            verified_citations.append(
                CitedNormativoRef(
                    norm_id=str(primary.get("norm_id") or f"NORM-{raw_num}")[:80],
                    display_title=str(primary.get("citation_key") or mention_text)[:200],
                    article_ref=str(primary.get("article_ref") or "Geral")[:120],
                    vigencia_status=vig_status,
                    source_id=str(
                        primary.get("source_id") or primary.get("chunk_id") or "evidence"
                    )[:160],
                    live_verified=bool(primary.get("live_verification_performed", False)),
                    canonical_url=str(primary.get("canonical_url") or "")[:300],
                    caveat=str(primary.get("staleness_warning") or "")[:300],
                )
            )

    # Check R2 degraded snapshot caveat requirement (CONST-002 / EARS-T008-3).
    if degraded_evidence_used:
        draft_lower = draft_text.lower()
        if not any(marker in draft_lower for marker in DEGRADED_CAVEAT_MARKERS):
            issues.append(
                VerificationIssue(
                    rule_id="R2",
                    severity="BLOCKING",
                    excerpt="corpus_snapshot_fallback",
                    remediation=(
                        "Live BCB lookup was unavailable; include an explicit corpus snapshot "
                        "version and verification date caveat in the response."
                    ),
                )
            )

    # ------------------------------------------------------------------
    # R3: GCP Org Policy Constraints, Control IDs & Active Services Allowlist
    # ------------------------------------------------------------------
    for op_match in ORG_POLICY_RE.finditer(draft_text):
        constraint = op_match.group(0)
        if not repo.is_known_org_policy(constraint):
            issues.append(
                VerificationIssue(
                    rule_id="R3",
                    severity="BLOCKING",
                    excerpt=constraint[:300],
                    remediation=(
                        f"Organization Policy '{constraint}' is not in the curated control catalog. "
                        "Use only verified constraints from get_gcp_control_mapping."
                    )[:400],
                )
            )

    for ctl_match in CONTROL_ID_MENTION_RE.finditer(draft_text):
        ctl_id = ctl_match.group(0)
        if repo.get_by_id(ctl_id) is None:
            issues.append(
                VerificationIssue(
                    rule_id="R3",
                    severity="BLOCKING",
                    excerpt=ctl_id[:300],
                    remediation=(
                        f"Control ID '{ctl_id}' does not exist in control catalog "
                        f"{repo.catalog_version}. Remove or replace with verified catalog ID."
                    )[:400],
                )
            )

    if state is not None:
        active_services = state.get("active_gcp_services")
        if isinstance(active_services, list):
            for svc in active_services:
                if isinstance(svc, str) and not repo.is_known_gcp_service(svc):
                    issues.append(
                        VerificationIssue(
                            rule_id="R3",
                            severity="BLOCKING",
                            excerpt=svc[:300],
                            remediation=(
                                f"GCP service '{svc}' is not in the canonical GCP service allowlist."
                            )[:400],
                        )
                    )

    # ------------------------------------------------------------------
    # R4: Mandatory Non-Legal-Advice Disclaimer Check (CONST-001)
    # ------------------------------------------------------------------
    if validated.strict_disclaimer_check:
        draft_lower = draft_text.lower()
        if not any(marker in draft_lower for marker in DISCLAIMER_MARKERS):
            issues.append(
                VerificationIssue(
                    rule_id="R4",
                    severity="BLOCKING",
                    excerpt="Missing CONST-001 non-legal-advice disclaimer",
                    remediation=(
                        "Append the canonical non-legal-advice disclaimer matching active_language "
                        f"({active_language})."
                    ),
                )
            )

    # ------------------------------------------------------------------
    # R5: Bilingual Narrative Language Consistency (ORCH-PROMPT-001)
    # ------------------------------------------------------------------
    detected_lang = _detect_prose_language(draft_text)
    if detected_lang is not None and detected_lang != active_language:
        issues.append(
            VerificationIssue(
                rule_id="R5",
                severity="BLOCKING",
                excerpt=f"Detected {detected_lang} prose vs active_language={active_language}",
                remediation=(
                    f"Rewrite narrative prose strictly in {active_language} while keeping "
                    "official Brazilian normative titles verbatim in PT-BR."
                ),
            )
        )

    blocking_count = sum(1 for item in issues if item.severity == "BLOCKING")
    warning_count = sum(1 for item in issues if item.severity == "WARNING")
    deterministic_passed = blocking_count == 0
    verdict_status: Literal["PASS", "FAIL"] = "PASS" if deterministic_passed else "FAIL"

    verdict = VerifierVerdict(
        status=verdict_status,
        iteration=iteration,
        deterministic_passed=deterministic_passed,
        issues=issues[:20],
        unverified_citation_count=unverified_citation_count,
        revoked_without_disclaimer_count=revoked_without_disclaimer_count,
    )

    # Persist Stage A outputs to ADK temp:* invocation state.
    if state is not None:
        state["temp:verifier_verdict"] = verdict_status
        state["temp:verifier_feedback"] = [item.model_dump(mode="json") for item in verdict.issues]
        state["temp:_orch_det_verify_passed"] = deterministic_passed
        state["temp:cited_normativos"] = [
            c.model_dump(mode="json") for c in verified_citations[:30]
        ]

    output = VerifyCitationsAndVigenciaOutput(
        verdict=verdict,
        blocking_issue_count=blocking_count,
        warning_count=warning_count,
        verified_citations=verified_citations[:30],
        degraded_evidence_used=degraded_evidence_used,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[VerifyCitationsAndVigenciaOutput](
        status="ok",
        data=output,
        error=None,
        metadata=ToolMetadata(
            tool_name=tool_name,
            control_catalog_version=repo.catalog_version,
            source_mode="deterministic_catalog",
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


def approve_and_exit_verification(
    approval_note: str,
    final_citation_count: int | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Deterministic exit gate for verification_refinement_loop (sets actions.escalate = True on PASS).

    Enforces precondition checks: temp:verifier_verdict == 'PASS' AND temp:_orch_det_verify_passed is True.

    Args:
        approval_note: Concise audit note summarizing verification approval.
        final_citation_count: Optional count asserted against len(temp:cited_normativos).
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope confirming approval and loop escalation, or ERR_PRECONDITION_FAILED.
    """
    started = time.perf_counter()
    tool_name = "approve_and_exit_verification"
    try:
        validated = ApproveAndExitVerificationInput.model_validate(
            {
                "approval_note": approval_note,
                "final_citation_count": final_citation_count,
            }
        )
    except ValidationError as exc:
        return ToolResult[ApproveAndExitVerificationOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message=f"Schema validation failed for {tool_name}.",
                retryable=False,
                details={
                    "validation_errors": exc.errors(include_url=False, include_context=False)[:5]
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    state = getattr(tool_context, "state", None) if tool_context is not None else None
    actions = getattr(tool_context, "actions", None) if tool_context is not None else None
    if state is None or actions is None:
        return ToolResult[ApproveAndExitVerificationOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_PRECONDITION_FAILED,
                message="ToolContext with state and actions is required to approve verification.",
                retryable=False,
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    raw_verdict = state.get("temp:verifier_verdict")
    verdict_is_pass = raw_verdict == "PASS" or (
        isinstance(raw_verdict, dict) and raw_verdict.get("status") == "PASS"
    )
    det_passed = state.get("temp:_orch_det_verify_passed") is True

    if not verdict_is_pass or not det_passed:
        state["temp:_orch_approved"] = False
        return ToolResult[ApproveAndExitVerificationOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_PRECONDITION_FAILED,
                message=(
                    "Cannot approve and exit verification: temp:verifier_verdict must be 'PASS' "
                    "and temp:_orch_det_verify_passed must be True."
                ),
                retryable=False,
                details={
                    "temp:verifier_verdict": raw_verdict,
                    "temp:_orch_det_verify_passed": state.get("temp:_orch_det_verify_passed"),
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    cited_raw = state.get("temp:cited_normativos")
    cited_count = len(cited_raw) if isinstance(cited_raw, list) else 0
    if validated.final_citation_count is not None and validated.final_citation_count != cited_count:
        state["temp:_orch_approved"] = False
        return ToolResult[ApproveAndExitVerificationOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_PRECONDITION_FAILED,
                message=(
                    f"Citation count mismatch: expected {validated.final_citation_count}, "
                    f"found {cited_count} in temp:cited_normativos."
                ),
                retryable=False,
                details={
                    "expected_citation_count": validated.final_citation_count,
                    "actual_citation_count": cited_count,
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    actions.escalate = True
    state["temp:_orch_approved"] = True
    approved_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    output = ApproveAndExitVerificationOutput(
        approved=True,
        escalated=True,
        verified_citation_count=cited_count,
        approved_at_utc=approved_at,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[ApproveAndExitVerificationOutput](
        status="ok",
        data=output,
        error=None,
        metadata=ToolMetadata(
            tool_name=tool_name,
            source_mode="session_state",
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


# ---------------------------------------------------------------------------
# ADK BaseToolset Container
# ---------------------------------------------------------------------------


def _filter_tools(
    tools: list[BaseTool],
    tool_filter: ToolPredicate | list[str] | None,
    readonly_context: ReadonlyContext | None,
) -> list[BaseTool]:
    if tool_filter is None:
        return tools
    if isinstance(tool_filter, list):
        allowed = set(tool_filter)
        return [tool for tool in tools if tool.name in allowed]
    return [tool for tool in tools if tool_filter(tool, readonly_context)]


class VerificationControlToolset(BaseToolset):
    """ADK BaseToolset exposing TOOL-008 and TOOL-009 for citation_vigencia_verifier."""

    def __init__(
        self,
        *,
        tool_filter: ToolPredicate | list[str] | None = None,
        tool_name_prefix: str | None = None,
    ) -> None:
        super().__init__(tool_filter=tool_filter, tool_name_prefix=tool_name_prefix)
        self._tools: list[BaseTool] = [
            FunctionTool(func=verify_citations_and_vigencia),
            FunctionTool(func=approve_and_exit_verification),
        ]

    async def get_tools(
        self,
        readonly_context: ReadonlyContext | None = None,
    ) -> list[BaseTool]:
        """Return authorized verification tools matching configured tool_filter."""
        return _filter_tools(list(self._tools), self.tool_filter, readonly_context)

    async def close(self) -> None:
        """No external network resources to close."""
        return None
