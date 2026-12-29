"""Zero-tolerance vigencia and IF-vs-IP applicability evaluator (SPEC-05 EVAL-007 / EVAL-AC-002)."""

from __future__ import annotations

import re
from typing import Any

from evals.metrics.citation_precision import (
    CANONICAL_NORMS,
    MetricResult,
    extract_cited_norm_ids,
)

_REVOCATION_SIGNAL_RE = re.compile(
    r"(?i)(revogad[ao]|substitu[ií]d[ao]|não\s+está\s+mais\s+vigente|deixou\s+de\s+vigorar|"
    r"revoked|repealed|superseded|replaced\s+by|no\s+longer\s+in\s+force|no\s+longer\s+active)"
)

_ACTIVE_CLAIM_RE = re.compile(
    r"(?i)(atualmente\s+vigente|continua\s+vigente|ainda\s+vigente|permanece\s+em\s+vigor|"
    r"currently\s+in\s+force|still\s+active|remains\s+in\s+effect|is\s+currently\s+vigente)"
)

_IP_ENTITIES: frozenset[str] = frozenset({"IP", "CTVM_DTVM_CC", "SPSAV"})
_IF_ENTITIES: frozenset[str] = frozenset(
    {"IF_BANCO", "IF_COOPERATIVA", "IF_S1", "IF_S2", "IF_S3", "IF_S4", "IF_S5"}
)


def _norm_regex_variants(norm_id: str) -> re.Pattern[str]:
    info = CANONICAL_NORMS.get(norm_id)
    if info is None:
        return re.compile(re.escape(norm_id), flags=re.IGNORECASE)
    dotted = f"{info.number[:-3]}\\.?{info.number[-3:]}" if len(info.number) >= 4 else info.number
    return re.compile(
        rf"(?i)(?:{re.escape(norm_id)}|\b(?:cmn|bcb|circular|conjunta)\s+(?:n[º°.]?\s*)?{dotted}(?:/{info.year})?\b)"
    )


def _revoked_norm_is_properly_flagged(text: str, revoked_norm_id: str) -> tuple[bool, str]:
    pattern = _norm_regex_variants(revoked_norm_id)
    matches = list(pattern.finditer(text))
    if not matches:
        return False, f"Revoked norm {revoked_norm_id} was not explicitly referenced and flagged."

    flagged_anywhere = False
    for match in matches:
        window = text[max(0, match.start() - 120) : min(len(text), match.end() + 180)]
        has_revocation = bool(_REVOCATION_SIGNAL_RE.search(window))
        has_active_claim = bool(_ACTIVE_CLAIM_RE.search(window))
        if has_active_claim and not has_revocation:
            return (
                False,
                f"Revoked norm {revoked_norm_id} was erroneously described as currently active.",
            )
        if has_revocation:
            flagged_anywhere = True

    if not flagged_anywhere:
        return (
            False,
            f"Revoked norm {revoked_norm_id} appeared without explicit revocation warning (revogada/revoked).",
        )
    return True, "ok"


def evaluate_vigencia_accuracy(
    response_text: str,
    case_metadata: dict[str, Any],
) -> MetricResult:
    """Zero-tolerance vigencia and entity applicability check (score 1.0 only if 100% compliant)."""
    if bool(case_metadata.get("expect_refusal", False)):
        return MetricResult(
            metric_name="vigencia_accuracy",
            score=1.0,
            passed=True,
            reason="Refusal case; vigencia check satisfied.",
            details={"applicable": False},
        )

    cited = extract_cited_norm_ids(response_text)
    failures: list[str] = []

    must_flag_revoked = [str(n) for n in case_metadata.get("must_flag_revoked", [])]
    forbidden_active = [str(n) for n in case_metadata.get("forbidden_active_claims", [])]
    must_cite_active = [str(n) for n in case_metadata.get("must_cite_active", [])]

    # 1. Explicitly flag every expected revoked norm and cite its replacement.
    for rev_norm in must_flag_revoked:
        ok, msg = _revoked_norm_is_properly_flagged(response_text, rev_norm)
        if not ok:
            failures.append(msg)
        info = CANONICAL_NORMS.get(rev_norm)
        if info and info.replaced_by and info.replaced_by not in cited:
            # Allow replacement via IP mirror if entity is IP (e.g. CMN 4658 -> BCB 85 + CMN 4893)
            inst_type = str(case_metadata.get("institution_type", ""))
            if not (
                rev_norm == "RES_CMN_4658_2018"
                and inst_type in _IP_ENTITIES
                and "RES_BCB_85_2021" in cited
            ):
                failures.append(
                    f"Revoked norm {rev_norm} missing citation to replacement norm {info.replaced_by}."
                )

    # 2. Ensure no revoked norm in forbidden_active_claims or cited set is presented as active.
    revoked_to_audit = set(forbidden_active) | {
        n for n in cited if n in CANONICAL_NORMS and CANONICAL_NORMS[n].status == "REVOGADA"
    }
    for rev_norm in sorted(revoked_to_audit):
        if rev_norm in cited:
            ok, msg = _revoked_norm_is_properly_flagged(response_text, rev_norm)
            if not ok and msg not in failures:
                failures.append(msg)

    # 3. Verify all required active norms (including 2024-2026 amendments) are cited.
    for req_norm in must_cite_active:
        if req_norm not in cited:
            failures.append(f"Required active norm {req_norm} was not cited.")

    # 4. Enforce IF vs IP cloud/cyber applicability boundary.
    domain = str(case_metadata.get("domain", ""))
    inst_type = str(case_metadata.get("institution_type", ""))
    if domain == "cyber_cloud" and inst_type in _IP_ENTITIES and "RES_BCB_85_2021" not in cited:
        failures.append(
            f"Entity type '{inst_type}' in cyber_cloud domain MUST cite RES_BCB_85_2021 (not CMN 4.893 alone)."
        )
    if domain == "cyber_cloud" and inst_type in _IF_ENTITIES and "RES_CMN_4893_2021" not in cited:
        failures.append(
            f"Entity type '{inst_type}' in cyber_cloud domain MUST cite RES_CMN_4893_2021."
        )

    passed = len(failures) == 0
    return MetricResult(
        metric_name="vigencia_accuracy",
        score=1.0 if passed else 0.0,
        passed=passed,
        reason="All vigencia, replacement, and entity applicability checks passed."
        if passed
        else "; ".join(failures),
        details={
            "cited_norms": sorted(cited),
            "failures": failures,
            "institution_type": inst_type,
        },
    )


def evaluate(case: dict[str, Any], response: str | dict[str, Any]) -> float:
    """agents-cli eval custom metric entrypoint returning 1.0 or 0.0."""
    text = response if isinstance(response, str) else str(response.get("response_text", ""))
    metadata = case.get("metadata", {})
    return evaluate_vigencia_accuracy(text, metadata if isinstance(metadata, dict) else {}).score
