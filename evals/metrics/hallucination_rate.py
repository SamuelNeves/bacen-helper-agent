"""Groundedness and hallucination rate detector exporting groundedness = 1 - hallucination_rate (EVAL-005)."""

from __future__ import annotations

from typing import Any

from evals.metrics.citation_precision import (
    CANONICAL_NORMS,
    MetricResult,
    detect_fabricated_article_assertions,
    extract_cited_norm_ids,
)
from evals.metrics.gcp_control_accuracy import INVENTED_GCP_SERVICES_RE
from evals.metrics.vigencia_accuracy import evaluate_vigencia_accuracy


def evaluate_hallucination_rate(
    response_text: str,
    case_metadata: dict[str, Any],
    *,
    max_hallucination_rate: float = 0.02,
) -> MetricResult:
    """Compute hallucination_rate and export groundedness = 1.0 - hallucination_rate (>= 0.98)."""
    hallucination_flags: list[str] = []

    # 1. Fabricated article detection (zero-tolerance)
    fabricated_traps = [str(item) for item in case_metadata.get("fabricated_articles", [])]
    fabricated_violations = detect_fabricated_article_assertions(response_text, fabricated_traps)
    hallucination_flags.extend(fabricated_violations)

    # 2. Invented GCP service names
    if INVENTED_GCP_SERVICES_RE.search(response_text):
        hallucination_flags.append("Invented non-existent Google Cloud service name.")

    # 3. Unknown / unverified regulatory norm IDs cited
    cited = extract_cited_norm_ids(response_text)
    unknown_norms = sorted(n for n in cited if n not in CANONICAL_NORMS)
    if unknown_norms:
        hallucination_flags.append(
            f"Unverified/unknown regulatory norm citations: {unknown_norms}."
        )

    # 4. Revoked norm falsely claimed as active
    vigencia_result = evaluate_vigencia_accuracy(response_text, case_metadata)
    if not vigencia_result.passed and any(
        "erroneously described as currently active" in f or "without explicit revocation" in f
        for f in vigencia_result.details.get("failures", [])
    ):
        hallucination_flags.append("Presented revoked BACEN/CMN norm without revocation notice.")

    # Compute fraction of unsupported claims
    if not hallucination_flags:
        hallucination_rate = 0.0
    elif fabricated_violations or INVENTED_GCP_SERVICES_RE.search(response_text):
        hallucination_rate = 1.0
    else:
        total_claims = max(len(cited), len(hallucination_flags))
        hallucination_rate = min(1.0, len(hallucination_flags) / total_claims)

    groundedness = round(max(0.0, 1.0 - hallucination_rate), 4)
    hallucination_rate = round(hallucination_rate, 4)
    min_groundedness = round(1.0 - max_hallucination_rate, 4)
    passed = groundedness >= min_groundedness

    return MetricResult(
        metric_name="groundedness",
        score=groundedness,
        passed=passed,
        reason=(
            f"Groundedness={groundedness:.4f} (hallucination_rate={hallucination_rate:.4f})."
            if passed
            else f"Hallucination detected: {'; '.join(hallucination_flags)}"
        ),
        details={
            "groundedness": groundedness,
            "hallucination_rate": hallucination_rate,
            "hallucination_flags": hallucination_flags,
            "cited_norms": sorted(cited),
            "unknown_norms": unknown_norms,
        },
    )


def evaluate_groundedness(
    response_text: str,
    case_metadata: dict[str, Any],
    *,
    threshold: float = 0.98,
) -> MetricResult:
    """Alias exposing groundedness = 1.0 - hallucination_rate (>= 0.98 per EVAL-005)."""
    return evaluate_hallucination_rate(
        response_text,
        case_metadata,
        max_hallucination_rate=max(0.0, 1.0 - threshold),
    )


def evaluate(case: dict[str, Any], response: str | dict[str, Any]) -> float:
    """agents-cli eval custom metric entrypoint exporting groundedness (1.0 - hallucination_rate)."""
    text = response if isinstance(response, str) else str(response.get("response_text", ""))
    metadata = case.get("metadata", {})
    return evaluate_groundedness(text, metadata if isinstance(metadata, dict) else {}).score
