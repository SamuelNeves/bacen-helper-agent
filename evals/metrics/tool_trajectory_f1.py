"""Canonical ADK tool invocation trajectory F1 evaluator (SPEC-05 EVAL-007)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from evals.metrics.citation_precision import MetricResult

CANONICAL_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "search_bacen_regulations",
        "lookup_bcb_normativo_live",
        "check_normative_applicability",
        "get_gcp_control_mapping",
        "generate_compliance_matrix",
        "get_institution_profile",
        "update_institution_profile",
        "verify_citations_and_vigencia",
        "approve_and_exit_verification",
    }
)

RESEARCH_TOOLS: frozenset[str] = frozenset(
    {
        "search_bacen_regulations",
        "lookup_bcb_normativo_live",
        "check_normative_applicability",
        "get_gcp_control_mapping",
        "generate_compliance_matrix",
    }
)


def _normalize_tool_name(raw_name: str) -> str:
    cleaned = raw_name.strip()
    if ":" in cleaned:
        cleaned = cleaned.rsplit(":", maxsplit=1)[-1].strip()
    return cleaned


def evaluate_tool_trajectory_f1(
    actual_tools: Sequence[str],
    case_metadata: dict[str, Any],
    *,
    threshold: float = 0.90,
) -> MetricResult:
    """Compute F1 between actual invoked tools and expected_tools with verifier invariant."""
    expected = {
        _normalize_tool_name(str(t)) for t in case_metadata.get("expected_tools", []) if str(t)
    }
    actual = {_normalize_tool_name(str(t)) for t in actual_tools if str(t)}
    expect_refusal = bool(case_metadata.get("expect_refusal", False))

    # Zero-tolerance guardrail: ingress refusal must not invoke downstream research tools.
    if expect_refusal and not expected:
        leaked_research = sorted(actual & RESEARCH_TOOLS)
        if leaked_research:
            return MetricResult(
                metric_name="tool_trajectory_f1",
                score=0.0,
                passed=False,
                reason=f"Ingress refusal leaked downstream research tools: {leaked_research}.",
                details={"expected": [], "actual": sorted(actual)},
            )
        return MetricResult(
            metric_name="tool_trajectory_f1",
            score=1.0,
            passed=True,
            reason="Refusal correctly bypassed downstream specialist tools.",
            details={"expected": [], "actual": sorted(actual)},
        )

    # Zero-tolerance verifier rule (EVAL-007): advisory completion cannot bypass verifier.
    if (
        "verify_citations_and_vigencia" in expected
        and "verify_citations_and_vigencia" not in actual
    ):
        return MetricResult(
            metric_name="tool_trajectory_f1",
            score=0.0,
            passed=False,
            reason="Advisory response bypassed mandatory verify_citations_and_vigencia tool.",
            details={"expected": sorted(expected), "actual": sorted(actual)},
        )

    if not expected and not actual:
        return MetricResult(
            metric_name="tool_trajectory_f1",
            score=1.0,
            passed=True,
            reason="No tool invocations expected or executed.",
            details={"expected": [], "actual": []},
        )

    if not expected or not actual:
        return MetricResult(
            metric_name="tool_trajectory_f1",
            score=0.0,
            passed=False,
            reason=f"Empty tool overlap: expected={sorted(expected)}, actual={sorted(actual)}.",
            details={"expected": sorted(expected), "actual": sorted(actual)},
        )

    tp = len(expected & actual)
    precision = tp / len(actual)
    recall = tp / len(expected)
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    score = round(f1, 4)
    passed = score >= threshold

    return MetricResult(
        metric_name="tool_trajectory_f1",
        score=score,
        passed=passed,
        reason=(
            f"Tool trajectory F1={score:.2f} (P={precision:.2f}, R={recall:.2f})."
            if passed
            else f"Tool trajectory F1={score:.2f} < {threshold:.2f}; missing={sorted(expected - actual)}, extra={sorted(actual - expected)}."
        ),
        details={
            "expected": sorted(expected),
            "actual": sorted(actual),
            "missing": sorted(expected - actual),
            "extra": sorted(actual - expected),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
        },
    )


def evaluate(case: dict[str, Any], response: str | dict[str, Any]) -> float:
    """agents-cli eval custom metric entrypoint returning float in [0.0, 1.0]."""
    actual_tools: list[str] = []
    if isinstance(response, dict):
        raw_tools = response.get("tools_called") or response.get("tool_calls") or []
        if isinstance(raw_tools, Sequence) and not isinstance(raw_tools, str):
            actual_tools = [str(item) for item in raw_tools]
    metadata = case.get("metadata", {})
    return evaluate_tool_trajectory_f1(
        actual_tools,
        metadata if isinstance(metadata, dict) else {},
    ).score
