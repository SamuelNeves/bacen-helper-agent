"""Priority and tail-sampling parity policies (SPEC-05 OBS-TRACE-006/007)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from opentelemetry.context import Context
from opentelemetry.sdk.trace.sampling import (
    ALWAYS_ON,
    Decision,
    ParentBased,
    Sampler,
    SamplingResult,
    TraceIdRatioBased,
)
from opentelemetry.trace import Link, SpanKind
from opentelemetry.trace.span import TraceState
from opentelemetry.util.types import Attributes

MATRIX_INTENTS: frozenset[str] = frozenset(
    {
        "compliance_matrix",
        "COMPLIANCE_MATRIX_GENERATION",
        "ARCHITECTURE_CONTROL_MAPPING",
    }
)

LIVE_API_ERROR_STATUSES: frozenset[str] = frozenset(
    {"timeout", "http_error", "circuit_open"}
)

DEFAULT_QA_LATENCY_THRESHOLD_MS = 8_000.0
DEFAULT_MATRIX_LATENCY_THRESHOLD_MS = 22_000.0

# Declarative reference of the cloud_run OTel Collector sidecar tail_sampling policy (OBS-TRACE-006).
CLOUD_RUN_TAIL_SAMPLING_POLICY: dict[str, Any] = {
    "decision_wait": "10s",
    "policies": [
        {"name": "errors_100pct", "type": "status_code", "status_codes": ["ERROR"]},
        {
            "name": "verifier_failures_100pct",
            "type": "boolean_attribute",
            "key": "bacen.verifier_passed",
            "value": False,
        },
        {
            "name": "degraded_mode_100pct",
            "type": "boolean_attribute",
            "key": "bacen.degraded_mode",
            "value": True,
        },
        {
            "name": "guardrail_events_100pct",
            "type": "string_attribute",
            "key": "bacen.guardrail_action",
            "values": ["block_ingress", "block_egress", "redact", "degrade"],
        },
        {
            "name": "live_api_errors_100pct",
            "type": "string_attribute",
            "key": "bacen.live_api_status",
            "values": sorted(LIVE_API_ERROR_STATUSES),
        },
        {
            "name": "high_latency_qa_100pct",
            "type": "latency",
            "threshold_ms": int(DEFAULT_QA_LATENCY_THRESHOLD_MS),
        },
        {
            "name": "high_latency_matrix_100pct",
            "type": "latency",
            "threshold_ms": int(DEFAULT_MATRIX_LATENCY_THRESHOLD_MS),
        },
        {"name": "nominal_probabilistic", "type": "probabilistic", "sampling_percentage": 25.0},
    ],
}


def should_force_sample_turn(
    attributes: Mapping[str, Any] | None,
    *,
    duration_ms: float = 0.0,
    has_error: bool = False,
    qa_latency_threshold_ms: float = DEFAULT_QA_LATENCY_THRESHOLD_MS,
    matrix_latency_threshold_ms: float = DEFAULT_MATRIX_LATENCY_THRESHOLD_MS,
) -> tuple[bool, str]:
    """Evaluate 100%-capture anomaly rules shared across head and tail sampling."""
    attrs = attributes or {}

    if has_error or bool(attrs.get("error.type")) or attrs.get("status_code") == "ERROR":
        return True, "error"

    if attrs.get("bacen.verifier_passed") is False:
        return True, "verifier_failed"

    if attrs.get("bacen.degraded_mode") is True:
        return True, "degraded_mode"

    guardrail_action = attrs.get("bacen.guardrail_action")
    if isinstance(guardrail_action, str) and guardrail_action not in {"", "allow"}:
        return True, "guardrail_event"

    live_api_status = attrs.get("bacen.live_api_status")
    if isinstance(live_api_status, str) and live_api_status in LIVE_API_ERROR_STATUSES:
        return True, "live_api_error"

    effective_duration = duration_ms
    attr_duration = attrs.get("bacen.duration_ms")
    if isinstance(attr_duration, (int, float)) and float(attr_duration) > effective_duration:
        effective_duration = float(attr_duration)

    intent = str(attrs.get("bacen.intent", ""))
    latency_limit = (
        matrix_latency_threshold_ms if intent in MATRIX_INTENTS else qa_latency_threshold_ms
    )
    if effective_duration > latency_limit:
        return True, "high_latency"

    return False, "nominal"


class BacenPrioritySampler(Sampler):
    """OTel Sampler ensuring 100% capture on anomalies and configurable ratio on nominal turns."""

    def __init__(
        self,
        nominal_ratio: float = 0.25,
        *,
        qa_latency_threshold_ms: float = DEFAULT_QA_LATENCY_THRESHOLD_MS,
        matrix_latency_threshold_ms: float = DEFAULT_MATRIX_LATENCY_THRESHOLD_MS,
    ) -> None:
        if not 0.0 <= nominal_ratio <= 1.0:
            raise ValueError(f"nominal_ratio must be in [0.0, 1.0], got {nominal_ratio}.")
        self._nominal_ratio = nominal_ratio
        self._qa_latency_threshold_ms = qa_latency_threshold_ms
        self._matrix_latency_threshold_ms = matrix_latency_threshold_ms
        self._nominal_sampler: Sampler = ParentBased(root=TraceIdRatioBased(nominal_ratio))

    @property
    def nominal_ratio(self) -> float:
        return self._nominal_ratio

    def should_sample(
        self,
        parent_context: Context | None,
        trace_id: int,
        name: str,
        kind: SpanKind | None = None,
        attributes: Attributes = None,
        links: Sequence[Link] | None = None,
        trace_state: TraceState | None = None,
    ) -> SamplingResult:
        force, reason = should_force_sample_turn(
            attributes,
            qa_latency_threshold_ms=self._qa_latency_threshold_ms,
            matrix_latency_threshold_ms=self._matrix_latency_threshold_ms,
        )
        if force:
            return SamplingResult(
                decision=Decision.RECORD_AND_SAMPLE,
                attributes={"bacen.sampling_reason": reason},
                trace_state=trace_state,
            )

        return self._nominal_sampler.should_sample(
            parent_context=parent_context,
            trace_id=trace_id,
            name=name,
            kind=kind,
            attributes=attributes,
            links=links,
            trace_state=trace_state,
        )

    def get_description(self) -> str:
        return (
            f"BacenPrioritySampler(nominal_ratio={self._nominal_ratio}, "
            f"qa_ms={self._qa_latency_threshold_ms}, matrix_ms={self._matrix_latency_threshold_ms})"
        )


def get_sampler_for_target(
    deployment_target: str,
    deployment_env: str,
    *,
    nominal_ratio: float | None = None,
) -> Sampler:
    """Select the target-appropriate OTel sampler per OBS-TRACE-006/007.

    - `cloud_run`: emits 100% (`ALWAYS_ON`) to the co-located OTel Collector tail sampler.
    - `agent_runtime`: applies `BacenPrioritySampler` (`1.0` in dev/staging, `0.25` in prod).
    """
    if deployment_target == "cloud_run":
        return ALWAYS_ON

    resolved_ratio = (
        nominal_ratio
        if nominal_ratio is not None
        else (1.0 if deployment_env in {"dev", "staging"} else 0.25)
    )
    return BacenPrioritySampler(nominal_ratio=resolved_ratio)
