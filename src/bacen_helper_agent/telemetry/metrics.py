"""Bounded-cardinality OpenTelemetry metric registry (SPEC-05 Section 4.1 OBS-SLO-001)."""

from __future__ import annotations

from collections.abc import Mapping

from opentelemetry import metrics as otel_metrics
from opentelemetry.metrics import Counter, Histogram, Meter

MetricLabelValue = str | bool | int | float

TURN_DURATION_BUCKETS: tuple[float, ...] = (
    0.5,
    1.0,
    2.0,
    4.0,
    6.0,
    8.0,
    12.0,
    16.0,
    22.0,
    30.0,
    45.0,
    60.0,
)

# High-cardinality and sensitive keys strictly forbidden on OTel metrics (OBS-SLO-001).
FORBIDDEN_METRIC_LABELS: frozenset[str] = frozenset(
    {
        "trace_id",
        "span_id",
        "session_id",
        "session_id_hash",
        "principal_pseudonym",
        "user_id",
        "raw_prompt",
        "prompt",
        "response",
        "query",
        "corpus_version",
        "email",
        "cpf",
        "cnpj",
    }
)

# Exact bounded label allowlist for all 16 canonical SPEC-05 metrics.
ALLOWED_METRIC_LABELS: dict[str, frozenset[str]] = {
    "bacen.turn.duration": frozenset({"deployment_target", "intent", "degraded_mode", "status"}),
    "bacen.turn.requests": frozenset({"deployment_target", "intent", "language", "status"}),
    "gen_ai.client.token.usage": frozenset(
        {
            "gen_ai.provider.name",
            "gen_ai.request.model",
            "gen_ai.token.type",
            "gen_ai.agent.name",
        }
    ),
    "bacen.turn.estimated_cost_usd": frozenset({"deployment_target", "intent", "model_tier"}),
    "bacen.budget.spend_usd_total": frozenset({"deployment_target", "environment"}),
    "bacen.rag.retrieval.requests": frozenset({"domain", "hit"}),
    "bacen.rag.retrieval.top_score": frozenset({"domain"}),
    "bacen.verifier.outcomes": frozenset({"outcome"}),
    "bacen.verifier.iterations": frozenset({"passed"}),
    "bacen.tool.calls": frozenset({"gen_ai.tool.name", "status"}),
    "bacen.tool.duration": frozenset({"gen_ai.tool.name", "status"}),
    "bacen.live_api.cache": frozenset({"result"}),
    "bacen.live_api.circuit_breaker.trips": frozenset({"state"}),
    "bacen.guardrail.events": frozenset({"stage", "action", "category"}),
    "bacen.redaction.matches": frozenset({"surface", "category"}),
    "bacen.telemetry.export.dropped": frozenset({"signal", "reason"}),
}

CANONICAL_METRIC_NAMES: tuple[str, ...] = tuple(ALLOWED_METRIC_LABELS.keys())

MAX_LABEL_VALUE_LENGTH = 128


def validate_metric_labels(
    metric_name: str,
    labels: Mapping[str, MetricLabelValue],
) -> dict[str, MetricLabelValue]:
    """Enforce bounded metric cardinality by rejecting high-cardinality or unlisted label keys."""
    allowed = ALLOWED_METRIC_LABELS.get(metric_name)
    validated: dict[str, MetricLabelValue] = {}

    for key, value in labels.items():
        if key in FORBIDDEN_METRIC_LABELS:
            raise ValueError(
                f"High-cardinality or sensitive label '{key}' is prohibited on metric "
                f"'{metric_name}' (OBS-SLO-001)."
            )
        if allowed is not None and key not in allowed:
            raise ValueError(
                f"Label '{key}' is not in the bounded allowlist {sorted(allowed)} "
                f"for metric '{metric_name}'."
            )
        if isinstance(value, str) and len(value) > MAX_LABEL_VALUE_LENGTH:
            raise ValueError(
                f"Label '{key}' value length {len(value)} exceeds bounded cap "
                f"{MAX_LABEL_VALUE_LENGTH} on metric '{metric_name}'."
            )
        validated[key] = value

    return validated


class BacenMetricsRegistry:
    """Registry exposing all 16 canonical OTel instruments with strict label validation."""

    def __init__(self, meter: Meter | None = None) -> None:
        self._meter: Meter = meter or otel_metrics.get_meter("bacen_helper_agent.telemetry")

        self.turn_duration: Histogram = self._meter.create_histogram(
            name="bacen.turn.duration",
            unit="s",
            description="End-to-end advisory turn latency.",
        )
        self.turn_requests: Counter = self._meter.create_counter(
            name="bacen.turn.requests",
            unit="{request}",
            description="Total advisory turn requests by intent, language, and status.",
        )
        self.genai_token_usage: Histogram = self._meter.create_histogram(
            name="gen_ai.client.token.usage",
            unit="{token}",
            description="Standard OTel GenAI input/output/thinking token consumption per call.",
        )
        self.turn_estimated_cost_usd: Histogram = self._meter.create_histogram(
            name="bacen.turn.estimated_cost_usd",
            unit="USD",
            description="Estimated USD cost per user turn.",
        )
        self.budget_spend_usd_total: Counter = self._meter.create_counter(
            name="bacen.budget.spend_usd_total",
            unit="USD",
            description="Cumulative estimated LLM and API spend in USD.",
        )
        self.rag_retrieval_requests: Counter = self._meter.create_counter(
            name="bacen.rag.retrieval.requests",
            unit="{query}",
            description="RAG search executions and threshold hit classification.",
        )
        self.rag_retrieval_top_score: Histogram = self._meter.create_histogram(
            name="bacen.rag.retrieval.top_score",
            unit="1",
            description="Top-1 hybrid retrieval score distribution (0.0..1.0).",
        )
        self.verifier_outcomes: Counter = self._meter.create_counter(
            name="bacen.verifier.outcomes",
            unit="{evaluation}",
            description="Final citation and vigencia verification outcome per turn.",
        )
        self.verifier_iterations: Histogram = self._meter.create_histogram(
            name="bacen.verifier.iterations",
            unit="{iteration}",
            description="Number of verification_refinement_loop iterations executed.",
        )
        self.tool_calls: Counter = self._meter.create_counter(
            name="bacen.tool.calls",
            unit="{call}",
            description="Canonical tool invocation count by tool name and status.",
        )
        self.tool_duration: Histogram = self._meter.create_histogram(
            name="bacen.tool.duration",
            unit="s",
            description="Per-tool execution latency in seconds.",
        )
        self.live_api_cache: Counter = self._meter.create_counter(
            name="bacen.live_api.cache",
            unit="{lookup}",
            description="BCB live normative API cache hit/miss/stale_fallback counts.",
        )
        self.live_api_circuit_breaker_trips: Counter = self._meter.create_counter(
            name="bacen.live_api.circuit_breaker.trips",
            unit="{trip}",
            description="Circuit-breaker state transitions for lookup_bcb_normativo_live.",
        )
        self.guardrail_events: Counter = self._meter.create_counter(
            name="bacen.guardrail.events",
            unit="{event}",
            description="Model Armor and scope guardrail decisions.",
        )
        self.redaction_matches: Counter = self._meter.create_counter(
            name="bacen.redaction.matches",
            unit="{match}",
            description="Count of PII/secret redactions intercepted before export.",
        )
        self.telemetry_export_dropped: Counter = self._meter.create_counter(
            name="bacen.telemetry.export.dropped",
            unit="{record}",
            description="Telemetry records dropped due to backpressure or backend outage.",
        )

    def record_turn(
        self,
        *,
        duration_seconds: float,
        deployment_target: str,
        intent: str,
        language: str,
        status: str,
        degraded_mode: bool,
        estimated_cost_usd: float = 0.0,
        model_tier: str = "hybrid",
        environment: str = "dev",
    ) -> None:
        duration_labels = validate_metric_labels(
            "bacen.turn.duration",
            {
                "deployment_target": deployment_target,
                "intent": intent,
                "degraded_mode": str(degraded_mode).lower(),
                "status": status,
            },
        )
        request_labels = validate_metric_labels(
            "bacen.turn.requests",
            {
                "deployment_target": deployment_target,
                "intent": intent,
                "language": language,
                "status": status,
            },
        )
        self.turn_duration.record(duration_seconds, attributes=duration_labels)
        self.turn_requests.add(1, attributes=request_labels)

        if estimated_cost_usd >= 0.0:
            cost_labels = validate_metric_labels(
                "bacen.turn.estimated_cost_usd",
                {
                    "deployment_target": deployment_target,
                    "intent": intent,
                    "model_tier": model_tier,
                },
            )
            budget_labels = validate_metric_labels(
                "bacen.budget.spend_usd_total",
                {
                    "deployment_target": deployment_target,
                    "environment": environment,
                },
            )
            self.turn_estimated_cost_usd.record(estimated_cost_usd, attributes=cost_labels)
            self.budget_spend_usd_total.add(estimated_cost_usd, attributes=budget_labels)

    def record_token_usage(
        self,
        *,
        tokens: int,
        model: str,
        token_type: str,
        agent_name: str,
        provider_name: str = "gcp.vertex_ai",
    ) -> None:
        labels = validate_metric_labels(
            "gen_ai.client.token.usage",
            {
                "gen_ai.provider.name": provider_name,
                "gen_ai.request.model": model,
                "gen_ai.token.type": token_type,
                "gen_ai.agent.name": agent_name,
            },
        )
        self.genai_token_usage.record(tokens, attributes=labels)

    def record_rag_retrieval(self, *, domain: str, hit: bool, top_score: float) -> None:
        req_labels = validate_metric_labels(
            "bacen.rag.retrieval.requests",
            {"domain": domain, "hit": str(hit).lower()},
        )
        score_labels = validate_metric_labels(
            "bacen.rag.retrieval.top_score",
            {"domain": domain},
        )
        self.rag_retrieval_requests.add(1, attributes=req_labels)
        self.rag_retrieval_top_score.record(top_score, attributes=score_labels)

    def record_verifier_outcome(self, *, outcome: str, iterations: int, passed: bool) -> None:
        outcome_labels = validate_metric_labels("bacen.verifier.outcomes", {"outcome": outcome})
        iter_labels = validate_metric_labels(
            "bacen.verifier.iterations",
            {"passed": str(passed).lower()},
        )
        self.verifier_outcomes.add(1, attributes=outcome_labels)
        self.verifier_iterations.record(iterations, attributes=iter_labels)

    def record_tool_call(self, *, tool_name: str, status: str, duration_seconds: float) -> None:
        labels = validate_metric_labels(
            "bacen.tool.calls",
            {"gen_ai.tool.name": tool_name, "status": status},
        )
        self.tool_calls.add(1, attributes=labels)
        self.tool_duration.record(duration_seconds, attributes=labels)

    def record_live_api_cache(self, *, result: str) -> None:
        labels = validate_metric_labels("bacen.live_api.cache", {"result": result})
        self.live_api_cache.add(1, attributes=labels)

    def record_circuit_breaker_trip(self, *, state: str) -> None:
        labels = validate_metric_labels("bacen.live_api.circuit_breaker.trips", {"state": state})
        self.live_api_circuit_breaker_trips.add(1, attributes=labels)

    def record_guardrail_event(self, *, stage: str, action: str, category: str) -> None:
        labels = validate_metric_labels(
            "bacen.guardrail.events",
            {"stage": stage, "action": action, "category": category},
        )
        self.guardrail_events.add(1, attributes=labels)

    def record_redaction_matches(self, *, surface: str, counts: Mapping[str, int]) -> None:
        for category, count in counts.items():
            if count <= 0:
                continue
            labels = validate_metric_labels(
                "bacen.redaction.matches",
                {"surface": surface, "category": category},
            )
            self.redaction_matches.add(count, attributes=labels)

    def record_export_dropped(self, *, signal: str, reason: str, count: int = 1) -> None:
        labels = validate_metric_labels(
            "bacen.telemetry.export.dropped",
            {"signal": signal, "reason": reason},
        )
        self.telemetry_export_dropped.add(count, attributes=labels)


_DEFAULT_REGISTRY: BacenMetricsRegistry | None = None


def get_metrics_registry(meter: Meter | None = None) -> BacenMetricsRegistry:
    """Return a cached or meter-bound BacenMetricsRegistry instance."""
    global _DEFAULT_REGISTRY
    if meter is not None:
        return BacenMetricsRegistry(meter=meter)
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = BacenMetricsRegistry()
    return _DEFAULT_REGISTRY
