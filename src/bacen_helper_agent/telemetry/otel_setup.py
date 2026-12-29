"""OpenTelemetry setup, fail-closed prod privacy guard, and canonical attributes (SPEC-05)."""

from __future__ import annotations

import contextlib
import logging
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from opentelemetry import metrics as otel_metrics
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.sdk.trace.sampling import Sampler

from bacen_helper_agent.config import Settings
from bacen_helper_agent.telemetry.bq_analytics import get_bq_analytics_plugin
from bacen_helper_agent.telemetry.logging_config import configure_structured_logging
from bacen_helper_agent.telemetry.metrics import BacenMetricsRegistry
from bacen_helper_agent.telemetry.redaction_processor import (
    GEN_AI_PROVIDER_ATTR,
    GEN_AI_VERTEX_PROVIDER,
    BacenRedactionSpanProcessor,
)
from bacen_helper_agent.telemetry.sampling import get_sampler_for_target

EXIT_CODE_CONFIG_ERROR = 78  # EX_CONFIG (OBS-LOG-005 / OBS-AC-004)

# All 13 mandatory custom bacen.* span attributes (SPEC-05 Section 2.3 C).
BACEN_SPAN_ATTRIBUTES: tuple[str, ...] = (
    "bacen.deployment_target",
    "bacen.language",
    "bacen.intent",
    "bacen.domains_routed",
    "bacen.institution_type",
    "bacen.resolutions_cited_count",
    "bacen.verifier_iterations",
    "bacen.verifier_passed",
    "bacen.degraded_mode",
    "bacen.live_api_status",
    "bacen.live_api_cache_hit",
    "bacen.corpus_version",
    "bacen.guardrail_action",
)

_LOGGER = logging.getLogger("bacen_helper_agent.telemetry.otel_setup")


def enforce_prod_privacy_guard(settings: Settings) -> None:
    """Abort startup with exit code 78 if prod prompt logging or span capture is enabled."""
    try:
        settings.validate_prod_privacy_invariants()
    except RuntimeError as exc:
        _LOGGER.critical(
            "Fatal privacy configuration violation (OBS-AC-004): %s",
            str(exc),
        )
        sys.exit(EXIT_CODE_CONFIG_ERROR)


def build_bacen_turn_attributes(
    *,
    deployment_target: str,
    language: str,
    intent: str,
    domains_routed: Sequence[str],
    institution_type: str,
    resolutions_cited_count: int,
    verifier_iterations: int,
    verifier_passed: bool,
    degraded_mode: bool,
    live_api_status: str,
    live_api_cache_hit: bool,
    corpus_version: str,
    guardrail_action: str,
) -> dict[str, Any]:
    """Build a complete dictionary containing all 13 canonical bacen.* span attributes."""
    return {
        GEN_AI_PROVIDER_ATTR: GEN_AI_VERTEX_PROVIDER,
        "bacen.deployment_target": deployment_target,
        "bacen.language": language,
        "bacen.intent": intent,
        "bacen.domains_routed": list(domains_routed),
        "bacen.institution_type": institution_type,
        "bacen.resolutions_cited_count": resolutions_cited_count,
        "bacen.verifier_iterations": verifier_iterations,
        "bacen.verifier_passed": verifier_passed,
        "bacen.degraded_mode": degraded_mode,
        "bacen.live_api_status": live_api_status,
        "bacen.live_api_cache_hit": live_api_cache_hit,
        "bacen.corpus_version": corpus_version,
        "bacen.guardrail_action": guardrail_action,
    }


class FailOpenSpanExporter(SpanExporter):
    """Wraps an OTel SpanExporter to ensure backend failures never fail or stall turns."""

    def __init__(
        self,
        delegate: SpanExporter,
        metrics_registry: BacenMetricsRegistry | None = None,
    ) -> None:
        self._delegate = delegate
        self._metrics = metrics_registry

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            result = self._delegate.export(spans)
        except Exception as exc:
            if self._metrics is not None:
                self._metrics.record_export_dropped(
                    signal="trace",
                    reason=type(exc).__name__,
                    count=len(spans),
                )
            return SpanExportResult.FAILURE

        if result != SpanExportResult.SUCCESS and self._metrics is not None:
            self._metrics.record_export_dropped(
                signal="trace",
                reason="exporter_failure",
                count=len(spans),
            )
        return result

    def shutdown(self) -> None:
        with contextlib.suppress(Exception):
            self._delegate.shutdown()

    def force_flush(self, timeout_millis: int = 5000) -> bool:
        try:
            return bool(self._delegate.force_flush(timeout_millis))
        except Exception:
            return False


@dataclass(slots=True)
class TelemetryHandle:
    """Active telemetry components returned by setup_telemetry."""

    tracer_provider: TracerProvider
    meter_provider: MeterProvider
    redaction_processor: BacenRedactionSpanProcessor
    metrics: BacenMetricsRegistry
    sampler: Sampler
    bq_plugin: Any | None
    logger: logging.Logger

    def shutdown(self) -> None:
        """Flush and shut down providers fail-open."""
        with contextlib.suppress(Exception):
            self.tracer_provider.shutdown()
        with contextlib.suppress(Exception):
            self.meter_provider.shutdown()


def setup_telemetry(
    settings: Settings,
    *,
    service_version: str = "0.1.0",
    export_to_otlp: bool | None = None,
    span_exporter: SpanExporter | None = None,
    register_global: bool = False,
) -> TelemetryHandle:
    """Initialize OTel tracing, metrics, structured logging, and privacy/redaction guards.

    Enforces OBS-AC-004 fail-closed startup check (`sys.exit(78)` in prod if prompt logging
    or span message capture is enabled).
    """
    enforce_prod_privacy_guard(settings)

    resource = Resource.create(
        {
            "service.name": "bacen-helper-agent",
            "service.version": service_version,
            "deployment.environment.name": settings.deployment_env,
            "bacen.deployment_target": settings.deployment_target,
        }
    )

    should_export_otlp = (
        export_to_otlp
        if export_to_otlp is not None
        else (settings.agent_test_mode != "deterministic_mock")
    )

    metric_readers: list[PeriodicExportingMetricReader] = []
    if should_export_otlp:
        try:
            otlp_metric_exporter = OTLPMetricExporter(
                endpoint=settings.otel_exporter_otlp_endpoint,
                timeout=5,
            )
            metric_readers.append(
                PeriodicExportingMetricReader(
                    exporter=otlp_metric_exporter,
                    export_interval_millis=30_000,
                    export_timeout_millis=5_000,
                )
            )
        except Exception as exc:
            _LOGGER.warning("OTLP metric exporter init skipped fail-open: %s", type(exc).__name__)

    meter_provider = MeterProvider(resource=resource, metric_readers=metric_readers)
    meter = meter_provider.get_meter("bacen_helper_agent.telemetry", version=service_version)
    metrics_registry = BacenMetricsRegistry(meter=meter)

    def _on_redaction(surface: str, counts: dict[str, int]) -> None:
        metrics_registry.record_redaction_matches(surface=surface, counts=counts)

    logger = configure_structured_logging(
        settings,
        service_version=service_version,
        on_redaction=_on_redaction,
    )

    sampler = get_sampler_for_target(settings.deployment_target, settings.deployment_env)
    tracer_provider = TracerProvider(resource=resource, sampler=sampler)

    redaction_processor = BacenRedactionSpanProcessor(on_redaction=_on_redaction)
    tracer_provider.add_span_processor(redaction_processor)

    if span_exporter is not None:
        tracer_provider.add_span_processor(
            SimpleSpanProcessor(FailOpenSpanExporter(span_exporter, metrics_registry))
        )
    elif should_export_otlp:
        try:
            otlp_span_exporter = OTLPSpanExporter(
                endpoint=settings.otel_exporter_otlp_endpoint,
                timeout=5,
            )
            tracer_provider.add_span_processor(
                BatchSpanProcessor(
                    FailOpenSpanExporter(otlp_span_exporter, metrics_registry),
                    max_queue_size=2048,
                    schedule_delay_millis=2000,
                    max_export_batch_size=256,
                    export_timeout_millis=5000,
                )
            )
        except Exception as exc:
            metrics_registry.record_export_dropped(signal="trace", reason=type(exc).__name__)
            logger.warning("OTLP span exporter init skipped fail-open: %s", type(exc).__name__)

    if register_global:
        trace.set_tracer_provider(tracer_provider)
        otel_metrics.set_meter_provider(meter_provider)

    bq_plugin = get_bq_analytics_plugin(settings)

    return TelemetryHandle(
        tracer_provider=tracer_provider,
        meter_provider=meter_provider,
        redaction_processor=redaction_processor,
        metrics=metrics_registry,
        sampler=sampler,
        bq_plugin=bq_plugin,
        logger=logger,
    )
