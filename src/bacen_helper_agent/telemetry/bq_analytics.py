"""ADK BigQueryAgentAnalyticsPlugin wiring, CMEK DDL, and weekly drift SQL (SPEC-05 OBS-BQ-*)."""

from __future__ import annotations

import logging
from typing import Any

from bacen_helper_agent.config import Settings
from bacen_helper_agent.telemetry.logging_config import compute_salted_sha256
from bacen_helper_agent.telemetry.redaction_processor import redact_mapping

_LOGGER = logging.getLogger("bacen_helper_agent.telemetry.bq_analytics")

_BQ_RAW_CONTENT_FIELDS: frozenset[str] = frozenset(
    {
        "prompt",
        "raw_prompt",
        "user_prompt",
        "response",
        "raw_response",
        "llm_response",
        "content",
    }
)

# Canonical BigQuery CMEK DDL statements in southamerica-east1 (SPEC-05 OBS-BQ-002 / OBS-BQ-003).
BQ_ADVISORY_TURN_SUMMARY_DDL = """
CREATE TABLE IF NOT EXISTS `bacen_telemetry.advisory_turn_summary` (
  turn_timestamp          TIMESTAMP NOT NULL,
  trace_id                STRING NOT NULL,
  session_id_hash         STRING NOT NULL,
  deployment_target       STRING NOT NULL,
  language                STRING NOT NULL,
  intent                  STRING NOT NULL,
  domains_routed          ARRAY<STRING>,
  institution_type        STRING NOT NULL,
  corpus_version          STRING NOT NULL,
  resolutions_cited       ARRAY<STRING>,
  resolutions_cited_count INT64 NOT NULL,
  unknown_norms_mentioned ARRAY<STRING>,
  verifier_iterations     INT64 NOT NULL,
  verifier_passed         BOOL NOT NULL,
  degraded_mode           BOOL NOT NULL,
  live_api_status         STRING NOT NULL,
  live_api_cache_hit      BOOL,
  guardrail_action        STRING NOT NULL,
  total_input_tokens      INT64 NOT NULL,
  total_output_tokens     INT64 NOT NULL,
  estimated_cost_usd      FLOAT64 NOT NULL,
  latency_ms              INT64 NOT NULL,
  disclaimer_delivered    BOOL NOT NULL
)
PARTITION BY DATE(turn_timestamp)
CLUSTER BY intent, verifier_passed, corpus_version
OPTIONS (
  require_partition_filter = true,
  partition_expiration_days = 90,
  kms_key_name = 'projects/PROJECT_ID/locations/southamerica-east1/keyRings/bacen-telemetry-kr/cryptoKeys/bq-cmek'
);
""".strip()

BQ_COMPLIANCE_AUDIT_LOG_DDL = """
CREATE TABLE IF NOT EXISTS `bacen_telemetry.compliance_audit_log` (
  audit_event_id          STRING NOT NULL,
  timestamp_utc           TIMESTAMP NOT NULL,
  trace_id                STRING NOT NULL,
  principal_pseudonym     STRING NOT NULL,
  session_id_hash         STRING NOT NULL,
  deployment_target       STRING NOT NULL,
  language                STRING NOT NULL,
  intent                  STRING NOT NULL,
  domains_routed          ARRAY<STRING>,
  institution_type        STRING NOT NULL,
  resolutions_cited       ARRAY<STRING>,
  corpus_version          STRING NOT NULL,
  disclaimer_delivered    BOOL NOT NULL,
  disclaimer_version      STRING NOT NULL,
  verifier_passed         BOOL NOT NULL,
  verifier_iterations     INT64 NOT NULL,
  degraded_mode           BOOL NOT NULL,
  guardrail_action        STRING NOT NULL,
  prompt_sha256           STRING NOT NULL,
  response_sha256         STRING NOT NULL
)
PARTITION BY DATE(timestamp_utc)
CLUSTER BY intent, verifier_passed, corpus_version
OPTIONS (
  require_partition_filter = true,
  partition_expiration_days = 365,
  kms_key_name = 'projects/PROJECT_ID/locations/southamerica-east1/keyRings/bacen-telemetry-kr/cryptoKeys/bq-cmek'
);
""".strip()

# Four scheduled weekly quality drift detection SQL queries (SPEC-05 OBS-BQ-004).
BQ_DRIFT_QUERIES: dict[str, str] = {
    "verifier_pass_rate_drift": """
WITH windowed AS (
  SELECT
    IF(turn_timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY), 'current_7d', 'prior_7d') AS period,
    intent,
    COUNT(*) AS total_turns,
    SAFE_DIVIDE(COUNTIF(verifier_passed), COUNT(*)) AS pass_rate,
    SAFE_DIVIDE(COUNTIF(degraded_mode), COUNT(*)) AS degraded_rate
  FROM `bacen_telemetry.advisory_turn_summary`
  WHERE DATE(turn_timestamp) >= DATE_SUB(CURRENT_DATE(), INTERVAL 14 DAY)
    AND guardrail_action = 'allow'
    AND intent != 'out_of_scope'
  GROUP BY period, intent
)
SELECT
  c.intent,
  c.total_turns AS current_turns,
  ROUND(c.pass_rate, 4) AS current_pass_rate,
  ROUND(p.pass_rate, 4) AS prior_pass_rate,
  ROUND(c.pass_rate - p.pass_rate, 4) AS pass_rate_delta,
  ROUND(c.degraded_rate, 4) AS current_degraded_rate,
  (c.pass_rate < 0.98 OR (p.pass_rate - c.pass_rate) > 0.02) AS drift_alert
FROM windowed c
LEFT JOIN windowed p
  ON c.intent = p.intent AND p.period = 'prior_7d'
WHERE c.period = 'current_7d';
""".strip(),
    "unknown_norms_spike": """
SELECT
  norm_id,
  COUNT(*) AS mention_count,
  COUNT(DISTINCT session_id_hash) AS distinct_sessions,
  MAX(corpus_version) AS latest_corpus_version,
  COUNT(*) >= 5 AS corpus_refresh_required
FROM `bacen_telemetry.advisory_turn_summary`,
  UNNEST(unknown_norms_mentioned) AS norm_id
WHERE DATE(turn_timestamp) >= DATE_SUB(CURRENT_DATE(), INTERVAL 7 DAY)
GROUP BY norm_id
HAVING mention_count >= 3
ORDER BY mention_count DESC;
""".strip(),
    "latency_cost_regression": """
WITH stats AS (
  SELECT
    IF(turn_timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY), 'current_7d', 'prior_7d') AS period,
    intent,
    deployment_target,
    APPROX_QUANTILES(latency_ms, 100)[OFFSET(95)] AS p95_latency_ms,
    AVG(estimated_cost_usd) AS avg_cost_usd,
    AVG(total_input_tokens + total_output_tokens) AS avg_total_tokens
  FROM `bacen_telemetry.advisory_turn_summary`
  WHERE DATE(turn_timestamp) >= DATE_SUB(CURRENT_DATE(), INTERVAL 14 DAY)
    AND guardrail_action = 'allow'
  GROUP BY period, intent, deployment_target
)
SELECT
  c.intent,
  c.deployment_target,
  c.p95_latency_ms AS current_p95_ms,
  p.p95_latency_ms AS prior_p95_ms,
  ROUND(SAFE_DIVIDE(c.p95_latency_ms - p.p95_latency_ms, p.p95_latency_ms), 4) AS latency_pct_change,
  ROUND(c.avg_cost_usd, 5) AS current_avg_cost_usd,
  ROUND(p.avg_cost_usd, 5) AS prior_avg_cost_usd,
  ROUND(SAFE_DIVIDE(c.avg_cost_usd - p.avg_cost_usd, p.avg_cost_usd), 4) AS cost_pct_change,
  (SAFE_DIVIDE(c.p95_latency_ms - p.p95_latency_ms, p.p95_latency_ms) > 0.15
   OR SAFE_DIVIDE(c.avg_cost_usd - p.avg_cost_usd, p.avg_cost_usd) > 0.20) AS regression_alert
FROM stats c
JOIN stats p
  ON c.intent = p.intent
  AND c.deployment_target = p.deployment_target
  AND p.period = 'prior_7d'
WHERE c.period = 'current_7d';
""".strip(),
    "degraded_live_api_fallback": """
SELECT
  DATE(turn_timestamp) AS turn_date,
  deployment_target,
  COUNT(*) AS total_turns,
  SAFE_DIVIDE(COUNTIF(degraded_mode), COUNT(*)) AS degraded_rate,
  SAFE_DIVIDE(
    COUNTIF(live_api_status IN ('timeout', 'http_error', 'circuit_open')),
    NULLIF(COUNTIF(live_api_status != 'skipped'), 0)
  ) AS live_api_error_rate,
  SAFE_DIVIDE(
    COUNTIF(live_api_cache_hit = TRUE),
    NULLIF(COUNTIF(live_api_status != 'skipped'), 0)
  ) AS live_api_cache_hit_rate,
  (SAFE_DIVIDE(COUNTIF(degraded_mode), COUNT(*)) > 0.02
   OR SAFE_DIVIDE(
        COUNTIF(live_api_status IN ('timeout', 'http_error', 'circuit_open')),
        NULLIF(COUNTIF(live_api_status != 'skipped'), 0)
      ) > 0.10) AS fallback_drift_alert
FROM `bacen_telemetry.advisory_turn_summary`
WHERE DATE(turn_timestamp) >= DATE_SUB(CURRENT_DATE(), INTERVAL 7 DAY)
  AND guardrail_action = 'allow'
GROUP BY turn_date, deployment_target
ORDER BY turn_date DESC, deployment_target;
""".strip(),
}


def sanitize_bq_row(
    row: dict[str, Any],
    *,
    log_prompt_content: bool = False,
    salt: str = "dev-only-non-secret-salt",
) -> dict[str, Any]:
    """Pre-write BigQuery row sanitizer stripping raw content and scrubbing PII/secrets."""
    working = dict(row)
    if not log_prompt_content:
        for field in _BQ_RAW_CONTENT_FIELDS:
            raw_val = working.pop(field, None)
            if isinstance(raw_val, str) and raw_val:
                if "prompt" in field:
                    working.setdefault("prompt_sha256", compute_salted_sha256(raw_val, salt))
                elif "response" in field:
                    working.setdefault("response_sha256", compute_salted_sha256(raw_val, salt))
                else:
                    working.setdefault("content_sha256", compute_salted_sha256(raw_val, salt))

    scrubbed, _ = redact_mapping(working)
    return scrubbed


def get_bq_analytics_plugin(settings: Settings) -> Any | None:
    """Return configured ADK BigQueryAgentAnalyticsPlugin when enabled, else None.

    Enforces OBS-ARCH-005 (fail-open) and OBS-BQ-001 (disabled in offline/unit mode).
    """
    if (
        not settings.enable_bq_analytics
        or settings.agent_test_mode == "deterministic_mock"
        or not settings.gcp_project_id.strip()
    ):
        return None

    try:
        from google.adk.plugins.bigquery_agent_analytics_plugin import (
            BigQueryAgentAnalyticsPlugin,
            BigQueryLoggerConfig,
        )
    except ImportError:
        _LOGGER.warning(
            "BigQueryAgentAnalyticsPlugin requested but google-adk[bigquery-analytics] "
            "is not installed; continuing without BigQuery analytics (OBS-ARCH-005)."
        )
        return None

    batch_size = 50 if settings.deployment_env == "prod" else 1
    config_kwargs: dict[str, Any] = {
        "enabled": True,
        "batch_size": batch_size,
        "shutdown_timeout": 10.0,
        "log_multi_modal_content": False,
    }
    if not settings.log_prompt_content:
        config_kwargs["event_denylist"] = ["USER_MESSAGE_RECEIVED", "LLM_REQUEST", "LLM_RESPONSE"]

    try:
        bq_config = BigQueryLoggerConfig(**config_kwargs)
        return BigQueryAgentAnalyticsPlugin(
            project_id=settings.gcp_project_id,
            dataset_id=settings.bq_dataset_id,
            table_id="agent_events",
            config=bq_config,
        )
    except Exception as exc:
        _LOGGER.warning(
            "Failed to initialize BigQueryAgentAnalyticsPlugin; continuing fail-open: %s",
            type(exc).__name__,
        )
        return None
