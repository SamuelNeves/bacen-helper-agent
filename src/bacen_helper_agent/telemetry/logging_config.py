"""Structured Cloud Logging JSON formatter with trace correlation (SPEC-05 OBS-LOG-001/002)."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from opentelemetry import trace

from bacen_helper_agent.config import Settings
from bacen_helper_agent.telemetry.redaction_processor import (
    BacenRedactionLogFilter,
    redact_mapping,
    redact_text,
)

_SEVERITY_MAP: dict[int, str] = {
    logging.DEBUG: "DEBUG",
    logging.INFO: "INFO",
    logging.WARNING: "WARNING",
    logging.ERROR: "ERROR",
    logging.CRITICAL: "CRITICAL",
}

_FORBIDDEN_RAW_CONTENT_KEYS: frozenset[str] = frozenset(
    {
        "raw_prompt",
        "user_prompt",
        "prompt_text",
        "raw_response",
        "llm_response",
        "response_text",
        "retrieved_excerpts",
    }
)


def compute_salted_sha256(content: str, salt: str) -> str:
    """Compute keyed HMAC-SHA256 hex digest for privacy-safe content correlation (OBS-LOG-005)."""
    return hmac.new(
        key=salt.encode("utf-8"),
        msg=content.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()


class CloudLoggingJsonFormatter(logging.Formatter):
    """Single-line UTF-8 Cloud Logging JSON formatter with OTel trace correlation & redaction."""

    def __init__(
        self,
        *,
        gcp_project_id: str = "",
        service_name: str = "bacen-helper-agent",
        service_version: str = "0.1.0",
        log_prompt_content: bool = False,
        telemetry_hash_salt: str = "dev-only-non-secret-salt",
    ) -> None:
        super().__init__()
        self._gcp_project_id = gcp_project_id.strip()
        self._service_name = service_name
        self._service_version = service_version
        self._log_prompt_content = log_prompt_content
        self._telemetry_hash_salt = telemetry_hash_salt

    def _extract_trace_fields(self) -> dict[str, Any]:
        span = trace.get_current_span()
        span_ctx = span.get_span_context()
        if not span_ctx.is_valid:
            return {}

        trace_id_hex = f"{span_ctx.trace_id:032x}"
        span_id_hex = f"{span_ctx.span_id:016x}"
        trace_resource = (
            f"projects/{self._gcp_project_id}/traces/{trace_id_hex}"
            if self._gcp_project_id
            else trace_id_hex
        )
        return {
            "logging.googleapis.com/trace": trace_resource,
            "logging.googleapis.com/spanId": span_id_hex,
            "logging.googleapis.com/trace_sampled": bool(span_ctx.trace_flags.sampled),
        }

    def format(self, record: logging.LogRecord) -> str:
        timestamp = (
            datetime.fromtimestamp(record.created, tz=UTC).isoformat().replace("+00:00", "Z")
        )
        severity = _SEVERITY_MAP.get(record.levelno, "DEFAULT")

        raw_message = record.getMessage()
        message, msg_counts = redact_text(raw_message)

        prior_applied = bool(record.__dict__.get("redaction_applied", False))
        prior_categories_raw = record.__dict__.get("redaction_categories", [])
        categories: set[str] = (
            {str(c) for c in prior_categories_raw}
            if isinstance(prior_categories_raw, list)
            else set()
        )
        categories.update(msg_counts.keys())

        payload: dict[str, Any] = {
            "timestamp": timestamp,
            "severity": severity,
            "event": str(record.__dict__.get("event", record.name)),
            "message": message,
            "serviceContext": {
                "service": self._service_name,
                "version": self._service_version,
            },
        }
        payload.update(self._extract_trace_fields())

        for structured_key in ("bacen", "metrics", "audit_record"):
            structured_val = record.__dict__.get(structured_key)
            if isinstance(structured_val, dict):
                scrubbed_dict, sub_counts = redact_mapping(structured_val)
                if not self._log_prompt_content:
                    for forbidden in _FORBIDDEN_RAW_CONTENT_KEYS:
                        scrubbed_dict.pop(forbidden, None)
                payload[structured_key] = scrubbed_dict
                categories.update(sub_counts.keys())

        audit_stream = record.__dict__.get("audit_stream")
        if isinstance(audit_stream, str) and audit_stream:
            payload["audit_stream"] = audit_stream

        privacy: dict[str, Any] = {
            "log_prompt_content": self._log_prompt_content,
            "redaction_applied": prior_applied or bool(categories),
            "redaction_categories": sorted(categories),
        }

        prompt_sha256 = record.__dict__.get("prompt_sha256")
        if isinstance(prompt_sha256, str) and prompt_sha256:
            privacy["prompt_sha256"] = prompt_sha256
        elif isinstance(record.__dict__.get("prompt_text"), str):
            privacy["prompt_sha256"] = compute_salted_sha256(
                str(record.__dict__["prompt_text"]),
                self._telemetry_hash_salt,
            )

        response_sha256 = record.__dict__.get("response_sha256")
        if isinstance(response_sha256, str) and response_sha256:
            privacy["response_sha256"] = response_sha256
        elif isinstance(record.__dict__.get("response_text"), str):
            privacy["response_sha256"] = compute_salted_sha256(
                str(record.__dict__["response_text"]),
                self._telemetry_hash_salt,
            )

        payload["privacy"] = privacy

        if record.exc_info:
            exc_text = self.formatException(record.exc_info)
            clean_exc, exc_counts = redact_text(exc_text)
            payload["exception"] = clean_exc
            if exc_counts:
                categories.update(exc_counts.keys())
                privacy["redaction_applied"] = True
                privacy["redaction_categories"] = sorted(categories)

        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_structured_logging(
    settings: Settings,
    *,
    service_version: str = "0.1.0",
    logger_name: str = "bacen_helper_agent",
    level: int = logging.INFO,
    on_redaction: Callable[[str, dict[str, int]], None] | None = None,
) -> logging.Logger:
    """Configure single-line Cloud Logging JSON stdout output with mandatory PII redaction."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(level)
    logger.propagate = False

    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setLevel(level)
    handler.addFilter(BacenRedactionLogFilter(on_redaction=on_redaction))
    handler.setFormatter(
        CloudLoggingJsonFormatter(
            gcp_project_id=settings.gcp_project_id,
            service_name="bacen-helper-agent",
            service_version=service_version,
            log_prompt_content=settings.log_prompt_content,
            telemetry_hash_salt=settings.telemetry_hash_salt,
        )
    )

    logger.handlers.clear()
    logger.addHandler(handler)
    return logger
