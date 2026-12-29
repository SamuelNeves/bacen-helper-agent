"""Zero-PII immutable compliance audit logger (SPEC-05 OBS-LOG-007/008, OBS-AC-006)."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field

from bacen_helper_agent.schemas import StrictModel
from bacen_helper_agent.telemetry.logging_config import compute_salted_sha256
from bacen_helper_agent.telemetry.redaction_processor import redact_text

AUDIT_STREAM_NAME: Literal["bacen_compliance"] = "bacen_compliance"
DEFAULT_DISCLAIMER_VERSION = "1.0.0"

GuardrailAction = Literal["allow", "block_ingress", "block_egress", "redact", "degrade"]


class ComplianceAuditRecord(StrictModel):
    """Immutable, zero-PII governance audit record routed to locked CMEK Cloud Logging & BQ."""

    audit_stream: Literal["bacen_compliance"] = AUDIT_STREAM_NAME
    audit_event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )
    trace_id: str = Field(min_length=1, max_length=64)
    principal_pseudonym: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    session_id_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    deployment_target: Literal["cloud_run", "agent_runtime"]
    language: Literal["pt-BR", "en-US"]
    intent: str = Field(min_length=1, max_length=64)
    domains_routed: list[str] = Field(default_factory=list, max_length=10)
    institution_type: str = Field(default="unknown", max_length=64)
    resolutions_cited: list[str] = Field(default_factory=list, max_length=50)
    corpus_version: str = Field(min_length=1, max_length=64)
    disclaimer_delivered: bool
    disclaimer_version: str = Field(default=DEFAULT_DISCLAIMER_VERSION, max_length=32)
    verifier_passed: bool
    verifier_iterations: int = Field(ge=0, le=3)
    degraded_mode: bool
    guardrail_action: GuardrailAction
    prompt_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    response_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")


def pseudonymize_identifier(raw_identifier: str, salt: str) -> str:
    """Derive a rotatable HMAC-SHA256 pseudonym so raw PII never enters immutable audit stores."""
    return compute_salted_sha256(raw_identifier.strip(), salt)


def build_audit_record(
    *,
    trace_id: str,
    principal_id: str,
    session_id: str,
    deployment_target: Literal["cloud_run", "agent_runtime"],
    language: Literal["pt-BR", "en-US"],
    intent: str,
    domains_routed: Sequence[str],
    institution_type: str,
    resolutions_cited: Sequence[str],
    corpus_version: str,
    disclaimer_delivered: bool,
    verifier_passed: bool,
    verifier_iterations: int,
    degraded_mode: bool,
    guardrail_action: GuardrailAction,
    prompt_text: str,
    response_text: str,
    salt: str,
    disclaimer_version: str = DEFAULT_DISCLAIMER_VERSION,
) -> ComplianceAuditRecord:
    """Construct a validated, strictly zero-PII ComplianceAuditRecord for a finalized turn."""
    clean_intent, _ = redact_text(intent)
    clean_inst, _ = redact_text(institution_type or "unknown")
    clean_corpus, _ = redact_text(corpus_version)

    dedup_domains = list(dict.fromkeys(str(d).strip() for d in domains_routed if str(d).strip()))
    dedup_norms = list(dict.fromkeys(str(n).strip() for n in resolutions_cited if str(n).strip()))

    return ComplianceAuditRecord(
        trace_id=trace_id.strip() or ("0" * 32),
        principal_pseudonym=pseudonymize_identifier(principal_id or "anonymous", salt),
        session_id_hash=pseudonymize_identifier(session_id or "ephemeral", salt),
        deployment_target=deployment_target,
        language=language,
        intent=clean_intent,
        domains_routed=dedup_domains,
        institution_type=clean_inst,
        resolutions_cited=dedup_norms,
        corpus_version=clean_corpus,
        disclaimer_delivered=disclaimer_delivered,
        disclaimer_version=disclaimer_version,
        verifier_passed=verifier_passed,
        verifier_iterations=verifier_iterations,
        degraded_mode=degraded_mode,
        guardrail_action=guardrail_action,
        prompt_sha256=compute_salted_sha256(prompt_text, salt),
        response_sha256=compute_salted_sha256(response_text, salt),
    )


def emit_compliance_audit_record(
    record: ComplianceAuditRecord,
    logger: logging.Logger | None = None,
) -> dict[str, Any]:
    """Emit an immutable bacen_compliance structured audit log entry and return its dict form."""
    target_logger = logger or logging.getLogger("bacen_helper_agent.audit")
    serialized = record.model_dump()
    target_logger.info(
        "Compliance audit record finalized",
        extra={
            "event": "compliance.audit.finalized",
            "audit_stream": AUDIT_STREAM_NAME,
            "audit_record": serialized,
            "prompt_sha256": record.prompt_sha256,
            "response_sha256": record.response_sha256,
        },
    )
    return serialized
