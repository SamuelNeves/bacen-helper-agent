"""Security guardrails package for bacen-helper-agent (SPEC-04 GUARD-*)."""

from __future__ import annotations

from bacen_helper_agent.guardrails.credential_scanner import (
    CREDENTIAL_MASK,
    PII_MASK,
    CredentialScanResult,
    scan_for_credentials,
    scrub_sensitive_egress,
)
from bacen_helper_agent.guardrails.evidence_sanitizer import (
    DEFAULT_MAX_EVIDENCE_CHARS,
    TRUNCATION_MARKER,
    SanitizedEvidence,
    sanitize_external_evidence,
)
from bacen_helper_agent.guardrails.model_armor import (
    ModelArmorAction,
    ModelArmorCheckpoint,
    ModelArmorClient,
    ModelArmorMode,
    ModelArmorScreenResult,
)
from bacen_helper_agent.guardrails.plugin import (
    CANONICAL_AGENT_TOOL_ACL,
    MAX_INPUT_TOKENS,
    PER_AGENT_TOOL_CAPS,
    BacenGuardrailPlugin,
    FallbackContent,
    FallbackLlmResponse,
    FallbackPart,
    detect_language_fast,
    extract_text_from_content,
    make_llm_response,
    make_text_content,
)

__all__ = [
    "CANONICAL_AGENT_TOOL_ACL",
    "CREDENTIAL_MASK",
    "DEFAULT_MAX_EVIDENCE_CHARS",
    "MAX_INPUT_TOKENS",
    "PER_AGENT_TOOL_CAPS",
    "PII_MASK",
    "TRUNCATION_MARKER",
    "BacenGuardrailPlugin",
    "CredentialScanResult",
    "FallbackContent",
    "FallbackLlmResponse",
    "FallbackPart",
    "ModelArmorAction",
    "ModelArmorCheckpoint",
    "ModelArmorClient",
    "ModelArmorMode",
    "ModelArmorScreenResult",
    "SanitizedEvidence",
    "detect_language_fast",
    "extract_text_from_content",
    "make_llm_response",
    "make_text_content",
    "sanitize_external_evidence",
    "scan_for_credentials",
    "scrub_sensitive_egress",
]
