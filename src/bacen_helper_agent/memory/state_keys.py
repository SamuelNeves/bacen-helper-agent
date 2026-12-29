"""Canonical ADK Session.state key constants and prefix invariants (SPEC-03 MEM-STATE-*)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, Literal

# ADK prefix constants (MEM-STATE-001)
TEMP_PREFIX: Final[str] = "temp:"
USER_PREFIX: Final[str] = "user:"
APP_PREFIX: Final[str] = "app:"

# Forbidden prefixes under MEM-STATE-002 (never use literal "session:" or credential state keys)
FORBIDDEN_STATE_PREFIXES: Final[tuple[str, ...]] = ("session:", "secret:")

# Payload size guardrails (MEM-STATE-007)
PERSISTED_STATE_MAX_BYTES: Final[int] = 65_536  # 64 KiB
TEMP_STATE_MAX_BYTES: Final[int] = 131_072  # 128 KiB

# Turn-scoped invocation keys (temp:* - stripped pre-commit by SessionService)
TEMP_INTENT_CLASSIFICATION: Final[str] = "temp:intent_classification"
TEMP_ROUTED_DOMAINS: Final[str] = "temp:routed_domains"
TEMP_SPECIALIST_FINDINGS: Final[str] = "temp:specialist_findings"
TEMP_DRAFT_RESPONSE: Final[str] = "temp:draft_response"
TEMP_VERIFIER_VERDICT: Final[str] = "temp:verifier_verdict"
TEMP_VERIFIER_FEEDBACK: Final[str] = "temp:verifier_feedback"
TEMP_CITED_NORMATIVOS: Final[str] = "temp:cited_normativos"

# Disjoint parallel fan-out scratchpad sub-keys (MEM-STATE-005)
TEMP_FINDING_CYBER_CLOUD: Final[str] = "temp:finding_cyber_cloud"
TEMP_FINDING_PIX_OPENFINANCE: Final[str] = "temp:finding_pix_openfinance"
TEMP_FINDING_OPRISK_BCM_LGPD: Final[str] = "temp:finding_oprisk_bcm_lgpd"

# Session-scoped persistent keys (strictly UNPREFIXED per MEM-STATE-001 / MEM-STATE-002)
SESSION_ACTIVE_LANGUAGE: Final[str] = "active_language"
SESSION_CURRENT_TOPIC: Final[str] = "current_topic"
SESSION_ROLLING_SUMMARY: Final[str] = "rolling_summary"
SESSION_ACTIVE_GCP_SERVICES: Final[str] = "active_gcp_services"

# User-scoped persistent keys (user:*)
USER_INSTITUTION_PROFILE: Final[str] = "user:institution_profile"
USER_PREFERRED_LANGUAGE: Final[str] = "user:preferred_language"
USER_MEMORY_CONSENT: Final[str] = "user:memory_consent"

# App-scoped read-mostly global metadata keys (app:*)
APP_CORPUS_VERSION: Final[str] = "app:corpus_version"
APP_CONTROL_CATALOG_VERSION: Final[str] = "app:control_catalog_version"

# Canonical 16 state keys defined in SPEC-03 Section 2.2 (MEM-STATE-003)
CANONICAL_STATE_KEYS: Final[frozenset[str]] = frozenset(
    {
        TEMP_INTENT_CLASSIFICATION,
        TEMP_ROUTED_DOMAINS,
        TEMP_SPECIALIST_FINDINGS,
        TEMP_DRAFT_RESPONSE,
        TEMP_VERIFIER_VERDICT,
        TEMP_VERIFIER_FEEDBACK,
        TEMP_CITED_NORMATIVOS,
        SESSION_ACTIVE_LANGUAGE,
        SESSION_CURRENT_TOPIC,
        SESSION_ROLLING_SUMMARY,
        SESSION_ACTIVE_GCP_SERVICES,
        USER_INSTITUTION_PROFILE,
        USER_PREFERRED_LANGUAGE,
        USER_MEMORY_CONSENT,
        APP_CORPUS_VERSION,
        APP_CONTROL_CATALOG_VERSION,
    }
)

# Disjoint parallel fan-out sub-keys (MEM-STATE-005)
DISJOINT_FANOUT_STATE_KEYS: Final[frozenset[str]] = frozenset(
    {
        TEMP_FINDING_CYBER_CLOUD,
        TEMP_FINDING_PIX_OPENFINANCE,
        TEMP_FINDING_OPRISK_BCM_LGPD,
    }
)

# Complete set of declared runtime state keys
ALLOWED_STATE_KEYS: Final[frozenset[str]] = CANONICAL_STATE_KEYS | DISJOINT_FANOUT_STATE_KEYS


def validate_state_key(key: str, *, allow_undeclared: bool = False) -> str:
    """Validate an ADK state key against MEM-STATE-001, MEM-STATE-002, and MEM-STATE-003.

    Raises:
        ValueError: If the key is empty, whitespace-padded, uses forbidden literal
            'session:' or 'secret:' prefixes, or is undeclared when allow_undeclared=False.
    """
    if not key or key != key.strip():
        raise ValueError("State key must be a non-empty string without leading/trailing spaces.")

    lowered = key.lower()
    for forbidden_prefix in FORBIDDEN_STATE_PREFIXES:
        if lowered.startswith(forbidden_prefix):
            if forbidden_prefix == "session:":
                raise ValueError(
                    f"MEM-STATE-002 VIOLATION: Literal 'session:' prefix is forbidden on '{key}'. "
                    "Use unprefixed keys for session-scoped ADK state."
                )
            raise ValueError(
                f"MEM-STATE-002 VIOLATION: Prefix '{forbidden_prefix}' is forbidden on '{key}'. "
                "Pure Advisory Q&A mode prohibits storing credentials in Session.state."
            )

    if not allow_undeclared and key not in ALLOWED_STATE_KEYS:
        raise ValueError(
            f"MEM-STATE-003 VIOLATION: Undeclared state key '{key}' is not part of the "
            "canonical ADK state contract."
        )

    return key


def is_temp_key(key: str) -> bool:
    """Return True if key is invocation-scoped (temp:*)."""
    return key.startswith(TEMP_PREFIX)


def state_scope(
    key: str, *, allow_undeclared: bool = False
) -> Literal["temp", "session", "user", "app"]:
    """Validate and classify the ADK persistence scope of a state key."""
    validate_state_key(key, allow_undeclared=allow_undeclared)
    if key.startswith(TEMP_PREFIX):
        return "temp"
    if key.startswith(USER_PREFIX):
        return "user"
    if key.startswith(APP_PREFIX):
        return "app"
    return "session"


def strip_temp_keys(
    state: Mapping[str, Any],
    *,
    allow_undeclared: bool = True,
) -> dict[str, Any]:
    """Validate keys against MEM-STATE-002 and strip all temp:* keys prior to persistence."""
    cleaned: dict[str, Any] = {}
    for key, value in state.items():
        validate_state_key(key, allow_undeclared=allow_undeclared)
        if not is_temp_key(key):
            cleaned[key] = value
    return cleaned


__all__ = [
    "ALLOWED_STATE_KEYS",
    "APP_CONTROL_CATALOG_VERSION",
    "APP_CORPUS_VERSION",
    "APP_PREFIX",
    "CANONICAL_STATE_KEYS",
    "DISJOINT_FANOUT_STATE_KEYS",
    "FORBIDDEN_STATE_PREFIXES",
    "PERSISTED_STATE_MAX_BYTES",
    "SESSION_ACTIVE_GCP_SERVICES",
    "SESSION_ACTIVE_LANGUAGE",
    "SESSION_CURRENT_TOPIC",
    "SESSION_ROLLING_SUMMARY",
    "TEMP_CITED_NORMATIVOS",
    "TEMP_DRAFT_RESPONSE",
    "TEMP_FINDING_CYBER_CLOUD",
    "TEMP_FINDING_OPRISK_BCM_LGPD",
    "TEMP_FINDING_PIX_OPENFINANCE",
    "TEMP_INTENT_CLASSIFICATION",
    "TEMP_PREFIX",
    "TEMP_ROUTED_DOMAINS",
    "TEMP_SPECIALIST_FINDINGS",
    "TEMP_STATE_MAX_BYTES",
    "TEMP_VERIFIER_FEEDBACK",
    "TEMP_VERIFIER_VERDICT",
    "USER_INSTITUTION_PROFILE",
    "USER_MEMORY_CONSENT",
    "USER_PREFERRED_LANGUAGE",
    "USER_PREFIX",
    "is_temp_key",
    "state_scope",
    "strip_temp_keys",
    "validate_state_key",
]
