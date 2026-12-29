"""Deterministic Mod-11 CPF/CNPJ & secret pre-export redaction (SPEC-05 OBS-LOG-003/004)."""

from __future__ import annotations

import contextlib
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, ClassVar

from opentelemetry.context import Context
from opentelemetry.sdk.trace import ReadableSpan, Span, SpanProcessor

# Construct PEM boundary pattern dynamically to avoid literal secret-header strings in source.
_PEM_DASHES = "-" * 5
_PEM_BEGIN = _PEM_DASHES + "BEGIN "
_PEM_END = _PEM_DASHES + "END "

_PEM_BLOCK_RE = re.compile(
    re.escape(_PEM_BEGIN)
    + r"[A-Z0-9 ]*PRIVATE KEY"
    + re.escape(_PEM_DASHES)
    + r"[\s\S]*?"
    + re.escape(_PEM_END)
    + r"[A-Z0-9 ]*PRIVATE KEY"
    + re.escape(_PEM_DASHES)
)
_PEM_HEADER_RE = re.compile(
    re.escape(_PEM_BEGIN) + r"[A-Z0-9 ]*PRIVATE KEY" + re.escape(_PEM_DASHES)
)

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")

_GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
_GCP_OAUTH_RE = re.compile(r"\bya29\.[0-9A-Za-z\-_]{12,}\b")
_LLM_API_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
_GH_CRED_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")
_KV_CRED_RE = re.compile(
    r"(?i)\b(api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key)"
    r"(['\"]?\s*[:=]\s*['\"]?)([^\s'\",}\]]{6,})(['\"]?)"
)

_CNPJ_RE = re.compile(r"(?<!\d)\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?!\d)")
_CPF_RE = re.compile(r"(?<!\d)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Matches Brazilian phones (+55 / parenthesized DDD / space-separated DDD) without corrupting
# bare resolution numbers or invalid numeric sequences.
_PHONE_RE = re.compile(
    r"(?<!\w)("
    r"\+55[\s.-]?(?:\(\d{2}\)|[1-9][1-9])[\s.-]?(?:9\d{4}|\d{4})[\s.-]?\d{4}"
    r"|\(\d{2}\)\s?(?:9\d{4}|\d{4})-?\d{4}"
    r"|(?:55[\s.-])?[1-9][1-9][\s.-](?:9\d{4}|\d{4})-\d{4}"
    r")(?!\d)"
)

_NORMATIVE_PREFIX_RE = re.compile(
    r"(?i)(resolu[cç][aã]o|circular|carta[\s-]?circular|lei|decreto|instru[cç][aã]o|cmn|bcb|anpd)"
    r"[^.\n]{0,20}$"
)

REDACTION_PLACEHOLDERS: dict[str, str] = {
    "cpf": "[REDACTED_CPF]",
    "cnpj": "[REDACTED_CNPJ]",
    "email": "[REDACTED_EMAIL]",
    "phone": "[REDACTED_PHONE]",
    "bearer": "[REDACTED_TOKEN]",
    "secret": "[REDACTED_SECRET]",
}

GEN_AI_PROVIDER_ATTR = "gen_ai.provider.name"
GEN_AI_LEGACY_SYSTEM_ATTR = "gen_ai.system"
GEN_AI_VERTEX_PROVIDER = "gcp.vertex_ai"

_LEGACY_VERTEX_VALUES: frozenset[str] = frozenset(
    {
        "vertex_ai",
        "gcp.vertex_ai",
        "gcp_vertex_ai",
        "google_vertex_ai",
        "google_genai",
        "gemini",
        "google",
    }
)

_STANDARD_LOG_RECORD_FIELDS: frozenset[str] = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "message",
        "asctime",
    }
)


def is_valid_cpf(digits: str) -> bool:
    """Validate a Brazilian CPF using official Receita Federal Modulo-11 check digits.

    Prevents false positives on BACEN/CMN normative numbers (e.g. CMN 4.893/2021).
    """
    clean = re.sub(r"\D", "", digits)
    if len(clean) != 11 or len(set(clean)) == 1:
        return False

    first_sum = sum(int(clean[idx]) * (10 - idx) for idx in range(9))
    first_rem = first_sum % 11
    expected_first = 0 if first_rem < 2 else 11 - first_rem
    if int(clean[9]) != expected_first:
        return False

    second_sum = sum(int(clean[idx]) * (11 - idx) for idx in range(10))
    second_rem = second_sum % 11
    expected_second = 0 if second_rem < 2 else 11 - second_rem
    return int(clean[10]) == expected_second


def is_valid_cnpj(digits: str) -> bool:
    """Validate a Brazilian CNPJ using official Receita Federal Modulo-11 check digits."""
    clean = re.sub(r"\D", "", digits)
    if len(clean) != 14 or len(set(clean)) == 1:
        return False

    weights_first = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    first_sum = sum(int(clean[idx]) * weight for idx, weight in enumerate(weights_first))
    first_rem = first_sum % 11
    expected_first = 0 if first_rem < 2 else 11 - first_rem
    if int(clean[12]) != expected_first:
        return False

    weights_second = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    second_sum = sum(int(clean[idx]) * weight for idx, weight in enumerate(weights_second))
    second_rem = second_sum % 11
    expected_second = 0 if second_rem < 2 else 11 - second_rem
    return int(clean[13]) == expected_second


def _merge_counts(target: dict[str, int], source: Mapping[str, int]) -> None:
    for category, count in source.items():
        if count > 0:
            target[category] = target.get(category, 0) + count


def redact_text(text: str) -> tuple[str, dict[str, int]]:
    """Deterministically scrub PII and credentials from text before telemetry export.

    Preserves legitimate BACEN/CMN/ANPD normative numbers (e.g., CMN 4.893/2021,
    BCB 85/2021, Lei 13.709/2018) through strict Mod-11 validation and context guards.
    """
    if not text:
        return text, {}

    counts: dict[str, int] = {}
    scrubbed = text

    def _bump(category: str, n: int = 1) -> None:
        if n > 0:
            counts[category] = counts.get(category, 0) + n

    # 1. PEM private key blocks and standalone headers
    scrubbed, n_pem = _PEM_BLOCK_RE.subn(REDACTION_PLACEHOLDERS["secret"], scrubbed)
    _bump("secret", n_pem)
    scrubbed, n_pem_hdr = _PEM_HEADER_RE.subn(REDACTION_PLACEHOLDERS["secret"], scrubbed)
    _bump("secret", n_pem_hdr)

    # 2. Bearer and JWT tokens
    scrubbed, n_bearer = _BEARER_RE.subn(REDACTION_PLACEHOLDERS["bearer"], scrubbed)
    _bump("bearer", n_bearer)
    scrubbed, n_jwt = _JWT_RE.subn(REDACTION_PLACEHOLDERS["bearer"], scrubbed)
    _bump("bearer", n_jwt)

    # 3. Cloud / LLM API keys and explicit key-value credential assignments
    for secret_re in (_GCP_API_KEY_RE, _GCP_OAUTH_RE, _LLM_API_KEY_RE, _GH_CRED_RE):
        scrubbed, n_key = secret_re.subn(REDACTION_PLACEHOLDERS["secret"], scrubbed)
        _bump("secret", n_key)

    def _replace_kv_cred(match: re.Match[str]) -> str:
        raw_val = match.group(3)
        if raw_val.startswith("[REDACTED_"):
            return match.group(0)
        _bump("secret")
        return f"{match.group(1)}{match.group(2)}{REDACTION_PLACEHOLDERS['secret']}{match.group(4)}"

    scrubbed = _KV_CRED_RE.sub(_replace_kv_cred, scrubbed)

    # 4. Valid CNPJ (Mod-11 verified)
    def _replace_cnpj(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if is_valid_cnpj(candidate):
            _bump("cnpj")
            return REDACTION_PLACEHOLDERS["cnpj"]
        return candidate

    scrubbed = _CNPJ_RE.sub(_replace_cnpj, scrubbed)

    # 5. Valid CPF (Mod-11 verified)
    def _replace_cpf(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if is_valid_cpf(candidate):
            _bump("cpf")
            return REDACTION_PLACEHOLDERS["cpf"]
        return candidate

    scrubbed = _CPF_RE.sub(_replace_cpf, scrubbed)

    # 6. Email addresses
    scrubbed, n_email = _EMAIL_RE.subn(REDACTION_PLACEHOLDERS["email"], scrubbed)
    _bump("email", n_email)

    # 7. Brazilian / E.164 phone numbers (skipping normative citation contexts)
    def _replace_phone(match: re.Match[str]) -> str:
        start = match.start()
        prefix = scrubbed[max(0, start - 32) : start]
        if _NORMATIVE_PREFIX_RE.search(prefix):
            return match.group(0)
        _bump("phone")
        return REDACTION_PLACEHOLDERS["phone"]

    scrubbed = _PHONE_RE.sub(_replace_phone, scrubbed)

    return scrubbed, counts


def redact_value(value: Any) -> tuple[Any, dict[str, int]]:
    """Recursively scrub strings inside arbitrarily nested values without mutating inputs."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        clean_dict: dict[str, Any] = {}
        total_counts: dict[str, int] = {}
        for k, v in value.items():
            clean_v, sub_counts = redact_value(v)
            clean_dict[str(k)] = clean_v
            _merge_counts(total_counts, sub_counts)
        return clean_dict, total_counts
    if isinstance(value, list):
        clean_list: list[Any] = []
        total_counts = {}
        for item in value:
            clean_item, sub_counts = redact_value(item)
            clean_list.append(clean_item)
            _merge_counts(total_counts, sub_counts)
        return clean_list, total_counts
    if isinstance(value, tuple):
        clean_items: list[Any] = []
        total_counts = {}
        for item in value:
            clean_item, sub_counts = redact_value(item)
            clean_items.append(clean_item)
            _merge_counts(total_counts, sub_counts)
        return tuple(clean_items), total_counts
    return value, {}


def redact_mapping(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
    """Return a deep-copied, scrubbed dictionary and aggregated redaction category counts."""
    clean_payload: dict[str, Any] = {}
    total_counts: dict[str, int] = {}
    for key, val in payload.items():
        clean_val, sub_counts = redact_value(val)
        clean_payload[key] = clean_val
        _merge_counts(total_counts, sub_counts)
    return clean_payload, total_counts


def normalize_genai_attributes(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize legacy gen_ai.system to OTel GenAI v1.37+ gen_ai.provider.name."""
    normalized: dict[str, Any] = dict(attributes)
    legacy_val = normalized.pop(GEN_AI_LEGACY_SYSTEM_ATTR, None)

    if GEN_AI_PROVIDER_ATTR not in normalized:
        if isinstance(legacy_val, str) and legacy_val.strip():
            lowered = legacy_val.strip().lower()
            normalized[GEN_AI_PROVIDER_ATTR] = (
                GEN_AI_VERTEX_PROVIDER if lowered in _LEGACY_VERTEX_VALUES else legacy_val.strip()
            )
        elif (
            "gen_ai.operation.name" in normalized
            or "gen_ai.request.model" in normalized
            or "gen_ai.agent.name" in normalized
        ):
            normalized[GEN_AI_PROVIDER_ATTR] = GEN_AI_VERTEX_PROVIDER
    elif isinstance(normalized[GEN_AI_PROVIDER_ATTR], str):
        lowered = normalized[GEN_AI_PROVIDER_ATTR].strip().lower()
        if lowered in _LEGACY_VERTEX_VALUES:
            normalized[GEN_AI_PROVIDER_ATTR] = GEN_AI_VERTEX_PROVIDER

    return normalized


class BacenRedactionSpanProcessor(SpanProcessor):
    """OTel SpanProcessor enforcing GenAI v1.37+ normalization and PII/secret redaction."""

    def __init__(
        self,
        next_processor: SpanProcessor | None = None,
        on_redaction: Callable[[str, dict[str, int]], None] | None = None,
    ) -> None:
        self._next_processor = next_processor
        self._on_redaction = on_redaction

    @staticmethod
    def scrub_attributes(attributes: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        """Normalize GenAI attributes and scrub all string/sequence values."""
        normalized = normalize_genai_attributes(attributes)
        return redact_mapping(normalized)

    def _mutate_span_attributes(self, span: Any, cleaned: Mapping[str, Any]) -> None:
        raw_store = getattr(span, "_attributes", None)
        if raw_store is not None:
            backing = getattr(raw_store, "_dict", raw_store)
            if isinstance(backing, dict):
                backing.clear()
                backing.update(cleaned)
                return
        if hasattr(span, "set_attribute") and callable(span.set_attribute):
            for key, value in cleaned.items():
                span.set_attribute(key, value)

    def _scrub_span_events(self, span: Any) -> dict[str, int]:
        total_counts: dict[str, int] = {}
        events = getattr(span, "_events", None) or getattr(span, "events", None)
        if not isinstance(events, Sequence):
            return total_counts

        for event in events:
            event_attrs = getattr(event, "_attributes", None) or getattr(event, "attributes", None)
            if not isinstance(event_attrs, Mapping):
                continue
            cleaned, sub_counts = redact_mapping(dict(event_attrs))
            _merge_counts(total_counts, sub_counts)
            raw_event_attrs = getattr(event, "_attributes", None)
            if raw_event_attrs is not None:
                backing = getattr(raw_event_attrs, "_dict", raw_event_attrs)
                if isinstance(backing, dict):
                    backing.clear()
                    backing.update(cleaned)
        return total_counts

    def on_start(self, span: Span, parent_context: Context | None = None) -> None:
        if self._next_processor is not None:
            self._next_processor.on_start(span, parent_context)

    def on_end(self, span: ReadableSpan) -> None:
        total_counts: dict[str, int] = {}
        raw_attrs = getattr(span, "attributes", None)
        if isinstance(raw_attrs, Mapping):
            cleaned, attr_counts = self.scrub_attributes(raw_attrs)
            _merge_counts(total_counts, attr_counts)
            self._mutate_span_attributes(span, cleaned)

        event_counts = self._scrub_span_events(span)
        _merge_counts(total_counts, event_counts)

        if total_counts and self._on_redaction is not None:
            with contextlib.suppress(Exception):
                self._on_redaction("trace", total_counts)

        if self._next_processor is not None:
            self._next_processor.on_end(span)

    def shutdown(self) -> None:
        if self._next_processor is not None:
            self._next_processor.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        if self._next_processor is not None:
            return bool(self._next_processor.force_flush(timeout_millis))
        return True


class BacenRedactionLogFilter(logging.Filter):
    """Python logging.Filter scrubbing messages, args, tracebacks, and extra fields."""

    STANDARD_FIELDS: ClassVar[frozenset[str]] = _STANDARD_LOG_RECORD_FIELDS

    def __init__(
        self,
        name: str = "",
        on_redaction: Callable[[str, dict[str, int]], None] | None = None,
    ) -> None:
        super().__init__(name)
        self._on_redaction = on_redaction

    def filter(self, record: logging.LogRecord) -> bool:
        total_counts: dict[str, int] = {}
        try:
            if isinstance(record.msg, str):
                clean_msg, msg_counts = redact_text(record.msg)
                record.msg = clean_msg
                _merge_counts(total_counts, msg_counts)

            if record.args:
                clean_args, args_counts = redact_value(record.args)
                record.args = clean_args
                _merge_counts(total_counts, args_counts)

            if isinstance(record.exc_text, str):
                clean_exc, exc_counts = redact_text(record.exc_text)
                record.exc_text = clean_exc
                _merge_counts(total_counts, exc_counts)

            for key in list(record.__dict__.keys()):
                if key in self.STANDARD_FIELDS or key in {
                    "redaction_applied",
                    "redaction_categories",
                }:
                    continue
                clean_val, extra_counts = redact_value(record.__dict__[key])
                record.__dict__[key] = clean_val
                _merge_counts(total_counts, extra_counts)

            record.__dict__["redaction_applied"] = bool(total_counts)
            record.__dict__["redaction_categories"] = sorted(total_counts.keys())

            if total_counts and self._on_redaction is not None:
                with contextlib.suppress(Exception):
                    self._on_redaction("log", total_counts)
        except Exception:
            # Fail safely: never allow unredacted text through on unexpected filter failure.
            record.msg = "[REDACTION_ERROR_SCRUBBED]"
            record.args = ()
            record.exc_text = None
            record.__dict__["redaction_applied"] = True
            record.__dict__["redaction_categories"] = ["redactor_error"]

        return True
