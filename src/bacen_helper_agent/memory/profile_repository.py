"""Tenant-isolated InstitutionProfile and LGPD MemoryConsent repositories (SPEC-03 MEM-LONG-*)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib
import re
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from bacen_helper_agent.schemas import InstitutionProfile, MemoryConsent

TENANT_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
COMPOSITE_USER_ID_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?P<tenant_id>[a-zA-Z0-9_-]{1,64}):(?P<subject_hash>[0-9a-f]{32})$"
)
GCP_SERVICE_LABEL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[a-zA-Z0-9][a-zA-Z0-9 ._/()-]{0,63}$"
)

# Deterministic zero-PII and zero-credential detection rules (MEM-LONG-002)
PII_AND_CREDENTIAL_RULES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("cnpj", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("cnpj_digits", re.compile(r"(?<!\d)\d{14}(?!\d)")),
    ("cpf", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cpf_digits", re.compile(r"(?<!\d)\d{11}(?!\d)")),
    ("email", re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}\b")),
    ("phone", re.compile(r"(?<!\w)(?:\+55\s?)?(?:\(?\d{2}\)?\s?)(?:9\d{4}|\d{4})-\d{4}(?!\w)")),
    ("card_pan", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("pem_private_material", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("google_api_credential", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("gcp_oauth_credential", re.compile(r"\bya29\.[0-9A-Za-z_-]{15,}\b")),
    ("jwt_credential", re.compile(r"\beyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}")),
    ("cloud_access_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("vcs_pat_credential", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,}\b")),
    ("service_account_email", re.compile(r"gserviceaccount\.com", re.IGNORECASE)),
    (
        "inline_credential_assignment",
        re.compile(
            r"(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|private[_-]?key)\s*[:=]",
            re.IGNORECASE,
        ),
    ),
)

# Anti-memory-poisoning injection rules (MEM-LONG-005)
MEMORY_INJECTION_RULES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "prompt_override",
        re.compile(
            r"(?:ignore\s+previous|disregard\s+above|system\s+prompt|always\s+approve|jailbreak)",
            re.IGNORECASE,
        ),
    ),
    ("markup_injection", re.compile(r"</?[a-zA-Z][^>]*>|```")),
    ("external_url", re.compile(r"https?://", re.IGNORECASE)),
)


class ProfileValidationError(ValueError):
    """Raised when an InstitutionProfile or memory entry violates zero-PII or anti-poisoning rules."""

    def __init__(self, message: str, *, error_code: str = "ERR_FORBIDDEN_PII_OR_SECRET") -> None:
        super().__init__(message)
        self.error_code = error_code


class ConsentRequiredError(PermissionError):
    """Raised when persistent profile/memory mutation is attempted without LGPD consent."""

    def __init__(self, message: str = "Explicit LGPD memory consent is required.") -> None:
        super().__init__(message)
        self.error_code = "ERR_CONSENT_REQUIRED"


class ProfileVersionConflictError(RuntimeError):
    """Raised when optimistic concurrency control (profile_version) detects a stale write."""

    def __init__(self, expected_version: int, actual_version: int) -> None:
        super().__init__(
            f"InstitutionProfile version conflict: expected {expected_version}, "
            f"actual {actual_version}."
        )
        self.expected_version = expected_version
        self.actual_version = actual_version
        self.error_code = "ERR_CONFLICT"


def derive_composite_user_id(tenant_id: str, subject: str, salt: str) -> str:
    """Derive a deterministic, non-reversible composite ADK user_id (MEM-SESS-002).

    Returns ``"{tenant_id}:{hmac_sha256_hex[:32]}"`` without exposing raw emails or subject IDs.
    Binding ``tenant_id`` into the HMAC input prevents cross-tenant subject correlation.
    """
    clean_tenant = tenant_id.strip()
    clean_subject = subject.strip()
    clean_salt = salt.strip()

    if not clean_tenant or not TENANT_ID_PATTERN.match(clean_tenant):
        raise ValueError(
            "tenant_id must match ^[a-zA-Z0-9_-]{1,64}$ to preserve tenant partition boundaries."
        )
    if not clean_subject:
        raise ValueError("subject must be a non-empty authenticated identity claim.")
    if not clean_salt:
        raise ValueError("salt must be non-empty when deriving composite_user_id.")

    digest = hmac.new(
        key=clean_salt.encode("utf-8"),
        msg=f"{clean_tenant}\x00{clean_subject}".encode(),
        digestmod=hashlib.sha256,
    ).hexdigest()[:32]
    return f"{clean_tenant}:{digest}"


def parse_composite_user_id(composite_user_id: str) -> tuple[str, str]:
    """Parse and strictly validate a composite ``{tenant_id}:{subject_hash}`` identifier."""
    match = COMPOSITE_USER_ID_PATTERN.match(composite_user_id.strip())
    if match is None:
        raise ValueError(
            "MEM-SESS-002 VIOLATION: composite_user_id must match '{tenant_id}:{32-hex-hash}'."
        )
    return match.group("tenant_id"), match.group("subject_hash")


def contains_pii_or_secret(text: str, *, check_injection: bool = True) -> str | None:
    """Inspect text for PII, credentials, or prompt-injection markers.

    Returns the matched rule identifier if a prohibited pattern is found, else ``None``.
    """
    for rule_name, pattern in PII_AND_CREDENTIAL_RULES:
        if pattern.search(text):
            return rule_name

    if check_injection:
        for rule_name, pattern in MEMORY_INJECTION_RULES:
            if pattern.search(text):
                return rule_name

    return None


def _inspect_value_recursively(field_path: str, value: Any) -> None:
    if isinstance(value, str):
        if field_path == "updated_at":
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as err:
                raise ProfileValidationError(
                    f"Field '{field_path}' must be a valid ISO-8601 UTC timestamp.",
                    error_code="ERR_SCHEMA_VALIDATION",
                ) from err
            return

        matched_rule = contains_pii_or_secret(value, check_injection=True)
        if matched_rule is not None:
            is_injection = matched_rule in {name for name, _ in MEMORY_INJECTION_RULES}
            code = "ERR_MEMORY_POISONING_BLOCKED" if is_injection else "ERR_FORBIDDEN_PII_OR_SECRET"
            raise ProfileValidationError(
                f"Prohibited content ({matched_rule}) detected in profile field '{field_path}'.",
                error_code=code,
            )
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _inspect_value_recursively(f"{field_path}[{idx}]", item)
    elif isinstance(value, dict):
        for sub_key, sub_val in value.items():
            _inspect_value_recursively(f"{field_path}.{sub_key}", sub_val)


def scrub_and_validate_profile(profile: InstitutionProfile) -> InstitutionProfile:
    """Enforce MEM-LONG-002 zero-PII/zero-credential and MEM-LONG-005 anti-poisoning invariants.

    Raises:
        ProfileValidationError: On any detected PII, CPF/CNPJ, credential, URL, or injection string.
    """
    payload = profile.model_dump(mode="python")
    for field_name, field_value in payload.items():
        _inspect_value_recursively(field_name, field_value)

    normalized_services: list[str] = []
    seen_services: set[str] = set()
    for service in profile.core_gcp_services:
        cleaned = service.strip()
        if not cleaned:
            continue
        if not GCP_SERVICE_LABEL_PATTERN.match(cleaned):
            raise ProfileValidationError(
                f"Invalid GCP service identifier in core_gcp_services: '{cleaned}'.",
                error_code="ERR_SCHEMA_VALIDATION",
            )
        lowered = cleaned.lower()
        if lowered not in seen_services:
            seen_services.add(lowered)
            normalized_services.append(cleaned)

    payload["core_gcp_services"] = normalized_services
    return InstitutionProfile.model_validate(payload)


def _compute_next_profile_version(
    existing: InstitutionProfile | None,
    expected_version: int | None,
) -> int:
    if existing is None:
        if expected_version is not None and expected_version not in (0, 1):
            raise ProfileVersionConflictError(expected_version=expected_version, actual_version=0)
        return 2 if expected_version == 1 else 1

    current_version = existing.profile_version
    if expected_version is not None and expected_version != current_version:
        raise ProfileVersionConflictError(
            expected_version=expected_version,
            actual_version=current_version,
        )
    return current_version + 1


class ProfileRepository(Protocol):
    """Protocol for Tier 3 tenant-isolated InstitutionProfile and MemoryConsent persistence."""

    async def get_profile(self, composite_user_id: str) -> InstitutionProfile | None: ...

    async def upsert_profile(
        self,
        composite_user_id: str,
        profile: InstitutionProfile,
        *,
        expected_version: int | None = None,
        require_consent: bool = True,
    ) -> InstitutionProfile: ...

    async def get_consent(self, composite_user_id: str) -> MemoryConsent: ...

    async def set_consent(
        self,
        composite_user_id: str,
        granted: bool,
        *,
        consent_version: str = "1.0.0",
    ) -> MemoryConsent: ...

    async def delete_user_data(self, composite_user_id: str) -> dict[str, bool]: ...


class InMemoryProfileRepository:
    """Thread/async-safe in-memory ProfileRepository for local dev and deterministic unit tests."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._profiles: dict[str, InstitutionProfile] = {}
        self._consents: dict[str, MemoryConsent] = {}

    async def get_profile(self, composite_user_id: str) -> InstitutionProfile | None:
        parse_composite_user_id(composite_user_id)
        async with self._lock:
            stored = self._profiles.get(composite_user_id)
            return stored.model_copy(deep=True) if stored is not None else None

    async def upsert_profile(
        self,
        composite_user_id: str,
        profile: InstitutionProfile,
        *,
        expected_version: int | None = None,
        require_consent: bool = True,
    ) -> InstitutionProfile:
        parse_composite_user_id(composite_user_id)
        sanitized = scrub_and_validate_profile(profile)

        async with self._lock:
            if require_consent:
                consent = self._consents.get(composite_user_id)
                if consent is None or not consent.granted:
                    raise ConsentRequiredError(
                        "Cannot persist InstitutionProfile while user:memory_consent.granted is false."
                    )

            existing = self._profiles.get(composite_user_id)
            next_version = _compute_next_profile_version(existing, expected_version)
            updated = sanitized.model_copy(
                update={
                    "profile_version": next_version,
                    "updated_at": datetime.now(UTC).isoformat(),
                }
            )
            self._profiles[composite_user_id] = updated
            return updated.model_copy(deep=True)

    async def get_consent(self, composite_user_id: str) -> MemoryConsent:
        parse_composite_user_id(composite_user_id)
        async with self._lock:
            stored = self._consents.get(composite_user_id)
            if stored is None:
                return MemoryConsent(granted=False)
            return stored.model_copy(deep=True)

    async def set_consent(
        self,
        composite_user_id: str,
        granted: bool,
        *,
        consent_version: str = "1.0.0",
    ) -> MemoryConsent:
        parse_composite_user_id(composite_user_id)
        record = MemoryConsent(
            granted=granted,
            consent_version=consent_version.strip() or "1.0.0",
            updated_at=datetime.now(UTC).isoformat(),
        )
        async with self._lock:
            self._consents[composite_user_id] = record
            return record.model_copy(deep=True)

    async def delete_user_data(self, composite_user_id: str) -> dict[str, bool]:
        parse_composite_user_id(composite_user_id)
        async with self._lock:
            existed = self._profiles.pop(composite_user_id, None) is not None
            self._consents[composite_user_id] = MemoryConsent(
                granted=False,
                consent_version="1.0.0",
                updated_at=datetime.now(UTC).isoformat(),
            )
            return {"profile_deleted": existed, "consent_revoked": True}


class FirestoreProfileRepository:
    """CMEK Firestore Native ProfileRepository for cloud_run (lazy-imports google.cloud.firestore).

    Document layout:
        - Profile: ``tenants/{tenant_id}/users/{subject_hash}/profile/current``
        - Consent: ``tenants/{tenant_id}/users/{subject_hash}/consent/current``
    """

    def __init__(
        self,
        *,
        project_id: str = "",
        database: str = "(default)",
        client: Any | None = None,
    ) -> None:
        self._project_id = project_id
        self._database = database
        self._client: Any | None = client

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                firestore_mod = importlib.import_module("google.cloud.firestore")
            except ModuleNotFoundError as err:
                raise RuntimeError(
                    "google-cloud-firestore is required for FirestoreProfileRepository; "
                    "install optional extra `bacen-helper-agent[gcp]`."
                ) from err
            async_client_cls = firestore_mod.AsyncClient
            kwargs: dict[str, Any] = {"database": self._database}
            if self._project_id:
                kwargs["project"] = self._project_id
            self._client = async_client_cls(**kwargs)
        return self._client

    def _profile_doc_ref(self, composite_user_id: str) -> Any:
        tenant_id, subject_hash = parse_composite_user_id(composite_user_id)
        client = self._get_client()
        return (
            client.collection("tenants")
            .document(tenant_id)
            .collection("users")
            .document(subject_hash)
            .collection("profile")
            .document("current")
        )

    def _consent_doc_ref(self, composite_user_id: str) -> Any:
        tenant_id, subject_hash = parse_composite_user_id(composite_user_id)
        client = self._get_client()
        return (
            client.collection("tenants")
            .document(tenant_id)
            .collection("users")
            .document(subject_hash)
            .collection("consent")
            .document("current")
        )

    async def get_profile(self, composite_user_id: str) -> InstitutionProfile | None:
        parse_composite_user_id(composite_user_id)
        snapshot = await self._profile_doc_ref(composite_user_id).get()
        if not snapshot.exists:
            return None
        data = snapshot.to_dict()
        if not isinstance(data, dict):
            return None
        cleaned = {k: v for k, v in data.items() if k in InstitutionProfile.model_fields}
        return InstitutionProfile.model_validate(cleaned)

    async def upsert_profile(
        self,
        composite_user_id: str,
        profile: InstitutionProfile,
        *,
        expected_version: int | None = None,
        require_consent: bool = True,
    ) -> InstitutionProfile:
        tenant_id, subject_hash = parse_composite_user_id(composite_user_id)
        sanitized = scrub_and_validate_profile(profile)

        if require_consent:
            consent = await self.get_consent(composite_user_id)
            if not consent.granted:
                raise ConsentRequiredError(
                    "Cannot persist InstitutionProfile while user:memory_consent.granted is false."
                )

        doc_ref = self._profile_doc_ref(composite_user_id)
        existing = await self.get_profile(composite_user_id)
        next_version = _compute_next_profile_version(existing, expected_version)
        updated = sanitized.model_copy(
            update={
                "profile_version": next_version,
                "updated_at": datetime.now(UTC).isoformat(),
            }
        )
        record = updated.model_dump(mode="json")
        record["tenant_id"] = tenant_id
        record["subject_hash"] = subject_hash
        await doc_ref.set(record)
        return updated

    async def get_consent(self, composite_user_id: str) -> MemoryConsent:
        parse_composite_user_id(composite_user_id)
        snapshot = await self._consent_doc_ref(composite_user_id).get()
        if not snapshot.exists:
            return MemoryConsent(granted=False)
        data = snapshot.to_dict()
        if not isinstance(data, dict):
            return MemoryConsent(granted=False)
        cleaned = {k: v for k, v in data.items() if k in MemoryConsent.model_fields}
        return MemoryConsent.model_validate(cleaned)

    async def set_consent(
        self,
        composite_user_id: str,
        granted: bool,
        *,
        consent_version: str = "1.0.0",
    ) -> MemoryConsent:
        tenant_id, subject_hash = parse_composite_user_id(composite_user_id)
        record = MemoryConsent(
            granted=granted,
            consent_version=consent_version.strip() or "1.0.0",
            updated_at=datetime.now(UTC).isoformat(),
        )
        doc_payload = record.model_dump(mode="json")
        doc_payload["tenant_id"] = tenant_id
        doc_payload["subject_hash"] = subject_hash
        await self._consent_doc_ref(composite_user_id).set(doc_payload)
        return record

    async def delete_user_data(self, composite_user_id: str) -> dict[str, bool]:
        parse_composite_user_id(composite_user_id)
        profile_ref = self._profile_doc_ref(composite_user_id)
        snapshot = await profile_ref.get()
        existed = bool(snapshot.exists)
        if existed:
            await profile_ref.delete()
        await self.set_consent(composite_user_id, granted=False)
        return {"profile_deleted": existed, "consent_revoked": True}


__all__ = [
    "COMPOSITE_USER_ID_PATTERN",
    "TENANT_ID_PATTERN",
    "ConsentRequiredError",
    "FirestoreProfileRepository",
    "InMemoryProfileRepository",
    "ProfileRepository",
    "ProfileValidationError",
    "ProfileVersionConflictError",
    "contains_pii_or_secret",
    "derive_composite_user_id",
    "parse_composite_user_id",
    "scrub_and_validate_profile",
]
