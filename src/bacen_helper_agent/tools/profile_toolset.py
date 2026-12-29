"""InstitutionProfileToolset and canonical tools TOOL-006 and TOOL-007 (SPEC-02 / SPEC-03)."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field, ValidationError

from bacen_helper_agent.schemas import (
    InstitutionCategory,
    InstitutionProfile,
    MemoryConsent,
    PrudentialSegment,
    StrictModel,
    ToolError,
    ToolErrorCode,
    ToolMetadata,
    ToolResult,
)
from bacen_helper_agent.tools.applicability_rules import (
    OpenFinanceRoleLiteral,
    PixRoleLiteral,
)
from bacen_helper_agent.tools.control_catalog import (
    ControlCatalogRepository,
    get_control_catalog_repository,
)

if TYPE_CHECKING:
    from google.adk.agents.readonly_context import ReadonlyContext
    from google.adk.tools.base_tool import BaseTool
    from google.adk.tools.base_toolset import BaseToolset, ToolPredicate
    from google.adk.tools.function_tool import FunctionTool
    from google.adk.tools.tool_context import ToolContext
else:
    try:
        from google.adk.agents.readonly_context import ReadonlyContext
        from google.adk.tools.base_tool import BaseTool
        from google.adk.tools.base_toolset import BaseToolset, ToolPredicate
        from google.adk.tools.function_tool import FunctionTool
        from google.adk.tools.tool_context import ToolContext
    except ImportError:  # pragma: no cover
        ReadonlyContext = Any
        ToolPredicate = Any

        class ToolContext:
            """Runtime fallback when google-adk is not installed."""

            state: dict[str, Any]
            actions: Any
            agent_name: str = ""

        class BaseTool:
            """Runtime fallback when google-adk is not installed."""

            name: str = ""

        class FunctionTool(BaseTool):
            """Runtime fallback wrapping a callable."""

            def __init__(self, func: Any) -> None:
                self.func = func
                self.name = str(getattr(func, "__name__", ""))

        class BaseToolset:
            """Runtime fallback when google-adk is not installed."""

            def __init__(
                self,
                *,
                tool_filter: Any = None,
                tool_name_prefix: str | None = None,
            ) -> None:
                self.tool_filter = tool_filter
                self.tool_name_prefix = tool_name_prefix


ALLOWED_GCP_REGIONS: frozenset[str] = frozenset(
    {
        "southamerica-east1",
        "southamerica-west1",
        "us-central1",
        "us-east1",
        "us-east4",
        "europe-west1",
        "europe-west4",
    }
)

GCP_SLUG_RE = re.compile(r"^[a-z0-9-]{2,40}$")

# Zero-PII, zero-secret, and anti-poisoning detectors (SPEC-03 MEM-LONG-002 / MEM-LONG-005).
PII_OR_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf", re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")),
    ("cnpj", re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{20,}")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("service_account_json", re.compile(r'"(?:private_key|client_email)"\s*:')),
    ("bearer_token", re.compile(r"\b(?:Bearer|ya29\.)[A-Za-z0-9._-]{10,}")),
    (
        "prompt_injection",
        re.compile(
            r"(?:ignore\s+previous|system\s+prompt|always\s+approve|<\s*script)",
            re.IGNORECASE,
        ),
    ),
)


class GetInstitutionProfileInput(StrictModel):
    """Input contract for TOOL-006 (get_institution_profile)."""

    include_consent_metadata: bool = Field(default=True)


class GetInstitutionProfileOutput(StrictModel):
    """Output payload for TOOL-006."""

    profile_exists: bool
    memory_consent_granted: bool
    consent_version: str | None = Field(default=None, max_length=40)
    preferred_language: Literal["pt-BR", "en-US"] = "pt-BR"
    profile: InstitutionProfile


class UpdateInstitutionProfileInput(StrictModel):
    """Input contract for TOOL-007 (update_institution_profile)."""

    institution_category: InstitutionCategory | None = None
    prudential_segment: PrudentialSegment | None = None
    operates_pix: bool | None = None
    pix_role: PixRoleLiteral | None = None
    operates_open_finance: bool | None = None
    open_finance_role: OpenFinanceRoleLiteral | None = None
    primary_gcp_region: str | None = Field(default=None, pattern=r"^[a-z]+-[a-z]+\d+$")
    uses_cross_border_dr: bool | None = None
    core_gcp_services: list[str] | None = Field(default=None, max_length=30)
    preferred_language: Literal["pt-BR", "en-US"] | None = None
    expected_profile_version: int | None = Field(default=None, ge=0)


class UpdateInstitutionProfileOutput(StrictModel):
    """Output payload for TOOL-007."""

    updated_fields: list[str] = Field(max_length=15)
    profile_version: int = Field(ge=1)
    updated_at: str
    profile: InstitutionProfile


def _detect_pii_or_secret(value: str) -> str | None:
    for label, pattern in PII_OR_SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


def _read_consent(state: dict[str, Any] | None) -> tuple[bool, str | None]:
    if state is None:
        return False, None
    raw = state.get("user:memory_consent")
    if isinstance(raw, MemoryConsent):
        return raw.granted is True, raw.consent_version
    if isinstance(raw, dict):
        granted = raw.get("granted") is True
        version = str(raw["consent_version"]) if raw.get("consent_version") else None
        return granted, version
    if isinstance(raw, bool):
        return raw is True, "1.0.0"
    return False, None


def _read_stored_profile(state: dict[str, Any] | None) -> tuple[bool, InstitutionProfile]:
    if state is None:
        return False, InstitutionProfile()
    raw = state.get("user:institution_profile")
    if isinstance(raw, InstitutionProfile):
        return True, raw
    if isinstance(raw, dict) and raw:
        try:
            return True, InstitutionProfile.model_validate(raw)
        except ValidationError:
            return False, InstitutionProfile()
    return False, InstitutionProfile()


# ---------------------------------------------------------------------------
# Canonical Tool Functions (TOOL-006, TOOL-007)
# ---------------------------------------------------------------------------


def get_institution_profile(
    include_consent_metadata: bool = True,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Retrieve the authenticated user's non-PII institutional profile from ADK user:* state.

    Args:
        include_consent_metadata: Include LGPD consent policy version metadata.
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope with current InstitutionProfile and consent status.
    """
    started = time.perf_counter()
    tool_name = "get_institution_profile"
    try:
        validated = GetInstitutionProfileInput.model_validate(
            {"include_consent_metadata": include_consent_metadata}
        )
    except ValidationError as exc:
        return ToolResult[GetInstitutionProfileOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message=f"Schema validation failed for {tool_name}.",
                retryable=False,
                details={
                    "validation_errors": exc.errors(include_url=False, include_context=False)[:5]
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    state = getattr(tool_context, "state", None) if tool_context is not None else None
    profile_exists, profile = _read_stored_profile(state)
    consent_granted, consent_version = _read_consent(state)

    preferred_lang: Literal["pt-BR", "en-US"] = profile.preferred_language
    if state is not None:
        raw_lang = state.get("user:preferred_language") or state.get("active_language")
        if raw_lang in ("pt-BR", "en-US"):
            preferred_lang = raw_lang

    output = GetInstitutionProfileOutput(
        profile_exists=profile_exists,
        memory_consent_granted=consent_granted,
        consent_version=consent_version if validated.include_consent_metadata else None,
        preferred_language=preferred_lang,
        profile=profile,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[GetInstitutionProfileOutput](
        status="ok",
        data=output,
        error=None,
        metadata=ToolMetadata(
            tool_name=tool_name,
            source_mode="session_state",
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


def update_institution_profile(
    institution_category: str | None = None,
    prudential_segment: str | None = None,
    operates_pix: bool | None = None,
    pix_role: str | None = None,
    operates_open_finance: bool | None = None,
    open_finance_role: str | None = None,
    primary_gcp_region: str | None = None,
    uses_cross_border_dr: bool | None = None,
    core_gcp_services: list[str] | None = None,
    preferred_language: str | None = None,
    expected_profile_version: int | None = None,
    tool_context: ToolContext | None = None,
    *,
    _repository: ControlCatalogRepository | None = None,
) -> dict[str, Any]:
    """Persist or patch the authenticated user's institutional profile with LGPD consent & OCC checks.

    Args:
        institution_category: Regulated entity classification (IF_BANCO, IP, CTVM_DTVM_CC, etc.).
        prudential_segment: S1-S5, TIPO_2, TIPO_3, or UNSPECIFIED.
        operates_pix: Whether the institution operates Pix.
        pix_role: NONE, PARTICIPANTE_DIRETO, PARTICIPANTE_INDIRETO, or PSTI.
        operates_open_finance: Whether the institution participates in Open Finance.
        open_finance_role: NONE, TRANSMISSORA, RECEPTORA, ITP, or INSTITUICAO_INTEGRADORA.
        primary_gcp_region: Primary GCP region (e.g., 'southamerica-east1').
        uses_cross_border_dr: Whether DR/workloads span regions outside Brazil.
        core_gcp_services: Allowlisted canonical GCP service slugs only (zero PII/project IDs).
        preferred_language: 'pt-BR' or 'en-US'.
        expected_profile_version: Optional optimistic concurrency check against stored profile_version.
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope with updated InstitutionProfile or structured error.
    """
    started = time.perf_counter()
    tool_name = "update_institution_profile"
    state = getattr(tool_context, "state", None) if tool_context is not None else None

    # 1. LGPD Explicit Consent Gate (CONST-006 / EARS-T007-1) -- never mutate consent here.
    consent_granted, _consent_version = _read_consent(state)
    if state is None or not consent_granted:
        return ToolResult[UpdateInstitutionProfileOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_CONSENT_REQUIRED,
                message=(
                    "Persistent profile updates require explicit LGPD consent "
                    "(user:memory_consent.granted must be True)."
                ),
                retryable=False,
                details={"required_state": "user:memory_consent.granted == True"},
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    # 2. Pre-scan all raw string arguments for PII, credentials, or injection payloads.
    raw_strings: list[str] = []
    for candidate in (
        institution_category,
        prudential_segment,
        pix_role,
        open_finance_role,
        primary_gcp_region,
        preferred_language,
    ):
        if isinstance(candidate, str):
            raw_strings.append(candidate)
    if core_gcp_services:
        raw_strings.extend(s for s in core_gcp_services if isinstance(s, str))

    for val in raw_strings:
        violation = _detect_pii_or_secret(val)
        if violation is not None:
            return ToolResult[UpdateInstitutionProfileOutput](
                status="error",
                data=None,
                error=ToolError(
                    code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                    message=(
                        f"Rejected forbidden PII, secret, or injection pattern ({violation}) "
                        "in profile update."
                    ),
                    retryable=False,
                    details={"violation_type": violation},
                ),
                metadata=ToolMetadata(
                    tool_name=tool_name,
                    source_mode="session_state",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                ),
            ).model_dump(mode="json")

    # 3. Validate typed Pydantic input contract.
    try:
        validated = UpdateInstitutionProfileInput.model_validate(
            {
                "institution_category": institution_category,
                "prudential_segment": prudential_segment,
                "operates_pix": operates_pix,
                "pix_role": pix_role,
                "operates_open_finance": operates_open_finance,
                "open_finance_role": open_finance_role,
                "primary_gcp_region": primary_gcp_region,
                "uses_cross_border_dr": uses_cross_border_dr,
                "core_gcp_services": core_gcp_services,
                "preferred_language": preferred_language,
                "expected_profile_version": expected_profile_version,
            }
        )
    except ValidationError as exc:
        return ToolResult[UpdateInstitutionProfileOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message=f"Schema validation failed for {tool_name}.",
                retryable=False,
                details={
                    "validation_errors": exc.errors(include_url=False, include_context=False)[:5]
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    # 4. Validate GCP region allowlist & canonical GCP service slugs.
    if (
        validated.primary_gcp_region is not None
        and validated.primary_gcp_region not in ALLOWED_GCP_REGIONS
    ):
        return ToolResult[UpdateInstitutionProfileOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message=f"Unsupported GCP region '{validated.primary_gcp_region}'.",
                retryable=False,
                details={"allowed_regions": sorted(ALLOWED_GCP_REGIONS)},
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    if validated.core_gcp_services is not None:
        repo = _repository or get_control_catalog_repository()
        allowed_slugs = repo.canonical_service_slugs
        invalid_slugs = [
            s
            for s in validated.core_gcp_services
            if not GCP_SLUG_RE.match(s) or s not in allowed_slugs
        ]
        if invalid_slugs:
            return ToolResult[UpdateInstitutionProfileOutput](
                status="error",
                data=None,
                error=ToolError(
                    code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                    message=(
                        "core_gcp_services must contain only canonical GCP service slugs "
                        f"(rejected: {invalid_slugs[:5]})."
                    ),
                    retryable=False,
                    details={"rejected_slugs": invalid_slugs[:10]},
                ),
                metadata=ToolMetadata(
                    tool_name=tool_name,
                    source_mode="session_state",
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                ),
            ).model_dump(mode="json")

    # 5. Optimistic Concurrency Control (OCC) check on profile_version.
    profile_exists, current_profile = _read_stored_profile(state)
    current_version = current_profile.profile_version if profile_exists else 0

    if (
        validated.expected_profile_version is not None
        and validated.expected_profile_version != current_version
    ):
        return ToolResult[UpdateInstitutionProfileOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_CONFLICT,
                message=(
                    f"Optimistic concurrency conflict: expected profile_version="
                    f"{validated.expected_profile_version}, current is {current_version}."
                ),
                retryable=False,
                details={
                    "expected_profile_version": validated.expected_profile_version,
                    "current_profile_version": current_version,
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="session_state",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    # 6. Apply partial patch, bump profile_version, persist via ADK state delta.
    patch_fields: dict[str, Any] = {}
    for field_name in (
        "institution_category",
        "prudential_segment",
        "operates_pix",
        "pix_role",
        "operates_open_finance",
        "open_finance_role",
        "primary_gcp_region",
        "uses_cross_border_dr",
        "core_gcp_services",
        "preferred_language",
    ):
        new_val = getattr(validated, field_name)
        if new_val is not None:
            if field_name == "core_gcp_services":
                patch_fields[field_name] = list(dict.fromkeys(new_val))
            else:
                patch_fields[field_name] = new_val

    updated_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_version = current_version + 1
    merged_data = current_profile.model_dump(mode="python")
    merged_data.update(patch_fields)
    merged_data["profile_version"] = new_version
    merged_data["updated_at"] = updated_at
    updated_profile = InstitutionProfile.model_validate(merged_data)

    state["user:institution_profile"] = updated_profile.model_dump(mode="json")
    if validated.preferred_language is not None:
        state["user:preferred_language"] = validated.preferred_language
        state["active_language"] = validated.preferred_language

    output = UpdateInstitutionProfileOutput(
        updated_fields=list(patch_fields.keys()),
        profile_version=new_version,
        updated_at=updated_at,
        profile=updated_profile,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[UpdateInstitutionProfileOutput](
        status="ok",
        data=output,
        error=None,
        metadata=ToolMetadata(
            tool_name=tool_name,
            source_mode="session_state",
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


# ---------------------------------------------------------------------------
# ADK BaseToolset Container
# ---------------------------------------------------------------------------


def _filter_tools(
    tools: list[BaseTool],
    tool_filter: ToolPredicate | list[str] | None,
    readonly_context: ReadonlyContext | None,
) -> list[BaseTool]:
    if tool_filter is None:
        return tools
    if isinstance(tool_filter, list):
        allowed = set(tool_filter)
        return [tool for tool in tools if tool.name in allowed]
    return [tool for tool in tools if tool_filter(tool, readonly_context)]


class InstitutionProfileToolset(BaseToolset):
    """ADK BaseToolset exposing TOOL-006 and TOOL-007 with LGPD consent & zero-PII enforcement."""

    def __init__(
        self,
        *,
        tool_filter: ToolPredicate | list[str] | None = None,
        tool_name_prefix: str | None = None,
    ) -> None:
        super().__init__(tool_filter=tool_filter, tool_name_prefix=tool_name_prefix)
        self._tools: list[BaseTool] = [
            FunctionTool(func=get_institution_profile),
            FunctionTool(func=update_institution_profile),
        ]

    async def get_tools(
        self,
        readonly_context: ReadonlyContext | None = None,
    ) -> list[BaseTool]:
        """Return authorized institution profile tools matching configured tool_filter."""
        return _filter_tools(list(self._tools), self.tool_filter, readonly_context)

    async def close(self) -> None:
        """No external connections to close."""
        return None
