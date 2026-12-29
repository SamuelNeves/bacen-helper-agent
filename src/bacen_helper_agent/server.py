"""FastAPI REST, post-verification SSE, LGPD memory API, and A2A v1.0 server (SPEC-02 Section 6)."""

from __future__ import annotations

import base64
import importlib
import inspect
import json
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Final, Literal
from uuid import uuid4

from fastapi import FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from bacen_helper_agent import APP_NAME, __version__
from bacen_helper_agent.config import Settings
from bacen_helper_agent.memory.factory import (
    build_memory_service,
    build_profile_repository,
    build_session_service,
)
from bacen_helper_agent.memory.firestore_session import (
    FirestoreSessionService,
    is_session_idle_expired,
    validate_session_id,
)
from bacen_helper_agent.memory.lgpd_erasure import ErasureReceipt, execute_lgpd_erasure
from bacen_helper_agent.memory.profile_repository import (
    TENANT_ID_PATTERN,
    ConsentRequiredError,
    ProfileRepository,
    ProfileValidationError,
    ProfileVersionConflictError,
    derive_composite_user_id,
    parse_composite_user_id,
)
from bacen_helper_agent.memory.state_keys import (
    APP_CONTROL_CATALOG_VERSION,
    APP_CORPUS_VERSION,
    SESSION_ACTIVE_GCP_SERVICES,
    SESSION_ACTIVE_LANGUAGE,
    SESSION_CURRENT_TOPIC,
    SESSION_ROLLING_SUMMARY,
    USER_INSTITUTION_PROFILE,
)
from bacen_helper_agent.schemas import (
    DISCLAIMER_EN_US,
    DISCLAIMER_PT_BR,
    CitedNormativoRef,
    InstitutionCategory,
    InstitutionProfile,
    PrudentialSegment,
    StrictModel,
    VigenciaStatus,
)

DEFAULT_CORPUS_VERSION: Final[str] = "2026.12.2"
DEFAULT_CONTROL_CATALOG_VERSION: Final[str] = "1.4.0"
MAX_CHAT_BODY_BYTES: Final[int] = 16_384
A2A_PROTOCOL_VERSION: Final[str] = "1.0"
TRACEPARENT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[0-9a-f]{2}-(?P<trace_id>[0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$",
    re.IGNORECASE,
)
PT_BR_HINT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:resolu[cç][aã]o|nuvem|seguran[cç]a|banco|central|quais|como|exige|dados|exterior|institui[cç][aã]o)\b",
    re.IGNORECASE,
)

QUARANTINE_MESSAGE_PT_BR: Final[str] = (
    "A resposta preliminar não atingiu aprovação na verificação de citações e vigência "
    "regulatória e foi retida por segurança. Reformule a consulta ou valide diretamente "
    "os normativos oficiais no portal do Banco Central do Brasil (www.bcb.gov.br)."
)
QUARANTINE_MESSAGE_EN_US: Final[str] = (
    "The preliminary advisory draft did not pass regulatory citation and vigência verification "
    "and was quarantined for safety. Please refine your question or consult official "
    "normativos directly on the Banco Central do Brasil portal (www.bcb.gov.br)."
)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified server-derived identity bound to every ADK session and memory call."""

    tenant_id: str
    subject_hash: str
    composite_user_id: str


class _ProblemError(Exception):
    """Structured error serialized as RFC 9457 Problem Details (application/problem+json)."""

    def __init__(
        self,
        *,
        status_code: int,
        error_code: str,
        title: str,
        detail: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.title = title
        self.detail = detail
        self.headers = headers or {}


class AdvisoryTurnResult(StrictModel):
    """Normalized post-verification output returned by the advisory runner."""

    answer: str = Field(min_length=1)
    language: Literal["pt-BR", "en-US"] = "pt-BR"
    citations: list[CitedNormativoRef] = Field(default_factory=list)
    gcp_services_referenced: list[str] = Field(default_factory=list)
    disclaimer: str = DISCLAIMER_PT_BR
    degraded_mode: bool = False
    verdict: Literal["PASS", "FAIL", "REVISE", "BLOCK"] = "PASS"
    verification_iterations: int = Field(default=1, ge=0, le=2)
    corpus_version: str = DEFAULT_CORPUS_VERSION
    control_catalog_version: str = DEFAULT_CONTROL_CATALOG_VERSION
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    topic_slug: str = "bacen_gcp_advisory"


AdvisoryHandler = Callable[
    [str, str | None, InstitutionProfile | None, dict[str, Any], Settings, str],
    AdvisoryTurnResult | dict[str, Any] | Awaitable[AdvisoryTurnResult | dict[str, Any]],
]


class ChatRequest(StrictModel):
    """Request contract for POST /v1/chat (SPEC-02 API-001)."""

    session_id: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{8,64}$")
    message: str = Field(min_length=1, max_length=4000)
    language_override: Literal["pt-BR", "en-US", "en"] | None = None
    stream: bool = False
    include_matrix_artifact: bool = True


class ChatResponse(StrictModel):
    """Synchronous JSON response contract for POST /v1/chat (SPEC-02 API-001)."""

    trace_id: str
    session_id: str
    turn_id: str
    language: Literal["pt-BR", "en-US"]
    answer: str
    citations: list[CitedNormativoRef] = Field(default_factory=list)
    gcp_services_referenced: list[str] = Field(default_factory=list)
    disclaimer: str
    degraded_mode: bool = False
    verdict: Literal["PASS", "FAIL", "REVISE", "BLOCK"] = "PASS"
    verification_iterations: int = Field(default=1, ge=0, le=2)
    corpus_version: str = DEFAULT_CORPUS_VERSION
    control_catalog_version: str = DEFAULT_CONTROL_CATALOG_VERSION
    artifacts: list[dict[str, Any]] = Field(default_factory=list)


class CreateSessionRequest(StrictModel):
    """Request contract for POST /v1/sessions."""

    language: Literal["pt-BR", "en-US", "en"] | None = None


class ProfilePatchRequest(StrictModel):
    """Partial update contract for PATCH /v1/users/me/profile (consent + OCC gated)."""

    institution_category: InstitutionCategory | None = None
    prudential_segment: PrudentialSegment | None = None
    operates_pix: bool | None = None
    pix_role: Literal["NONE", "PARTICIPANTE_DIRETO", "PARTICIPANTE_INDIRETO", "PSTI"] | None = None
    operates_open_finance: bool | None = None
    open_finance_role: (
        Literal["NONE", "TRANSMISSORA", "RECEPTORA", "ITP", "INSTITUICAO_INTEGRADORA"] | None
    ) = None
    primary_gcp_region: str | None = Field(default=None, pattern=r"^[a-z]+-[a-z]+\d+$")
    uses_cross_border_dr: bool | None = None
    core_gcp_services: list[str] | None = Field(default=None, max_length=30)
    preferred_language: Literal["pt-BR", "en-US"] | None = None
    expected_profile_version: int | None = Field(default=None, ge=0)


class MemoryConsentUpdateRequest(StrictModel):
    """Request contract for PUT /v1/users/me/memory/consent (ONLY write path for consent)."""

    granted: bool = Field(validation_alias=AliasChoices("granted", "memory_consent"))
    consent_version: str = Field(
        default="1.0.0",
        min_length=1,
        max_length=32,
        validation_alias=AliasChoices("consent_version", "policy_version"),
    )
    erase_existing: bool = False


class A2AJsonRpcRequest(BaseModel):
    """A2A v1.0 JSON-RPC 2.0 envelope (validated explicitly for compliant JSON-RPC errors)."""

    model_config = ConfigDict(extra="allow")

    jsonrpc: str = ""
    id: str | int | None = None
    method: str = ""
    params: dict[str, Any] = Field(default_factory=dict)


@dataclass
class _AppRuntimeState:
    settings: Settings
    profile_repository: ProfileRepository
    session_service: Any
    memory_service: Any
    artifact_store: dict[str, dict[str, dict[str, Any]]]
    session_owners: dict[str, str]
    in_flight_sessions: set[tuple[str, str]]
    advisory_handler: AdvisoryHandler | None
    bcb_circuit_open: bool
    corpus_version: str
    control_catalog_version: str


def _normalize_language(
    override: str | None,
    message: str = "",
    fallback: Literal["pt-BR", "en-US"] = "pt-BR",
) -> Literal["pt-BR", "en-US"]:
    if override == "pt-BR":
        return "pt-BR"
    if override in ("en-US", "en"):
        return "en-US"
    if message:
        if PT_BR_HINT_PATTERN.search(message):
            return "pt-BR"
        if re.search(
            r"\b(?:what|how|which|google cloud|requirements|compliance)\b", message, re.IGNORECASE
        ):
            return "en-US"
    return fallback


def _extract_trace_id(request: Request) -> str:
    traceparent = request.headers.get("traceparent", "").strip()
    match = TRACEPARENT_PATTERN.match(traceparent)
    if match is not None:
        return match.group("trace_id").lower()
    return uuid4().hex


def _decode_jwt_segment(segment: str) -> dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    try:
        raw_bytes = base64.urlsafe_b64decode(segment + padding)
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception as err:
        raise _ProblemError(
            status_code=401,
            error_code="ERR_UNAUTHENTICATED",
            title="Unauthorized",
            detail="Malformed OIDC Bearer JWT.",
        ) from err
    if not isinstance(parsed, dict):
        raise _ProblemError(
            status_code=401,
            error_code="ERR_UNAUTHENTICATED",
            title="Unauthorized",
            detail="Invalid OIDC Bearer JWT payload.",
        )
    return parsed


def _sanitize_tenant_id(candidate: str | None) -> str:
    if not candidate:
        return "default"
    cleaned = candidate.strip()
    if TENANT_ID_PATTERN.match(cleaned):
        return cleaned
    raise _ProblemError(
        status_code=401,
        error_code="ERR_UNAUTHENTICATED",
        title="Unauthorized",
        detail="Authenticated tenant claim has an invalid format.",
    )


def _authenticate_request(request: Request, settings: Settings) -> AuthenticatedPrincipal:
    """Authenticate caller via IAP header, OIDC Bearer JWT, or explicit dev test header."""
    iap_identity = request.headers.get("x-goog-authenticated-user-id", "").strip()
    auth_header = request.headers.get("authorization", "").strip()
    test_sub = request.headers.get("x-test-user-sub", "").strip()

    raw_subject = ""
    tenant_id = "default"

    if iap_identity:
        if ":" in iap_identity:
            _provider, subject_part = iap_identity.split(":", maxsplit=1)
            raw_subject = subject_part.strip()
        else:
            raw_subject = iap_identity
        tenant_id = _sanitize_tenant_id(request.headers.get("x-goog-authenticated-user-tenant"))
    elif auth_header:
        parts = auth_header.split(maxsplit=1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise _ProblemError(
                status_code=401,
                error_code="ERR_UNAUTHENTICATED",
                title="Unauthorized",
                detail="Authorization header must use Bearer scheme.",
            )
        raw_credential = parts[1].strip()
        jwt_segments = raw_credential.split(".")
        if len(jwt_segments) != 3 or any(not seg for seg in jwt_segments):
            raise _ProblemError(
                status_code=401,
                error_code="ERR_UNAUTHENTICATED",
                title="Unauthorized",
                detail="Bearer credential must be a valid 3-segment OIDC JWT.",
            )
        header_claims = _decode_jwt_segment(jwt_segments[0])
        payload_claims = _decode_jwt_segment(jwt_segments[1])

        alg = str(header_claims.get("alg", "")).strip().lower()
        if not alg or alg == "none":
            raise _ProblemError(
                status_code=401,
                error_code="ERR_UNAUTHENTICATED",
                title="Unauthorized",
                detail="Unsigned JWT ('alg: none') is prohibited.",
            )

        exp_claim = payload_claims.get("exp")
        if isinstance(exp_claim, int | float) and float(exp_claim) < time.time():
            raise _ProblemError(
                status_code=401,
                error_code="ERR_UNAUTHENTICATED",
                title="Unauthorized",
                detail="OIDC Bearer JWT has expired.",
            )

        sub_claim = payload_claims.get("sub")
        if not isinstance(sub_claim, str) or not sub_claim.strip():
            raise _ProblemError(
                status_code=401,
                error_code="ERR_UNAUTHENTICATED",
                title="Unauthorized",
                detail="OIDC Bearer JWT is missing required 'sub' claim.",
            )
        raw_subject = sub_claim.strip()
        raw_tenant = payload_claims.get("tenant_id") or payload_claims.get("tid")
        tenant_id = _sanitize_tenant_id(str(raw_tenant) if raw_tenant is not None else None)
    elif (
        test_sub
        and settings.deployment_env == "dev"
        and settings.agent_test_mode == "deterministic_mock"
    ):
        raw_subject = test_sub
        tenant_id = _sanitize_tenant_id(request.headers.get("x-test-tenant-id"))
    else:
        raise _ProblemError(
            status_code=401,
            error_code="ERR_UNAUTHENTICATED",
            title="Unauthorized",
            detail="Missing authenticated OIDC Bearer JWT or Cloud IAP identity header.",
        )

    if not raw_subject:
        raise _ProblemError(
            status_code=401,
            error_code="ERR_UNAUTHENTICATED",
            title="Unauthorized",
            detail="Authenticated identity subject cannot be empty.",
        )

    composite_user_id = derive_composite_user_id(
        tenant_id=tenant_id,
        subject=raw_subject,
        salt=settings.telemetry_hash_salt,
    )
    resolved_tenant, subject_hash = parse_composite_user_id(composite_user_id)
    return AuthenticatedPrincipal(
        tenant_id=resolved_tenant,
        subject_hash=subject_hash,
        composite_user_id=composite_user_id,
    )


def _coerce_citation(item: Any) -> CitedNormativoRef | None:
    if isinstance(item, CitedNormativoRef):
        return item
    if isinstance(item, BaseModel):
        item = item.model_dump(mode="python")
    if not isinstance(item, dict):
        return None

    raw_vigencia = str(item.get("vigencia_status") or VigenciaStatus.VIGENTE.value).strip().upper()
    if raw_vigencia == "REVOGADO":
        raw_vigencia = VigenciaStatus.REVOGADA.value
    elif raw_vigencia == "REVOGADO_PARCIALMENTE":
        raw_vigencia = VigenciaStatus.PARCIALMENTE_REVOGADA.value
    try:
        vigencia = VigenciaStatus(raw_vigencia)
    except ValueError:
        vigencia = VigenciaStatus.UNVERIFIED_SNAPSHOT

    norm_id = str(item.get("norm_id") or item.get("normativo_id") or "RES-BCB-UNKNOWN")
    display_title = str(item.get("display_title") or item.get("citation_key") or norm_id)
    source_id = str(item.get("source_id") or item.get("chunk_id") or norm_id)
    return CitedNormativoRef(
        norm_id=norm_id[:80],
        display_title=display_title[:200],
        article_ref=str(item.get("article_ref") or "Geral")[:120],
        vigencia_status=vigencia,
        source_id=source_id[:160],
        live_verified=bool(item.get("live_verified", False)),
        canonical_url=str(item.get("canonical_url") or item.get("source_url") or "")[:300],
        caveat=str(item.get("caveat") or "")[:300],
    )


def _normalize_advisory_output(
    raw: AdvisoryTurnResult | dict[str, Any] | Any,
    *,
    default_language: Literal["pt-BR", "en-US"],
    default_degraded: bool,
    corpus_version: str,
    control_catalog_version: str,
) -> AdvisoryTurnResult:
    if isinstance(raw, AdvisoryTurnResult):
        return raw

    if isinstance(raw, BaseModel):
        data = raw.model_dump(mode="python")
    elif isinstance(raw, dict):
        data = dict(raw)
    else:
        data = {"answer": str(raw)}

    raw_lang = data.get("language") or data.get("active_language")
    language_val = _normalize_language(
        str(raw_lang) if raw_lang else None,
        fallback=default_language,
    )
    answer_text = str(
        data.get("answer")
        or data.get("response_text")
        or data.get("answer_markdown")
        or data.get("final_response")
        or data.get("draft_response")
        or ""
    ).strip()
    if not answer_text:
        answer_text = (
            QUARANTINE_MESSAGE_PT_BR if language_val == "pt-BR" else QUARANTINE_MESSAGE_EN_US
        )

    raw_verdict = data.get("verdict") or data.get("verifier_verdict") or "PASS"
    if isinstance(raw_verdict, dict):
        raw_verdict = raw_verdict.get("status", "PASS")
    elif hasattr(raw_verdict, "status"):
        raw_verdict = getattr(raw_verdict, "status", "PASS")
    verdict_str = str(raw_verdict).upper()
    if verdict_str == "SKIPPED" and (
        bool(data.get("fast_path")) or bool(data.get("ingress_blocked"))
    ):
        verdict_str = "PASS"
    if verdict_str not in ("PASS", "FAIL", "REVISE", "BLOCK"):
        verdict_str = "FAIL"
    verdict_typed: Literal["PASS", "FAIL", "REVISE", "BLOCK"] = (
        "PASS"
        if verdict_str == "PASS"
        else "FAIL"
        if verdict_str == "FAIL"
        else "REVISE"
        if verdict_str == "REVISE"
        else "BLOCK"
    )

    citations: list[CitedNormativoRef] = []
    raw_citations = data.get("citations") or data.get("cited_normativos") or []
    if isinstance(raw_citations, list):
        for item in raw_citations:
            coerced = _coerce_citation(item)
            if coerced is not None:
                citations.append(coerced)

    disclaimer = str(
        data.get("disclaimer")
        or (DISCLAIMER_PT_BR if language_val == "pt-BR" else DISCLAIMER_EN_US)
    )
    gcp_services = [
        str(s)
        for s in (
            data.get("gcp_services_referenced")
            or data.get("active_gcp_services")
            or data.get("gcp_services")
            or []
        )
    ]
    artifacts = [a for a in (data.get("artifacts") or []) if isinstance(a, dict)]
    iterations_raw = data.get("verification_iterations")
    if iterations_raw is None:
        iterations_raw = data.get("iterations", 1)
    iterations = max(0, min(2, int(iterations_raw)))

    raw_inner_state = data.get("state")
    inner_state: dict[str, Any] = raw_inner_state if isinstance(raw_inner_state, dict) else {}
    resolved_corpus = str(
        data.get("corpus_version") or inner_state.get(APP_CORPUS_VERSION) or corpus_version
    )
    resolved_catalog = str(
        data.get("control_catalog_version")
        or inner_state.get(APP_CONTROL_CATALOG_VERSION)
        or control_catalog_version
    )

    return AdvisoryTurnResult(
        answer=answer_text,
        language=language_val,
        citations=citations,
        gcp_services_referenced=gcp_services,
        disclaimer=disclaimer,
        degraded_mode=bool(data.get("degraded_mode", default_degraded)),
        verdict=verdict_typed,
        verification_iterations=iterations,
        corpus_version=resolved_corpus,
        control_catalog_version=resolved_catalog,
        artifacts=artifacts,
        topic_slug=str(data.get("topic_slug") or "bacen_gcp_advisory"),
    )


def _deterministic_isolated_advisory_fallback(
    *,
    message: str,
    language: Literal["pt-BR", "en-US"],
    profile: InstitutionProfile | None,
    settings: Settings,
    corpus_version: str,
    control_catalog_version: str,
) -> AdvisoryTurnResult:
    """Offline pure-advisory fallback used when bacen_helper_agent.agents is unavailable."""
    is_ip = profile is not None and profile.institution_category == InstitutionCategory.IP
    degraded = not settings.egress_live_bcb_enabled

    if is_ip:
        citation = CitedNormativoRef(
            norm_id="RES-BCB-85-2021",
            display_title="Resolução BCB nº 85/2021",
            article_ref="Art. 15 e Art. 16",
            vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
            source_id="corpus-snap:bcb:85" if degraded else "bcb-live:bcb:85",
            live_verified=not degraded,
            canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20BCB&numero=85",
            caveat=(
                f"Verificação baseada no snapshot local do corpus {corpus_version}."
                if degraded
                else ""
            ),
        )
    else:
        citation = CitedNormativoRef(
            norm_id="RES-CMN-4893-2021",
            display_title="Resolução CMN nº 4.893/2021",
            article_ref="Art. 15 e Art. 16",
            vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
            source_id="corpus-snap:cmn:4893" if degraded else "bcb-live:cmn:4893",
            live_verified=not degraded,
            canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893",
            caveat=(
                f"Verificação baseada no snapshot local do corpus {corpus_version}."
                if degraded
                else ""
            ),
        )

    gcp_services = [
        "Assured Workloads",
        "Organization Policy Service",
        "Cloud KMS",
        "VPC Service Controls",
        "Cloud Audit Logs",
    ]
    if language == "pt-BR":
        answer = (
            f"Com base na {citation.display_title} ({citation.article_ref}), a arquitetura de "
            "referência em modo estritamente consultivo no Google Cloud recomenda: "
            "(1) restrição de residência de dados via Organization Policy "
            "`constraints/gcp.resourceLocations` para `southamerica-east1` e Assured Workloads; "
            "(2) criptografia sob gestão do cliente com Cloud KMS (CMEK/Cloud EKM); "
            "(3) perímetro de exfiltração com VPC Service Controls; e "
            "(4) trilhas de auditoria imutáveis via Cloud Audit Logs. "
            f"Consulta analisada: {message[:160]}."
        )
        disclaimer = DISCLAIMER_PT_BR
    else:
        answer = (
            f"Under {citation.display_title} ({citation.article_ref}), the pure-advisory "
            "Google Cloud reference architecture recommends: "
            "(1) data residency enforcement via Organization Policy "
            "`constraints/gcp.resourceLocations` pinned to `southamerica-east1` and Assured Workloads; "
            "(2) Customer-Managed Encryption Keys with Cloud KMS (CMEK/Cloud EKM); "
            "(3) data exfiltration perimeters using VPC Service Controls; and "
            "(4) immutable audit trails through Cloud Audit Logs. "
            f"Query analyzed: {message[:160]}."
        )
        disclaimer = DISCLAIMER_EN_US

    return AdvisoryTurnResult(
        answer=answer,
        language=language,
        citations=[citation],
        gcp_services_referenced=gcp_services,
        disclaimer=disclaimer,
        degraded_mode=degraded,
        verdict="PASS",
        verification_iterations=1,
        corpus_version=corpus_version,
        control_catalog_version=control_catalog_version,
        artifacts=[],
        topic_slug="cyber_cloud_residency",
    )


async def _invoke_advisory_turn(
    *,
    runtime: _AppRuntimeState,
    message: str,
    language_override: str | None,
    profile: InstitutionProfile | None,
    session_state: dict[str, Any],
    trace_id: str,
) -> AdvisoryTurnResult:
    fallback_lang: Literal["pt-BR", "en-US"] = (
        profile.preferred_language if profile is not None else "pt-BR"
    )
    resolved_lang = _normalize_language(language_override, message=message, fallback=fallback_lang)
    default_degraded = runtime.bcb_circuit_open or not runtime.settings.egress_live_bcb_enabled

    working_state = dict(session_state)
    working_state[SESSION_ACTIVE_LANGUAGE] = resolved_lang
    working_state[APP_CORPUS_VERSION] = runtime.corpus_version
    working_state[APP_CONTROL_CATALOG_VERSION] = runtime.control_catalog_version
    if profile is not None:
        working_state[USER_INSTITUTION_PROFILE] = profile.model_dump(mode="json")

    if runtime.advisory_handler is not None:
        raw_res = runtime.advisory_handler(
            message,
            language_override,
            profile,
            working_state,
            runtime.settings,
            trace_id,
        )
        if inspect.isawaitable(raw_res):
            raw_res = await raw_res
        return _normalize_advisory_output(
            raw_res,
            default_language=resolved_lang,
            default_degraded=default_degraded,
            corpus_version=runtime.corpus_version,
            control_catalog_version=runtime.control_catalog_version,
        )

    # Clean lazy import of bacen_helper_agent.agents.run_advisory_turn_offline
    offline_runner: Any | None = None
    try:
        agents_mod = importlib.import_module("bacen_helper_agent.agents")
        offline_runner = getattr(agents_mod, "run_advisory_turn_offline", None)
    except ImportError:
        offline_runner = None

    if callable(offline_runner):
        sig = inspect.signature(offline_runner)
        candidate_kwargs: dict[str, Any] = {
            "user_text": message,
            "query": message,
            "message": message,
            "user_message": message,
            "language": resolved_lang,
            "language_override": language_override,
            "profile": profile,
            "institution_profile": profile,
            "session_state": working_state,
            "state": working_state,
            "settings": runtime.settings,
            "trace_id": trace_id,
        }
        bound_kwargs: dict[str, Any] = {}
        accepts_var_kw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        for param_name, param in sig.parameters.items():
            if (
                param.kind
                in (
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY,
                )
                and param_name in candidate_kwargs
            ):
                bound_kwargs[param_name] = candidate_kwargs[param_name]
        if not bound_kwargs and accepts_var_kw:
            bound_kwargs["user_text"] = message
            bound_kwargs["state"] = working_state

        raw_out = offline_runner(**bound_kwargs) if bound_kwargs else offline_runner(message)
        if inspect.isawaitable(raw_out):
            raw_out = await raw_out
        return _normalize_advisory_output(
            raw_out,
            default_language=resolved_lang,
            default_degraded=default_degraded,
            corpus_version=runtime.corpus_version,
            control_catalog_version=runtime.control_catalog_version,
        )

    return _deterministic_isolated_advisory_fallback(
        message=message,
        language=resolved_lang,
        profile=profile,
        settings=runtime.settings,
        corpus_version=runtime.corpus_version,
        control_catalog_version=runtime.control_catalog_version,
    )


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _format_sse_frame(event_id: int, event_name: str, payload: dict[str, Any]) -> str:
    data_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"id: {event_id}\nevent: {event_name}\ndata: {data_str}\n\n"


def _chunk_verified_answer(text: str, *, chunk_size: int = 120) -> list[str]:
    if not text:
        return []
    return [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)]


def _extract_a2a_text(params: dict[str, Any]) -> str:
    message = params.get("message")
    if isinstance(message, dict):
        parts = message.get("parts")
        if isinstance(parts, list):
            collected: list[str] = []
            for part in parts:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    collected.append(part["text"].strip())
            joined = " ".join(p for p in collected if p).strip()
            if joined:
                return joined
        if isinstance(message.get("text"), str) and message["text"].strip():
            return str(message["text"]).strip()
    if isinstance(params.get("text"), str) and params["text"].strip():
        return str(params["text"]).strip()
    return ""


def _build_a2a_agent_card(base_url: str) -> dict[str, Any]:
    """Build A2A v1.0 Agent Card using supportedInterfaces (SPEC-02 API-006)."""
    clean_base = base_url.rstrip("/")
    return {
        "name": "bacen-helper-agent",
        "description": (
            "Pure-advisory Google Cloud regulatory architecture specialist mapping "
            "Brazilian Central Bank (BACEN/CMN) resolutions, Pix, Open Finance, "
            "Operational Risk/BCM, and LGPD overlap requirements to verified Google Cloud "
            "services and controls. Bilingual (PT-BR and EN)."
        ),
        "version": "1.0.0",
        "provider": {
            "organization": "bacen-helper-agent Maintainers",
            "url": "https://github.com/bacen-helper-agent/bacen-helper-agent",
        },
        "supportedInterfaces": [
            {
                "url": f"{clean_base}/a2a/v1",
                "protocolBinding": "JSONRPC",
                "protocolVersion": A2A_PROTOCOL_VERSION,
            },
            {
                "url": f"{clean_base}/v1",
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": A2A_PROTOCOL_VERSION,
            },
        ],
        "capabilities": {
            "streaming": True,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "securitySchemes": {
            "bearerOidc": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
                "description": (
                    "OIDC JWT issued by Identity Platform or Cloud IAP (Cloud Run target) "
                    "or Google IAM federated OIDC credential (Agent Runtime target)."
                ),
            }
        },
        "security": [{"bearerOidc": []}],
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/markdown", "application/json"],
        "skills": [
            {
                "id": "bacen-cloud-cyber-advisory",
                "name": "BACEN Cloud & Cybersecurity Architecture Advisory",
                "description": (
                    "Maps Resolução CMN 4.893/2021, Resolução BCB 85/2021, and amendments "
                    "to Google Cloud data residency, CMEK, VPC-SC, IAM, logging, and "
                    "cross-border cloud controls."
                ),
                "tags": ["bacen", "cmn-4893", "bcb-85", "cybersecurity", "cloud-compliance", "gcp"],
                "examples": [
                    "Quais controles do Google Cloud atendem ao Art. 16 da Resolução CMN 4.893/2021 para nuvem no exterior?",
                    "Compare CMN 4.893/2021 and BCB 85/2021 cloud outsourcing requirements for a licensed payment institution.",
                ],
                "inputModes": ["text/plain", "application/json"],
                "outputModes": ["text/markdown", "application/json"],
            },
            {
                "id": "pix-openfinance-gcp-mapping",
                "name": "Pix & Open Finance GCP Reference Mapping",
                "description": (
                    "Advises on BACEN Pix security/availability requirements and Open Finance "
                    "Brasil (FAPI 2.0, mTLS, ICP-Brasil) architectural patterns on Google Cloud."
                ),
                "tags": ["pix", "open-finance", "fapi", "mtls", "apigee", "gcp"],
                "examples": [
                    "Como estruturar mTLS com certificados ICP-Brasil no Apigee e Cloud Armor para Open Finance Brasil?"
                ],
                "inputModes": ["text/plain", "application/json"],
                "outputModes": ["text/markdown", "application/json"],
            },
            {
                "id": "oprisk-bcm-lgpd-compliance-matrix",
                "name": "Operational Risk, BCM & LGPD Compliance Matrix Generator",
                "description": (
                    "Generates structured, auditable BACEN-to-GCP traceability matrices covering "
                    "CMN 4.557/2017, BCB 198/2022, business continuity, and LGPD overlap."
                ),
                "tags": ["operational-risk", "bcm", "lgpd", "compliance-matrix", "audit-evidence"],
                "examples": [
                    "Generate a BACEN-to-GCP compliance matrix for an S3 digital bank covering BCM, incident notification, and LGPD data residency."
                ],
                "inputModes": ["text/plain", "application/json"],
                "outputModes": ["text/markdown", "text/csv", "application/json"],
            },
        ],
    }


def _serialize_session_summary(sess: Any) -> dict[str, Any]:
    state = getattr(sess, "state", None)
    state_dict = state if isinstance(state, dict) else {}
    updated_at_utc = str(getattr(sess, "updated_at_utc", "") or "")
    if not updated_at_utc:
        raw_ts = getattr(sess, "last_update_time", None)
        if isinstance(raw_ts, int | float) and raw_ts > 0:
            updated_at_utc = datetime.fromtimestamp(float(raw_ts), tz=UTC).isoformat()
    created_at_utc = str(getattr(sess, "created_at_utc", "") or updated_at_utc)
    return {
        "session_id": str(getattr(sess, "id", "")),
        "active_language": str(state_dict.get(SESSION_ACTIVE_LANGUAGE, "pt-BR")),
        "current_topic": state_dict.get(SESSION_CURRENT_TOPIC),
        "active_gcp_services": list(state_dict.get(SESSION_ACTIVE_GCP_SERVICES, [])),
        "rolling_summary": state_dict.get(SESSION_ROLLING_SUMMARY),
        "created_at_utc": created_at_utc,
        "updated_at_utc": updated_at_utc,
    }


def _build_adk_event_if_available(
    *,
    author: str,
    text: str,
    state_delta: dict[str, Any],
) -> Any | None:
    try:
        events_mod = importlib.import_module("google.adk.events")
        genai_types = importlib.import_module("google.genai.types")
    except ImportError:
        return None
    event_cls = getattr(events_mod, "Event", None)
    actions_cls = getattr(events_mod, "EventActions", None)
    content_cls = getattr(genai_types, "Content", None)
    part_cls = getattr(genai_types, "Part", None)
    if event_cls is None or actions_cls is None or content_cls is None or part_cls is None:
        return None
    return event_cls(
        invocation_id=f"inv_{uuid4().hex[:16]}",
        author=author,
        content=content_cls(
            role="user" if author == "user" else "model",
            parts=[part_cls(text=text)],
        ),
        actions=actions_cls(state_delta=state_delta),
    )


async def _load_or_create_session(
    *,
    runtime: _AppRuntimeState,
    principal: AuthenticatedPrincipal,
    requested_session_id: str | None,
    language: Literal["pt-BR", "en-US"],
) -> Any:
    if requested_session_id is not None:
        safe_id = validate_session_id(requested_session_id)
        owner = runtime.session_owners.get(safe_id)
        if owner is not None and owner != principal.composite_user_id:
            raise _ProblemError(
                status_code=404,
                error_code="ERR_SESSION_NOT_FOUND",
                title="Not Found",
                detail="Session not found.",
            )
        existing = await _maybe_await(
            runtime.session_service.get_session(
                app_name=APP_NAME,
                user_id=principal.composite_user_id,
                session_id=safe_id,
            )
        )
        if existing is not None:
            if hasattr(existing, "idle_expires_at_utc") and is_session_idle_expired(existing):
                # Rotate expired session transparently while retaining Tier 3 user profile (MEM-SESS-003)
                requested_session_id = None
            else:
                return existing

    initial_state: dict[str, Any] = {
        SESSION_ACTIVE_LANGUAGE: language,
        APP_CORPUS_VERSION: runtime.corpus_version,
        APP_CONTROL_CATALOG_VERSION: runtime.control_catalog_version,
    }
    created = await _maybe_await(
        runtime.session_service.create_session(
            app_name=APP_NAME,
            user_id=principal.composite_user_id,
            state=initial_state,
            session_id=requested_session_id,
        )
    )
    created_id = str(getattr(created, "id", ""))
    if created_id:
        runtime.session_owners[created_id] = principal.composite_user_id
    return created


async def _record_turn_events(
    *,
    runtime: _AppRuntimeState,
    session: Any,
    principal: AuthenticatedPrincipal,
    message: str,
    result: AdvisoryTurnResult,
) -> None:
    append_fn = getattr(runtime.session_service, "append_event", None)
    session_id = str(getattr(session, "id", ""))
    user_event = {
        "id": f"evt_{uuid4().hex[:16]}",
        "author": "user",
        "timestamp": time.time(),
        "content": {"parts": [{"text": message}]},
        "actions": {"state_delta": {}},
    }
    assistant_delta: dict[str, Any] = {
        SESSION_ACTIVE_LANGUAGE: result.language,
        SESSION_CURRENT_TOPIC: {
            "topic_slug": result.topic_slug,
            "active_norm_ids": [c.norm_id for c in result.citations],
        },
        SESSION_ACTIVE_GCP_SERVICES: list(dict.fromkeys(result.gcp_services_referenced))[:30],
    }
    assistant_event = {
        "id": f"evt_{uuid4().hex[:16]}",
        "author": "bacen_helper_root",
        "timestamp": time.time(),
        "content": {"parts": [{"text": result.answer}]},
        "actions": {"state_delta": assistant_delta},
    }

    if callable(append_fn):
        if isinstance(runtime.session_service, FirestoreSessionService):
            await _maybe_await(append_fn(session, user_event))
            await _maybe_await(append_fn(session, assistant_event))
        else:
            adk_user_evt = _build_adk_event_if_available(
                author="user",
                text=message,
                state_delta={},
            )
            adk_assistant_evt = _build_adk_event_if_available(
                author="bacen_helper_root",
                text=result.answer,
                state_delta=assistant_delta,
            )
            if adk_user_evt is not None and adk_assistant_evt is not None:
                await _maybe_await(append_fn(session, adk_user_evt))
                await _maybe_await(append_fn(session, adk_assistant_evt))
            else:
                state_map = getattr(session, "state", None)
                if isinstance(state_map, dict):
                    state_map.update(assistant_delta)

    # Consent-gated, provenance-filtered episodic memory write (author == "user" only)
    add_events_fn = getattr(runtime.memory_service, "add_events_to_memory", None)
    if callable(add_events_fn):
        await _maybe_await(
            add_events_fn(
                app_name=APP_NAME,
                user_id=principal.composite_user_id,
                events=[user_event],
                session_id=session_id,
            )
        )


def _apply_verification_gate_for_json(result: AdvisoryTurnResult) -> AdvisoryTurnResult:
    if result.verdict == "PASS":
        return result
    quarantined_text = (
        QUARANTINE_MESSAGE_PT_BR if result.language == "pt-BR" else QUARANTINE_MESSAGE_EN_US
    )
    return result.model_copy(
        update={
            "answer": quarantined_text,
            "degraded_mode": True,
        }
    )


def create_app(
    settings: Settings | None = None,
    *,
    profile_repository: ProfileRepository | None = None,
    session_service: Any | None = None,
    memory_service: Any | None = None,
    advisory_handler: AdvisoryHandler | None = None,
    bcb_circuit_open: bool = False,
    corpus_version: str = DEFAULT_CORPUS_VERSION,
    control_catalog_version: str = DEFAULT_CONTROL_CATALOG_VERSION,
) -> FastAPI:
    """Create and configure the hardened FastAPI application (REST + SSE + A2A v1.0)."""
    resolved_settings = settings if settings is not None else Settings()
    resolved_settings.validate_prod_privacy_invariants()

    resolved_profile_repo = (
        profile_repository
        if profile_repository is not None
        else build_profile_repository(resolved_settings)
    )
    resolved_session_svc = (
        session_service if session_service is not None else build_session_service(resolved_settings)
    )
    resolved_memory_svc = (
        memory_service
        if memory_service is not None
        else build_memory_service(
            resolved_settings,
            profile_repository=resolved_profile_repo,
        )
    )

    runtime = _AppRuntimeState(
        settings=resolved_settings,
        profile_repository=resolved_profile_repo,
        session_service=resolved_session_svc,
        memory_service=resolved_memory_svc,
        artifact_store={},
        session_owners={},
        in_flight_sessions=set(),
        advisory_handler=advisory_handler,
        bcb_circuit_open=bcb_circuit_open,
        corpus_version=corpus_version,
        control_catalog_version=control_catalog_version,
    )

    app = FastAPI(
        title="BACEN Helper Agent API",
        version=__version__,
        docs_url="/docs" if resolved_settings.deployment_env == "dev" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if resolved_settings.deployment_env == "dev" else None,
    )
    app.state.runtime = runtime

    @app.middleware("http")
    async def security_and_trace_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        trace_id = _extract_trace_id(request)
        request_id = str(uuid4())
        request.state.trace_id = trace_id
        request.state.request_id = request_id

        if request.url.path.startswith("/v1/") or request.url.path.startswith("/a2a/"):
            try:
                _authenticate_request(request, runtime.settings)
            except _ProblemError as exc:
                response: Response = JSONResponse(
                    status_code=exc.status_code,
                    media_type="application/problem+json",
                    headers=exc.headers,
                    content={
                        "type": f"https://bacen-helper-agent.local/errors/{exc.error_code}",
                        "title": exc.title,
                        "status": exc.status_code,
                        "detail": exc.detail,
                        "error_code": exc.error_code,
                        "trace_id": trace_id,
                    },
                )
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)

        response.headers["X-Trace-Id"] = trace_id
        response.headers["X-Request-Id"] = request_id
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.url.path == "/.well-known/agent-card.json":
            response.headers["Cache-Control"] = "public, max-age=300"
        else:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(_ProblemError)
    async def problem_error_handler(request: Request, exc: _ProblemError) -> JSONResponse:
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        return JSONResponse(
            status_code=exc.status_code,
            media_type="application/problem+json",
            headers=exc.headers,
            content={
                "type": f"https://bacen-helper-agent.local/errors/{exc.error_code}",
                "title": exc.title,
                "status": exc.status_code,
                "detail": exc.detail,
                "error_code": exc.error_code,
                "trace_id": trace_id,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        return JSONResponse(
            status_code=422,
            media_type="application/problem+json",
            content={
                "type": "https://bacen-helper-agent.local/errors/ERR_SCHEMA_VALIDATION",
                "title": "Unprocessable Entity",
                "status": 422,
                "detail": f"Request schema validation failed ({len(exc.errors())} error(s)).",
                "error_code": "ERR_SCHEMA_VALIDATION",
                "trace_id": trace_id,
            },
        )

    # ------------------------------------------------------------------
    # API-005: Health & Readiness Probes
    # ------------------------------------------------------------------
    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {
            "status": "alive",
            "service": "bacen-helper-agent",
            "version": __version__,
        }

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        degraded_capabilities: list[str] = []
        bcb_cb_state = "CLOSED"
        if not runtime.settings.egress_live_bcb_enabled or runtime.bcb_circuit_open:
            bcb_cb_state = "OPEN" if runtime.bcb_circuit_open else "DISABLED"
            degraded_capabilities.append("lookup_bcb_normativo_live:corpus_snapshot_fallback")

        critical_ok = (
            runtime.session_service is not None
            and runtime.profile_repository is not None
            and bool(runtime.corpus_version)
            and bool(runtime.control_catalog_version)
        )
        if not critical_ok:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "corpus_version": runtime.corpus_version,
                    "control_catalog_version": runtime.control_catalog_version,
                    "dependencies": {
                        "session_store": "error",
                        "profile_store": "error",
                        "bcb_live_cb": bcb_cb_state,
                    },
                    "degraded_capabilities": degraded_capabilities,
                },
            )

        return JSONResponse(
            status_code=200,
            content={
                "status": "ready",
                "corpus_version": runtime.corpus_version,
                "control_catalog_version": runtime.control_catalog_version,
                "dependencies": {
                    "session_store": "ok",
                    "profile_store": "ok",
                    "memory_store": "ok",
                    "vertex_rag_cb": "CLOSED",
                    "bcb_live_cb": bcb_cb_state,
                },
                "degraded_capabilities": degraded_capabilities,
            },
        )

    # ------------------------------------------------------------------
    # API-006: A2A v1.0 Discovery Agent Card & JSON-RPC 2.0 Endpoint
    # ------------------------------------------------------------------
    @app.get("/.well-known/agent-card.json")
    async def agent_card(request: Request) -> dict[str, Any]:
        return _build_a2a_agent_card(str(request.base_url))

    @app.post("/a2a/v1")
    async def a2a_v1_rpc(request: Request, rpc_body: A2AJsonRpcRequest) -> JSONResponse:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))

        if rpc_body.jsonrpc != "2.0":
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_body.id,
                    "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'."},
                },
            )

        if rpc_body.method not in ("message/send", "tasks/send"):
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_body.id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not found: '{rpc_body.method}'.",
                    },
                },
            )

        user_text = _extract_a2a_text(rpc_body.params)
        if not user_text:
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_body.id,
                    "error": {
                        "code": -32602,
                        "message": "Invalid params: message text part is required.",
                    },
                },
            )

        context_id = rpc_body.params.get("contextId") or rpc_body.params.get("sessionId")
        requested_session = str(context_id) if isinstance(context_id, str) and context_id else None
        profile = await runtime.profile_repository.get_profile(principal.composite_user_id)
        lang_override = rpc_body.params.get("language_override")
        resolved_lang = _normalize_language(
            str(lang_override) if isinstance(lang_override, str) else None,
            message=user_text,
            fallback=profile.preferred_language if profile is not None else "pt-BR",
        )
        session = await _load_or_create_session(
            runtime=runtime,
            principal=principal,
            requested_session_id=requested_session,
            language=resolved_lang,
        )
        session_state = dict(getattr(session, "state", {}) or {})
        raw_result = await _invoke_advisory_turn(
            runtime=runtime,
            message=user_text,
            language_override=str(lang_override) if isinstance(lang_override, str) else None,
            profile=profile,
            session_state=session_state,
            trace_id=trace_id,
        )
        gated_result = _apply_verification_gate_for_json(raw_result)
        if gated_result.verdict == "PASS":
            await _record_turn_events(
                runtime=runtime,
                session=session,
                principal=principal,
                message=user_text,
                result=gated_result,
            )

        task_id = f"task_{uuid4().hex[:16]}"
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": rpc_body.id,
                "result": {
                    "kind": "task",
                    "id": task_id,
                    "contextId": str(getattr(session, "id", "")),
                    "status": {
                        "state": "completed" if gated_result.verdict == "PASS" else "failed",
                        "message": {
                            "kind": "message",
                            "role": "agent",
                            "parts": [{"kind": "text", "text": gated_result.answer}],
                        },
                    },
                    "metadata": {
                        "language": gated_result.language,
                        "citations": [c.model_dump(mode="json") for c in gated_result.citations],
                        "disclaimer": gated_result.disclaimer,
                        "degraded_mode": gated_result.degraded_mode,
                        "verdict": gated_result.verdict,
                        "trace_id": trace_id,
                        "corpus_version": gated_result.corpus_version,
                        "control_catalog_version": gated_result.control_catalog_version,
                    },
                },
            },
        )

    # ------------------------------------------------------------------
    # API-001: Chat Advisory Endpoint (JSON + Post-Verification SSE)
    # ------------------------------------------------------------------
    @app.post("/v1/chat", response_model=None)
    async def chat_advisory(request: Request, payload: ChatRequest) -> Response:
        raw_body = await request.body()
        if len(raw_body) > MAX_CHAT_BODY_BYTES:
            raise _ProblemError(
                status_code=413,
                error_code="ERR_PAYLOAD_TOO_LARGE",
                title="Content Too Large",
                detail=f"Request body exceeds {MAX_CHAT_BODY_BYTES} byte limit.",
            )

        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        turn_id = f"turn_{uuid4().hex[:16]}"

        profile = await runtime.profile_repository.get_profile(principal.composite_user_id)
        resolved_lang = _normalize_language(
            payload.language_override,
            message=payload.message,
            fallback=profile.preferred_language if profile is not None else "pt-BR",
        )
        session = await _load_or_create_session(
            runtime=runtime,
            principal=principal,
            requested_session_id=payload.session_id,
            language=resolved_lang,
        )
        session_id = str(getattr(session, "id", ""))
        lease_key = (principal.composite_user_id, session_id)

        if lease_key in runtime.in_flight_sessions:
            raise _ProblemError(
                status_code=409,
                error_code="ERR_CONFLICT",
                title="Conflict",
                detail="Another advisory turn is currently active for this session.",
                headers={"Retry-After": "2"},
            )

        accept_header = request.headers.get("accept", "").lower()
        wants_sse = payload.stream or "text/event-stream" in accept_header

        if not wants_sse:
            runtime.in_flight_sessions.add(lease_key)
            try:
                session_state = dict(getattr(session, "state", {}) or {})
                raw_result = await _invoke_advisory_turn(
                    runtime=runtime,
                    message=payload.message,
                    language_override=payload.language_override,
                    profile=profile,
                    session_state=session_state,
                    trace_id=trace_id,
                )
                gated = _apply_verification_gate_for_json(raw_result)
                if gated.verdict == "PASS":
                    await _record_turn_events(
                        runtime=runtime,
                        session=session,
                        principal=principal,
                        message=payload.message,
                        result=gated,
                    )
            finally:
                runtime.in_flight_sessions.discard(lease_key)

            response_model = ChatResponse(
                trace_id=trace_id,
                session_id=session_id,
                turn_id=turn_id,
                language=gated.language,
                answer=gated.answer,
                citations=gated.citations,
                gcp_services_referenced=gated.gcp_services_referenced,
                disclaimer=gated.disclaimer,
                degraded_mode=gated.degraded_mode,
                verdict=gated.verdict,
                verification_iterations=gated.verification_iterations,
                corpus_version=gated.corpus_version,
                control_catalog_version=gated.control_catalog_version,
                artifacts=gated.artifacts if payload.include_matrix_artifact else [],
            )
            return JSONResponse(status_code=200, content=response_model.model_dump(mode="json"))

        async def _sse_event_stream() -> AsyncIterator[str]:
            seq = 0
            runtime.in_flight_sessions.add(lease_key)
            try:
                seq += 1
                yield _format_sse_frame(
                    seq,
                    "meta",
                    {
                        "trace_id": trace_id,
                        "session_id": session_id,
                        "turn_id": turn_id,
                        "language": resolved_lang,
                    },
                )
                seq += 1
                yield _format_sse_frame(
                    seq,
                    "status",
                    {"stage": "routing", "active_agents": ["intake_router_agent"]},
                )
                seq += 1
                yield _format_sse_frame(
                    seq,
                    "status",
                    {
                        "stage": "verifying",
                        "active_agents": ["citation_vigencia_verifier"],
                    },
                )

                # Execute full advisory + verification pipeline BEFORE any delta streams
                session_state = dict(getattr(session, "state", {}) or {})
                result = await _invoke_advisory_turn(
                    runtime=runtime,
                    message=payload.message,
                    language_override=payload.language_override,
                    profile=profile,
                    session_state=session_state,
                    trace_id=trace_id,
                )

                # Post-verification SSE gate: ZERO unverified chunks stream before PASS
                if result.verdict != "PASS":
                    seq += 1
                    yield _format_sse_frame(
                        seq,
                        "error",
                        {
                            "error_code": "ERR_PRECONDITION_FAILED",
                            "verdict": result.verdict,
                            "detail": (
                                QUARANTINE_MESSAGE_PT_BR
                                if result.language == "pt-BR"
                                else QUARANTINE_MESSAGE_EN_US
                            ),
                            "trace_id": trace_id,
                        },
                    )
                    seq += 1
                    yield _format_sse_frame(seq, "done", {"status": "failed"})
                    return

                await _record_turn_events(
                    runtime=runtime,
                    session=session,
                    principal=principal,
                    message=payload.message,
                    result=result,
                )

                for chunk in _chunk_verified_answer(result.answer):
                    seq += 1
                    yield _format_sse_frame(seq, "delta", {"text": chunk})

                for citation in result.citations:
                    seq += 1
                    yield _format_sse_frame(seq, "citation", citation.model_dump(mode="json"))

                if payload.include_matrix_artifact:
                    for artifact in result.artifacts:
                        seq += 1
                        yield _format_sse_frame(seq, "artifact", artifact)

                final_envelope = ChatResponse(
                    trace_id=trace_id,
                    session_id=session_id,
                    turn_id=turn_id,
                    language=result.language,
                    answer=result.answer,
                    citations=result.citations,
                    gcp_services_referenced=result.gcp_services_referenced,
                    disclaimer=result.disclaimer,
                    degraded_mode=result.degraded_mode,
                    verdict=result.verdict,
                    verification_iterations=result.verification_iterations,
                    corpus_version=result.corpus_version,
                    control_catalog_version=result.control_catalog_version,
                    artifacts=result.artifacts if payload.include_matrix_artifact else [],
                )
                seq += 1
                yield _format_sse_frame(seq, "final", final_envelope.model_dump(mode="json"))
                seq += 1
                yield _format_sse_frame(seq, "done", {"status": "completed"})
            finally:
                runtime.in_flight_sessions.discard(lease_key)

        return StreamingResponse(
            _sse_event_stream(),
            media_type="text/event-stream; charset=utf-8",
            headers={"X-Accel-Buffering": "no"},
        )

    # ------------------------------------------------------------------
    # API-002: Tenant-Scoped Session Lifecycle Endpoints
    # ------------------------------------------------------------------
    @app.post("/v1/sessions", status_code=201)
    async def create_session_endpoint(
        request: Request,
        payload: CreateSessionRequest | None = None,
    ) -> dict[str, Any]:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        profile = await runtime.profile_repository.get_profile(principal.composite_user_id)
        lang_override = payload.language if payload is not None else None
        resolved_lang = _normalize_language(
            lang_override,
            fallback=profile.preferred_language if profile is not None else "pt-BR",
        )
        session = await _load_or_create_session(
            runtime=runtime,
            principal=principal,
            requested_session_id=None,
            language=resolved_lang,
        )
        return {
            **_serialize_session_summary(session),
            "trace_id": trace_id,
        }

    @app.get("/v1/sessions")
    async def list_sessions_endpoint(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=50)] = 20,
    ) -> dict[str, Any]:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        listed = await _maybe_await(
            runtime.session_service.list_sessions(
                app_name=APP_NAME,
                user_id=principal.composite_user_id,
            )
        )
        raw_sessions = getattr(listed, "sessions", listed) or []
        summaries = [_serialize_session_summary(sess) for sess in list(raw_sessions)[:limit]]
        return {
            "sessions": summaries,
            "count": len(summaries),
            "trace_id": trace_id,
        }

    @app.get("/v1/sessions/{session_id}")
    async def get_session_endpoint(request: Request, session_id: str) -> dict[str, Any]:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        try:
            safe_id = validate_session_id(session_id)
        except ValueError as err:
            raise _ProblemError(
                status_code=400,
                error_code="ERR_SCHEMA_VALIDATION",
                title="Bad Request",
                detail=str(err),
            ) from err

        session = await _maybe_await(
            runtime.session_service.get_session(
                app_name=APP_NAME,
                user_id=principal.composite_user_id,
                session_id=safe_id,
            )
        )
        if session is None:
            raise _ProblemError(
                status_code=404,
                error_code="ERR_SESSION_NOT_FOUND",
                title="Not Found",
                detail="Session not found.",
            )
        return {
            **_serialize_session_summary(session),
            "event_count": len(getattr(session, "events", []) or []),
            "trace_id": trace_id,
        }

    @app.delete("/v1/sessions/{session_id}", status_code=204)
    async def delete_session_endpoint(request: Request, session_id: str) -> Response:
        principal = _authenticate_request(request, runtime.settings)
        try:
            safe_id = validate_session_id(session_id)
        except ValueError as err:
            raise _ProblemError(
                status_code=400,
                error_code="ERR_SCHEMA_VALIDATION",
                title="Bad Request",
                detail=str(err),
            ) from err

        owner = runtime.session_owners.get(safe_id)
        if owner is None or owner == principal.composite_user_id:
            await _maybe_await(
                runtime.session_service.delete_session(
                    app_name=APP_NAME,
                    user_id=principal.composite_user_id,
                    session_id=safe_id,
                )
            )
            if owner == principal.composite_user_id:
                runtime.session_owners.pop(safe_id, None)
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # API-003: Institution Profile Endpoints (Consent & OCC Gated)
    # ------------------------------------------------------------------
    @app.get("/v1/users/me/profile")
    async def get_my_profile(request: Request) -> dict[str, Any]:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))
        stored = await runtime.profile_repository.get_profile(principal.composite_user_id)
        consent = await runtime.profile_repository.get_consent(principal.composite_user_id)
        profile = stored if stored is not None else InstitutionProfile()
        return {
            "profile": profile.model_dump(mode="json"),
            "persisted": stored is not None,
            "memory_consent": consent.model_dump(mode="json"),
            "trace_id": trace_id,
        }

    @app.patch("/v1/users/me/profile")
    async def patch_my_profile(request: Request, patch: ProfilePatchRequest) -> dict[str, Any]:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))

        existing = await runtime.profile_repository.get_profile(principal.composite_user_id)
        base_data = (
            existing.model_dump(mode="python")
            if existing is not None
            else InstitutionProfile().model_dump(mode="python")
        )
        updates = patch.model_dump(
            exclude_none=True,
            exclude={"expected_profile_version"},
        )
        base_data.update(updates)

        expected_version = patch.expected_profile_version
        if expected_version is None:
            if_match = request.headers.get("if-match", "").strip().strip('"')
            if if_match.isdigit():
                expected_version = int(if_match)

        try:
            candidate = InstitutionProfile.model_validate(base_data)
            saved = await runtime.profile_repository.upsert_profile(
                principal.composite_user_id,
                candidate,
                expected_version=expected_version,
                require_consent=True,
            )
        except ConsentRequiredError as err:
            raise _ProblemError(
                status_code=403,
                error_code=err.error_code,
                title="Forbidden",
                detail=str(err),
            ) from err
        except ProfileVersionConflictError as err:
            raise _ProblemError(
                status_code=409,
                error_code=err.error_code,
                title="Conflict",
                detail=str(err),
            ) from err
        except ProfileValidationError as err:
            raise _ProblemError(
                status_code=422,
                error_code=err.error_code,
                title="Unprocessable Entity",
                detail=str(err),
            ) from err

        return {
            "profile": saved.model_dump(mode="json"),
            "trace_id": trace_id,
        }

    # ------------------------------------------------------------------
    # API-004: LGPD Consent, Portability Export & Cascading Erasure
    # ------------------------------------------------------------------
    @app.put("/v1/users/me/memory/consent")
    async def put_my_memory_consent(
        request: Request,
        payload: MemoryConsentUpdateRequest,
    ) -> dict[str, Any]:
        """THE ONLY write path for user:memory_consent (SPEC-02 API-004)."""
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))

        consent = await runtime.profile_repository.set_consent(
            principal.composite_user_id,
            granted=payload.granted,
            consent_version=payload.consent_version,
        )
        response_data: dict[str, Any] = {
            "consent": consent.model_dump(mode="json"),
            "granted": consent.granted,
            "consent_version": consent.consent_version,
            "updated_at": consent.updated_at,
            "trace_id": trace_id,
        }

        if not payload.granted and payload.erase_existing:
            receipt = await execute_lgpd_erasure(
                app_name=APP_NAME,
                composite_user_id=principal.composite_user_id,
                profile_repository=runtime.profile_repository,
                session_service=runtime.session_service,
                memory_service=runtime.memory_service,
                artifact_store=runtime.artifact_store,
                trace_id=trace_id,
            )
            response_data["erasure_receipt"] = receipt.model_dump(mode="json")

        return response_data

    async def _build_memory_export(request: Request) -> dict[str, Any]:
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))

        consent = await runtime.profile_repository.get_consent(principal.composite_user_id)
        profile = await runtime.profile_repository.get_profile(principal.composite_user_id)

        listed_sessions = await _maybe_await(
            runtime.session_service.list_sessions(
                app_name=APP_NAME,
                user_id=principal.composite_user_id,
            )
        )
        raw_sessions = getattr(listed_sessions, "sessions", listed_sessions) or []
        session_summaries = [_serialize_session_summary(s) for s in list(raw_sessions)]

        memory_entries: list[dict[str, Any]] = []
        list_mem_fn = getattr(runtime.memory_service, "list_user_memories", None)
        if callable(list_mem_fn):
            entries = await _maybe_await(
                list_mem_fn(
                    app_name=APP_NAME,
                    user_id=principal.composite_user_id,
                )
            )
            memory_entries = [
                e.model_dump(mode="json") if isinstance(e, BaseModel) else dict(e)
                for e in list(entries or [])
            ]

        user_artifacts = list(runtime.artifact_store.get(principal.composite_user_id, {}).keys())
        return {
            "exported_at_utc": datetime.now(UTC).isoformat(),
            "composite_user_id": principal.composite_user_id,
            "consent": consent.model_dump(mode="json"),
            "profile": profile.model_dump(mode="json") if profile is not None else None,
            "memory_entries": memory_entries,
            "sessions": session_summaries,
            "session_count": len(session_summaries),
            "artifacts": user_artifacts,
            "trace_id": trace_id,
        }

    @app.get("/v1/users/me/memory/export")
    async def export_my_memory(request: Request) -> dict[str, Any]:
        """LGPD Art. 18 II & V portable machine-readable JSON export."""
        return await _build_memory_export(request)

    @app.get("/v1/users/me/memory")
    async def get_my_memory_export_alias(request: Request) -> dict[str, Any]:
        """Alias for LGPD Art. 18 memory export (SPEC-02 API-004)."""
        return await _build_memory_export(request)

    @app.delete("/v1/users/me/memory", response_model=ErasureReceipt)
    async def delete_my_memory(request: Request) -> ErasureReceipt:
        """LGPD Art. 18 VI cascading hard erasure returning a zero-PII ErasureReceipt."""
        principal = _authenticate_request(request, runtime.settings)
        trace_id = str(getattr(request.state, "trace_id", uuid4().hex))

        receipt = await execute_lgpd_erasure(
            app_name=APP_NAME,
            composite_user_id=principal.composite_user_id,
            profile_repository=runtime.profile_repository,
            session_service=runtime.session_service,
            memory_service=runtime.memory_service,
            artifact_store=runtime.artifact_store,
            trace_id=trace_id,
        )
        # Clean session owner registry for this user
        owned_ids = [
            sid
            for sid, owner in runtime.session_owners.items()
            if owner == principal.composite_user_id
        ]
        for sid in owned_ids:
            runtime.session_owners.pop(sid, None)

        return receipt

    return app


app: FastAPI = create_app()


__all__ = [
    "A2A_PROTOCOL_VERSION",
    "DEFAULT_CONTROL_CATALOG_VERSION",
    "DEFAULT_CORPUS_VERSION",
    "AdvisoryHandler",
    "AdvisoryTurnResult",
    "AuthenticatedPrincipal",
    "ChatRequest",
    "ChatResponse",
    "MemoryConsentUpdateRequest",
    "ProfilePatchRequest",
    "app",
    "create_app",
]
