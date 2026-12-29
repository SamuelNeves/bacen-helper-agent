"""RegulatoryResearchToolset and canonical tools TOOL-001, TOOL-002, TOOL-003 (SPEC-02)."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field, ValidationError

from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.schemas import (
    InstitutionCategory,
    NormativoType,
    PrudentialSegment,
    RegulatoryDomain,
    StrictModel,
    ToolError,
    ToolErrorCode,
    ToolMetadata,
    ToolResult,
)
from bacen_helper_agent.tools.applicability_rules import (
    ApplicabilityEvaluationResult,
    OpenFinanceRoleLiteral,
    PixRoleLiteral,
    evaluate_applicability,
)
from bacen_helper_agent.tools.bcb_client import (
    BcbNormativoRecord,
    BcbNormativosClient,
)
from bacen_helper_agent.tools.circuit_breaker import (
    POL_CB_VERTEX_RAG,
    CircuitBreaker,
    CircuitState,
)
from bacen_helper_agent.tools.rag_retriever import (
    HybridSearchResult,
    LocalHybridRetriever,
    get_local_hybrid_retriever,
)
from bacen_helper_agent.tools.safe_http import SsrfBlockedError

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


# ---------------------------------------------------------------------------
# Strict Pydantic v2 Input Contracts (TOOL-PRIN-001: extra="forbid")
# ---------------------------------------------------------------------------


class SearchBacenRegulationsInput(StrictModel):
    """Input contract for TOOL-001 (search_bacen_regulations)."""

    query: str = Field(
        min_length=3,
        max_length=500,
        description="Focused regulatory search query in PT-BR or EN.",
    )
    domains: list[RegulatoryDomain] = Field(
        default_factory=list,
        max_length=5,
        description="Optional domain filter narrowing corpus metadata partitions.",
    )
    normativo_types: list[NormativoType] = Field(
        default_factory=list,
        max_length=7,
        description="Optional filter on normative instrument type.",
    )
    normativo_number: str | None = Field(
        default=None,
        pattern=r"^[0-9]{1,6}(/[0-9]{4})?$",
        description="Optional exact normativo number without dots (e.g., '4893' or '4893/2021').",
    )
    include_revoked: bool = Field(
        default=False,
        description="If false, excludes REVOGADA chunks unless explicitly requested for history.",
    )
    top_k: int = Field(
        default=5,
        ge=1,
        le=10,
        description="Maximum number of ranked regulatory excerpts to return (<= 10).",
    )
    offset: int = Field(
        default=0,
        ge=0,
        le=50,
        description="Pagination offset for progressive disclosure.",
    )


class LookupBcbNormativoLiveInput(StrictModel):
    """Input contract for TOOL-002 (lookup_bcb_normativo_live)."""

    normativo_type: NormativoType = Field(
        description="Official BCB/CMN/ANPD normative type (e.g., 'Resolução CMN', 'Resolução BCB').",
    )
    normativo_number: str = Field(
        pattern=r"^[0-9]{1,6}$",
        description="Numeric normativo identifier stripped of dots and year (e.g., '4893', '85').",
    )
    year: int | None = Field(
        default=None,
        ge=1964,
        le=2035,
        description="Optional publication year to disambiguate colliding numbers.",
    )
    include_vinculos: bool = Field(
        default=True,
        description="Include amending, amended, and revoking normative links.",
    )


class CheckNormativeApplicabilityInput(StrictModel):
    """Input contract for TOOL-003 (check_normative_applicability)."""

    institution_category: InstitutionCategory = Field(
        default=InstitutionCategory.UNSPECIFIED,
        description="Regulated entity classification under SFN/SPB.",
    )
    prudential_segment: PrudentialSegment = Field(
        default=PrudentialSegment.UNSPECIFIED,
        description="Prudential segmentation (S1-S5, TIPO_2, TIPO_3, or UNSPECIFIED).",
    )
    operates_pix: bool = Field(default=False)
    pix_role: PixRoleLiteral = Field(default="NONE")
    operates_open_finance: bool = Field(default=False)
    open_finance_role: OpenFinanceRoleLiteral = Field(default="NONE")
    uses_cross_border_dr: bool = Field(default=False)
    handles_personal_data: bool = Field(default=True)
    relevant_cloud_service: bool = Field(default=True)
    domains: list[RegulatoryDomain] = Field(default_factory=list, max_length=5)


def _record_evidence_in_state(
    tool_context: ToolContext | None,
    evidence_items: list[dict[str, Any]],
) -> None:
    """Append grounded citation evidence into temp:specialist_findings via ADK state delta."""
    if tool_context is None or not evidence_items:
        return
    state = getattr(tool_context, "state", None)
    if state is None:
        return

    existing_raw = state.get("temp:specialist_findings")
    findings: dict[str, Any] = dict(existing_raw) if isinstance(existing_raw, dict) else {}
    agent_bucket = str(getattr(tool_context, "agent_name", "") or "regulatory_research")
    current_list_raw = findings.get(agent_bucket)
    current_list: list[dict[str, Any]] = (
        list(current_list_raw) if isinstance(current_list_raw, list) else []
    )
    seen_ids = {
        str(item.get("source_id") or item.get("chunk_id") or "")
        for item in current_list
        if isinstance(item, dict)
    }
    for entry in evidence_items:
        key = str(entry.get("source_id") or entry.get("chunk_id") or "")
        if key and key in seen_ids:
            continue
        current_list.append(entry)
        if key:
            seen_ids.add(key)
    findings[agent_bucket] = current_list
    state["temp:specialist_findings"] = findings


def _validation_error_result(
    tool_name: str,
    exc: ValidationError,
    latency_ms: float,
) -> dict[str, Any]:
    return ToolResult[Any](
        status="error",
        data=None,
        error=ToolError(
            code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
            message=f"Schema validation failed for {tool_name}.",
            retryable=False,
            details={"validation_errors": exc.errors(include_url=False, include_context=False)[:5]},
        ),
        metadata=ToolMetadata(
            tool_name=tool_name,
            source_mode="deterministic_catalog",
            latency_ms=round(latency_ms, 2),
        ),
    ).model_dump(mode="json")


# ---------------------------------------------------------------------------
# Canonical Tool Functions (TOOL-001, TOOL-002, TOOL-003)
# ---------------------------------------------------------------------------


async def search_bacen_regulations(
    query: str,
    domains: list[str] | None = None,
    normativo_types: list[str] | None = None,
    normativo_number: str | None = None,
    include_revoked: bool = False,
    top_k: int = 5,
    offset: int = 0,
    tool_context: ToolContext | None = None,
    *,
    _retriever: LocalHybridRetriever | None = None,
    _circuit_breaker: CircuitBreaker | None = None,
) -> dict[str, Any]:
    """Search curated BACEN, CMN, and ANPD regulatory chunks with metadata and vigencia filtering.

    Args:
        query: Focused search query in PT-BR or English (3-500 chars).
        domains: Optional domain filters (cyber_cloud, pix, open_finance, oprisk_bcm, lgpd_overlap).
        normativo_types: Optional normative type filters (e.g., 'Resolução CMN', 'Resolução BCB').
        normativo_number: Optional exact numeric identifier without dots (e.g., '4893').
        include_revoked: When False (default), excludes REVOGADA norms.
        top_k: Maximum ranked chunks to return (1-10, default 5).
        offset: Pagination offset (0-50).
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope containing ranked token-bounded regulatory chunks.
    """
    started = time.perf_counter()
    tool_name = "search_bacen_regulations"
    try:
        validated = SearchBacenRegulationsInput.model_validate(
            {
                "query": query,
                "domains": domains or [],
                "normativo_types": normativo_types or [],
                "normativo_number": normativo_number,
                "include_revoked": include_revoked,
                "top_k": top_k,
                "offset": offset,
            }
        )
    except ValidationError as exc:
        return _validation_error_result(tool_name, exc, (time.perf_counter() - started) * 1000.0)

    retriever = _retriever or get_local_hybrid_retriever()
    breaker = _circuit_breaker or POL_CB_VERTEX_RAG
    cb_open = breaker.state == CircuitState.OPEN

    search_result = retriever.search(
        query=validated.query,
        domains=validated.domains,
        normativo_types=validated.normativo_types,
        normativo_number=validated.normativo_number,
        include_revoked=validated.include_revoked,
        top_k=validated.top_k,
        offset=validated.offset,
    )

    evidence = [
        {
            "source_id": chunk.chunk_id,
            "chunk_id": chunk.chunk_id,
            "norm_id": chunk.norm_id,
            "citation_key": chunk.citation_key,
            "normativo_type": chunk.normativo_type.value,
            "normativo_number": chunk.normativo_number,
            "article_ref": chunk.article_ref,
            "vigencia_status": chunk.vigencia_snapshot.value,
            "revoked_by": chunk.revoked_by,
            "canonical_url": chunk.canonical_url,
            "live_verification_performed": False,
            "source_mode": "local_bm25_fallback",
        }
        for chunk in search_result.chunks
    ]
    _record_evidence_in_state(tool_context, evidence)

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    status: Literal["ok", "degraded", "error"] = "degraded" if cb_open else "ok"
    error = (
        ToolError(
            code=ToolErrorCode.ERR_CIRCUIT_OPEN,
            message="Vertex RAG circuit breaker is OPEN; served from local BM25 fallback index.",
            retryable=True,
            details=breaker.snapshot(),
        )
        if cb_open
        else None
    )

    return ToolResult[HybridSearchResult](
        status=status,
        data=search_result,
        error=error,
        metadata=ToolMetadata(
            tool_name=tool_name,
            corpus_version=search_result.corpus_version,
            source_mode="local_bm25_fallback",
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


async def lookup_bcb_normativo_live(
    normativo_type: str,
    normativo_number: str,
    year: int | None = None,
    include_vinculos: bool = True,
    tool_context: ToolContext | None = None,
    *,
    _client: BcbNormativosClient | None = None,
    _settings: Settings | None = None,
) -> dict[str, Any]:
    """Verify current vigencia, revocation flags, and amendments of a BCB/CMN/ANPD normativo.

    Args:
        normativo_type: Official normative type (e.g., 'Resolução CMN', 'Resolução BCB', 'Circular').
        normativo_number: Digits-only normative identifier (e.g., '4893', '85', '1').
        year: Optional publication year to disambiguate colliding normative numbers.
        include_vinculos: Whether to include amendment and revocation links.
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope with live or corpus-snapshot vigencia metadata.
    """
    started = time.perf_counter()
    tool_name = "lookup_bcb_normativo_live"
    try:
        validated = LookupBcbNormativoLiveInput.model_validate(
            {
                "normativo_type": normativo_type,
                "normativo_number": normativo_number,
                "year": year,
                "include_vinculos": include_vinculos,
            }
        )
    except ValidationError as exc:
        return _validation_error_result(tool_name, exc, (time.perf_counter() - started) * 1000.0)

    owns_client = _client is None
    client = _client or BcbNormativosClient(settings=_settings or get_settings())
    try:
        outcome = await client.lookup(
            normativo_type=validated.normativo_type,
            normativo_number=validated.normativo_number,
            year=validated.year,
            include_vinculos=validated.include_vinculos,
        )
    except SsrfBlockedError as exc:
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return ToolResult[BcbNormativoRecord](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SSRF_BLOCKED,
                message=str(exc)[:500],
                retryable=False,
                details={"target": exc.target},
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                corpus_version=client.corpus_version,
                source_mode="live_bcb",
                latency_ms=latency_ms,
            ),
        ).model_dump(mode="json")
    finally:
        if owns_client:
            await client.close()

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    if outcome.record is not None:
        rec = outcome.record
        _record_evidence_in_state(
            tool_context,
            [
                {
                    "source_id": rec.source_id,
                    "norm_id": rec.norm_id,
                    "citation_key": rec.citation_key,
                    "normativo_type": rec.normativo_type.value,
                    "normativo_number": rec.normativo_number,
                    "article_ref": "Geral",
                    "vigencia_status": rec.vigencia_status.value,
                    "revoked_by": rec.revoked_by,
                    "canonical_url": rec.canonical_url,
                    "live_verification_performed": rec.live_verification_performed,
                    "source_mode": outcome.source_mode,
                    "staleness_warning": rec.staleness_warning,
                }
            ],
        )

    tool_error: ToolError | None = None
    if outcome.error_code is not None:
        tool_error = ToolError(
            code=outcome.error_code,
            message=(outcome.error_message or outcome.error_code.value)[:500],
            retryable=outcome.retryable,
        )

    return ToolResult[BcbNormativoRecord](
        status=outcome.status,
        data=outcome.record,
        error=tool_error,
        metadata=ToolMetadata(
            tool_name=tool_name,
            corpus_version=client.corpus_version,
            source_mode=outcome.source_mode,
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


def check_normative_applicability(
    institution_category: str = "UNSPECIFIED",
    prudential_segment: str = "UNSPECIFIED",
    operates_pix: bool = False,
    pix_role: str = "NONE",
    operates_open_finance: bool = False,
    open_finance_role: str = "NONE",
    uses_cross_border_dr: bool = False,
    handles_personal_data: bool = True,
    relevant_cloud_service: bool = True,
    domains: list[str] | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate which BACEN, CMN, and ANPD normativos apply to an entity profile.

    Args:
        institution_category: IF_BANCO, IF_COOPERATIVA, IP, CTVM_DTVM_CC, SPSAV, PSTI, FINTECH_BAAS, or UNSPECIFIED.
        prudential_segment: S1..S5, TIPO_2, TIPO_3, or UNSPECIFIED.
        operates_pix: Whether the institution participates in Pix.
        pix_role: NONE, PARTICIPANTE_DIRETO, PARTICIPANTE_INDIRETO, or PSTI.
        operates_open_finance: Whether the institution participates in Open Finance Brasil.
        open_finance_role: NONE, TRANSMISSORA, RECEPTORA, ITP, or INSTITUICAO_INTEGRADORA.
        uses_cross_border_dr: Whether workloads or DR run outside Brazil.
        handles_personal_data: Whether workloads process personal data under LGPD.
        relevant_cloud_service: Whether the workload qualifies as relevant cloud processing/storage.
        domains: Optional list of domains to evaluate (defaults to all 5 v1 domains).
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope with deterministic applicability verdicts and rule IDs.
    """
    started = time.perf_counter()
    tool_name = "check_normative_applicability"
    assumptions: list[str] = []

    # Hydrate unspecified parameters from user:institution_profile if present in ADK state.
    if tool_context is not None and getattr(tool_context, "state", None) is not None:
        raw_profile = tool_context.state.get("user:institution_profile")
        if isinstance(raw_profile, dict):
            if institution_category == "UNSPECIFIED" and raw_profile.get("institution_category"):
                institution_category = str(raw_profile["institution_category"])
                assumptions.append(
                    f"hydrated institution_category={institution_category} from user:institution_profile"
                )
            if prudential_segment == "UNSPECIFIED" and raw_profile.get("prudential_segment"):
                prudential_segment = str(raw_profile["prudential_segment"])
                assumptions.append(
                    f"hydrated prudential_segment={prudential_segment} from user:institution_profile"
                )
            if not operates_pix and bool(raw_profile.get("operates_pix")):
                operates_pix = True
                pix_role = str(raw_profile.get("pix_role", pix_role))
            if not operates_open_finance and bool(raw_profile.get("operates_open_finance")):
                operates_open_finance = True
                open_finance_role = str(raw_profile.get("open_finance_role", open_finance_role))
            if not uses_cross_border_dr and bool(raw_profile.get("uses_cross_border_dr")):
                uses_cross_border_dr = True

    try:
        validated = CheckNormativeApplicabilityInput.model_validate(
            {
                "institution_category": institution_category,
                "prudential_segment": prudential_segment,
                "operates_pix": operates_pix,
                "pix_role": pix_role,
                "operates_open_finance": operates_open_finance,
                "open_finance_role": open_finance_role,
                "uses_cross_border_dr": uses_cross_border_dr,
                "handles_personal_data": handles_personal_data,
                "relevant_cloud_service": relevant_cloud_service,
                "domains": domains or [],
            }
        )
    except ValidationError as exc:
        return _validation_error_result(tool_name, exc, (time.perf_counter() - started) * 1000.0)

    result = evaluate_applicability(
        institution_category=validated.institution_category,
        prudential_segment=validated.prudential_segment,
        operates_pix=validated.operates_pix,
        pix_role=validated.pix_role,
        operates_open_finance=validated.operates_open_finance,
        open_finance_role=validated.open_finance_role,
        uses_cross_border_dr=validated.uses_cross_border_dr,
        handles_personal_data=validated.handles_personal_data,
        relevant_cloud_service=validated.relevant_cloud_service,
        domains=validated.domains or None,
        profile_assumptions=assumptions,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[ApplicabilityEvaluationResult](
        status="ok",
        data=result,
        error=None,
        metadata=ToolMetadata(
            tool_name=tool_name,
            source_mode="deterministic_catalog",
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


class RegulatoryResearchToolset(BaseToolset):
    """ADK BaseToolset exposing TOOL-001, TOOL-002, and TOOL-003 with managed client lifecycle."""

    def __init__(
        self,
        *,
        tool_filter: ToolPredicate | list[str] | None = None,
        tool_name_prefix: str | None = None,
        settings: Settings | None = None,
        bcb_client: BcbNormativosClient | None = None,
        retriever: LocalHybridRetriever | None = None,
    ) -> None:
        super().__init__(tool_filter=tool_filter, tool_name_prefix=tool_name_prefix)
        self._settings = settings or get_settings()
        self._bcb_client = bcb_client or BcbNormativosClient(settings=self._settings)
        self._retriever = retriever or get_local_hybrid_retriever()
        self._tools: list[BaseTool] = [
            FunctionTool(func=search_bacen_regulations),
            FunctionTool(func=lookup_bcb_normativo_live),
            FunctionTool(func=check_normative_applicability),
        ]

    async def get_tools(
        self,
        readonly_context: ReadonlyContext | None = None,
    ) -> list[BaseTool]:
        """Return authorized regulatory research tools matching configured tool_filter."""
        return _filter_tools(list(self._tools), self.tool_filter, readonly_context)

    async def close(self) -> None:
        """Deterministically close shared HTTP transports on runner shutdown."""
        await self._bcb_client.close()
