"""GcpComplianceMappingToolset and canonical tools TOOL-004 and TOOL-005 (SPEC-02)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import time
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field, ValidationError, model_validator

from bacen_helper_agent.schemas import (
    RegulatoryDomain,
    StrictModel,
    ToolError,
    ToolErrorCode,
    ToolMetadata,
    ToolResult,
)
from bacen_helper_agent.tools.control_catalog import (
    ControlCatalogRepository,
    ControlEntry,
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


INLINE_MAX_ROWS: int = 15
INLINE_MAX_BYTES: int = 12_288
PREVIEW_MAX_ROWS: int = 10
MAX_ACTIVE_GCP_SERVICES: int = 30
FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@")


class MatrixFormat(StrEnum):
    """Supported compliance matrix output formats."""

    MARKDOWN = "markdown"
    JSON = "json"
    CSV = "csv"


class GetGcpControlMappingInput(StrictModel):
    """Input contract for TOOL-004 (get_gcp_control_mapping)."""

    norm_ids: list[str] = Field(default_factory=list, max_length=15)
    domains: list[RegulatoryDomain] = Field(default_factory=list, max_length=5)
    gcp_services: list[str] = Field(default_factory=list, max_length=15)
    categories: list[str] = Field(default_factory=list, max_length=10)
    brazil_residency_priority: bool = Field(default=True)
    limit: int = Field(default=10, ge=1, le=20)
    offset: int = Field(default=0, ge=0, le=100)

    @model_validator(mode="after")
    def _require_at_least_one_filter(self) -> GetGcpControlMappingInput:
        if not (self.norm_ids or self.domains or self.gcp_services or self.categories):
            raise ValueError(
                "At least one of norm_ids, domains, gcp_services, or categories must be provided."
            )
        return self


class GetGcpControlMappingOutput(StrictModel):
    """Output data payload for TOOL-004."""

    control_catalog_version: str = Field(max_length=64)
    total_matches: int = Field(ge=0)
    has_more: bool
    next_offset: int | None = Field(default=None, ge=1, le=100)
    used_domain_fallback: bool = False
    mappings: list[ControlEntry] = Field(max_length=20)


class GenerateComplianceMatrixInput(StrictModel):
    """Input contract for TOOL-005 (generate_compliance_matrix)."""

    title: str = Field(min_length=5, max_length=160)
    control_ids: list[str] = Field(min_length=1, max_length=60)
    output_format: MatrixFormat = Field(default=MatrixFormat.MARKDOWN)
    language: Literal["pt-BR", "en-US"] = Field(default="pt-BR")
    include_audit_evidence: bool = Field(default=True)
    include_shared_responsibility: bool = Field(default=True)
    force_artifact_export: bool = Field(default=False)


class ArtifactReference(StrictModel):
    """Metadata describing an ADK-persisted compliance matrix artifact."""

    artifact_filename: str = Field(max_length=128)
    artifact_version: int = Field(ge=0)
    mime_type: Literal["text/markdown", "application/json", "text/csv"]
    byte_size: int = Field(ge=1)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class GenerateComplianceMatrixOutput(StrictModel):
    """Output data payload for TOOL-005."""

    control_catalog_version: str = Field(max_length=64)
    title: str = Field(max_length=160)
    output_format: MatrixFormat
    row_count: int = Field(ge=1, le=60)
    missing_control_ids: list[str] = Field(default_factory=list, max_length=60)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    byte_size: int = Field(ge=1)
    offloaded_to_artifact: bool
    inline_preview: str = Field(max_length=INLINE_MAX_BYTES)
    artifact: ArtifactReference | None = None


def _sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection per SPEC-02 EARS-T005-3."""
    if value and value.startswith(FORMULA_PREFIXES):
        return f"'{value}"
    return value


def _escape_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def _row_dict(
    entry: ControlEntry,
    *,
    include_audit_evidence: bool,
    include_shared_responsibility: bool,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "control_id": entry.control_id,
        "norm_id": entry.norm_id,
        "clause_ref": entry.clause_ref,
        "domain": entry.domain.value,
        "requirement_summary": entry.requirement_summary,
        "gcp_services": entry.gcp_services,
        "gcp_controls": entry.gcp_controls,
    }
    if include_shared_responsibility:
        row["responsibility_owner"] = entry.responsibility_owner.value
        row["shared_responsibility_notes"] = entry.shared_responsibility_notes
    if include_audit_evidence:
        row["audit_evidence"] = entry.audit_evidence
    return row


def _render_markdown(
    title: str,
    entries: list[ControlEntry],
    *,
    language: Literal["pt-BR", "en-US"],
    include_audit_evidence: bool,
    include_shared_responsibility: bool,
) -> str:
    if language == "pt-BR":
        headers = ["Control ID", "Normativo", "Cláusula", "Serviços GCP", "Controles GCP"]
        if include_shared_responsibility:
            headers.append("Responsabilidade")
        if include_audit_evidence:
            headers.append("Evidências de Auditoria")
    else:
        headers = ["Control ID", "Normative", "Clause", "GCP Services", "GCP Controls"]
        if include_shared_responsibility:
            headers.append("Responsibility Owner")
        if include_audit_evidence:
            headers.append("Audit Evidence")

    lines = [
        f"### {title}",
        "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for entry in entries:
        cells = [
            _escape_md_cell(entry.control_id),
            _escape_md_cell(entry.norm_id),
            _escape_md_cell(entry.clause_ref),
            _escape_md_cell(", ".join(entry.gcp_services)),
            _escape_md_cell("; ".join(entry.gcp_controls)),
        ]
        if include_shared_responsibility:
            cells.append(_escape_md_cell(entry.responsibility_owner.value))
        if include_audit_evidence:
            cells.append(_escape_md_cell("; ".join(entry.audit_evidence)))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _render_json(
    title: str,
    catalog_version: str,
    entries: list[ControlEntry],
    *,
    include_audit_evidence: bool,
    include_shared_responsibility: bool,
) -> str:
    payload = {
        "title": title,
        "control_catalog_version": catalog_version,
        "row_count": len(entries),
        "rows": [
            _row_dict(
                entry,
                include_audit_evidence=include_audit_evidence,
                include_shared_responsibility=include_shared_responsibility,
            )
            for entry in entries
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _render_csv(
    entries: list[ControlEntry],
    *,
    include_audit_evidence: bool,
    include_shared_responsibility: bool,
) -> str:
    buf = io.StringIO()
    headers = ["control_id", "norm_id", "clause_ref", "domain", "gcp_services", "gcp_controls"]
    if include_shared_responsibility:
        headers.extend(["responsibility_owner", "shared_responsibility_notes"])
    if include_audit_evidence:
        headers.append("audit_evidence")
    writer = csv.writer(buf)
    writer.writerow(headers)
    for entry in entries:
        cells = [
            entry.control_id,
            entry.norm_id,
            entry.clause_ref,
            entry.domain.value,
            "; ".join(entry.gcp_services),
            "; ".join(entry.gcp_controls),
        ]
        if include_shared_responsibility:
            cells.extend([entry.responsibility_owner.value, entry.shared_responsibility_notes])
        if include_audit_evidence:
            cells.append("; ".join(entry.audit_evidence))
        writer.writerow([_sanitize_csv_cell(c) for c in cells])
    return buf.getvalue()


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    suffix = "\n...[truncated]"
    budget = max(0, max_bytes - len(suffix.encode("utf-8")))
    truncated = encoded[:budget].decode("utf-8", errors="ignore")
    return f"{truncated}{suffix}"


def _build_artifact_part(raw_bytes: bytes, mime_type: str) -> Any:
    """Create a google.genai.types.Part for ADK save_artifact with offline fallback."""
    try:
        from google.genai import types
    except ImportError:
        return {"mime_type": mime_type, "data": raw_bytes}
    if hasattr(types.Part, "from_bytes"):
        return types.Part.from_bytes(data=raw_bytes, mime_type=mime_type)
    return {"mime_type": mime_type, "data": raw_bytes}


def _merge_active_gcp_services(
    tool_context: ToolContext | None,
    entries: list[ControlEntry],
) -> None:
    if tool_context is None or not entries:
        return
    state = getattr(tool_context, "state", None)
    if state is None:
        return
    existing = state.get("active_gcp_services")
    merged: list[str] = list(existing) if isinstance(existing, list) else []
    seen = set(merged)
    for entry in entries:
        for svc in entry.gcp_services:
            if svc not in seen and len(merged) < MAX_ACTIVE_GCP_SERVICES:
                merged.append(svc)
                seen.add(svc)
    state["active_gcp_services"] = merged


# ---------------------------------------------------------------------------
# Canonical Tool Functions (TOOL-004, TOOL-005)
# ---------------------------------------------------------------------------


def get_gcp_control_mapping(
    norm_ids: list[str] | None = None,
    domains: list[str] | None = None,
    gcp_services: list[str] | None = None,
    categories: list[str] | None = None,
    brazil_residency_priority: bool = True,
    limit: int = 10,
    offset: int = 0,
    tool_context: ToolContext | None = None,
    *,
    _repository: ControlCatalogRepository | None = None,
) -> dict[str, Any]:
    """Query the versioned BACEN-to-GCP Structured Control Catalog for verified controls.

    Args:
        norm_ids: Optional list of normative IDs or shorthands (e.g., 'RES-CMN-4893-2021', 'BCB 85').
        domains: Optional regulatory domain filters.
        gcp_services: Optional canonical GCP service slugs or display names (e.g., 'cloud-kms').
        categories: Optional control categories (e.g., 'data_residency', 'encryption_kms').
        brazil_residency_priority: Rank southamerica-east1 controls first when True.
        limit: Max controls to return per page (1-20, default 10).
        offset: Pagination offset (0-100).
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope with deterministic GCP control mappings.
    """
    started = time.perf_counter()
    tool_name = "get_gcp_control_mapping"
    try:
        validated = GetGcpControlMappingInput.model_validate(
            {
                "norm_ids": norm_ids or [],
                "domains": domains or [],
                "gcp_services": gcp_services or [],
                "categories": categories or [],
                "brazil_residency_priority": brazil_residency_priority,
                "limit": limit,
                "offset": offset,
            }
        )
    except ValidationError as exc:
        return ToolResult[GetGcpControlMappingOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message=f"Invalid filter parameters for {tool_name}.",
                retryable=False,
                details={
                    "validation_errors": exc.errors(include_url=False, include_context=False)[:5]
                },
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                source_mode="deterministic_catalog",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    repo = _repository or get_control_catalog_repository()
    page, total, used_fallback = repo.query(
        norm_ids=validated.norm_ids,
        domains=validated.domains,
        gcp_services=validated.gcp_services,
        categories=validated.categories,
        brazil_residency_priority=validated.brazil_residency_priority,
        limit=validated.limit,
        offset=validated.offset,
    )
    _merge_active_gcp_services(tool_context, page)

    has_more = (validated.offset + validated.limit) < total
    next_offset = (
        validated.offset + validated.limit
        if has_more and (validated.offset + validated.limit) <= 100
        else None
    )
    data = GetGcpControlMappingOutput(
        control_catalog_version=repo.catalog_version,
        total_matches=total,
        has_more=has_more,
        next_offset=next_offset,
        used_domain_fallback=used_fallback,
        mappings=page,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[GetGcpControlMappingOutput](
        status="degraded" if used_fallback else "ok",
        data=data,
        error=None,
        metadata=ToolMetadata(
            tool_name=tool_name,
            control_catalog_version=repo.catalog_version,
            source_mode="deterministic_catalog",
            latency_ms=latency_ms,
        ),
    ).model_dump(mode="json")


async def generate_compliance_matrix(
    title: str,
    control_ids: list[str],
    output_format: str = "markdown",
    language: str = "pt-BR",
    include_audit_evidence: bool = True,
    include_shared_responsibility: bool = True,
    force_artifact_export: bool = False,
    tool_context: ToolContext | None = None,
    *,
    _repository: ControlCatalogRepository | None = None,
) -> dict[str, Any]:
    """Deterministically render a BACEN-to-GCP compliance matrix with SHA-256 and artifact offloading.

    Args:
        title: Human-readable matrix title in the active user language.
        control_ids: Verified CTL-* control IDs retrieved from get_gcp_control_mapping.
        output_format: Output format ('markdown', 'json', or 'csv').
        language: Header language ('pt-BR' or 'en-US').
        include_audit_evidence: Include audit evidence column/field.
        include_shared_responsibility: Include Shared Responsibility owner/notes.
        force_artifact_export: Force ADK artifact persistence even below inline thresholds.
        tool_context: Injected by Google ADK runtime (omitted from LLM schema).

    Returns:
        Serialized ToolResult envelope with inline preview, SHA-256 checksum, and optional artifact ref.
    """
    started = time.perf_counter()
    tool_name = "generate_compliance_matrix"
    try:
        validated = GenerateComplianceMatrixInput.model_validate(
            {
                "title": title,
                "control_ids": control_ids,
                "output_format": output_format,
                "language": language,
                "include_audit_evidence": include_audit_evidence,
                "include_shared_responsibility": include_shared_responsibility,
                "force_artifact_export": force_artifact_export,
            }
        )
    except ValidationError as exc:
        return ToolResult[GenerateComplianceMatrixOutput](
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
                source_mode="deterministic_catalog",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    repo = _repository or get_control_catalog_repository()
    found, missing = repo.get_by_ids(validated.control_ids)
    if not found:
        return ToolResult[GenerateComplianceMatrixOutput](
            status="error",
            data=None,
            error=ToolError(
                code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                message="None of the supplied control_ids exist in the curated control catalog.",
                retryable=False,
                details={"missing_control_ids": missing},
            ),
            metadata=ToolMetadata(
                tool_name=tool_name,
                control_catalog_version=repo.catalog_version,
                source_mode="deterministic_catalog",
                latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        ).model_dump(mode="json")

    def _render(subset: list[ControlEntry]) -> str:
        if validated.output_format == MatrixFormat.JSON:
            return _render_json(
                validated.title,
                repo.catalog_version,
                subset,
                include_audit_evidence=validated.include_audit_evidence,
                include_shared_responsibility=validated.include_shared_responsibility,
            )
        if validated.output_format == MatrixFormat.CSV:
            return _render_csv(
                subset,
                include_audit_evidence=validated.include_audit_evidence,
                include_shared_responsibility=validated.include_shared_responsibility,
            )
        return _render_markdown(
            validated.title,
            subset,
            language=validated.language,
            include_audit_evidence=validated.include_audit_evidence,
            include_shared_responsibility=validated.include_shared_responsibility,
        )

    full_rendered = _render(found)
    full_bytes = full_rendered.encode("utf-8")
    digest = hashlib.sha256(full_bytes).hexdigest()

    mime_map: dict[MatrixFormat, Literal["text/markdown", "application/json", "text/csv"]] = {
        MatrixFormat.MARKDOWN: "text/markdown",
        MatrixFormat.JSON: "application/json",
        MatrixFormat.CSV: "text/csv",
    }
    ext_map: dict[MatrixFormat, str] = {
        MatrixFormat.MARKDOWN: "md",
        MatrixFormat.JSON: "json",
        MatrixFormat.CSV: "csv",
    }
    mime_type = mime_map[validated.output_format]
    ext = ext_map[validated.output_format]

    should_offload = (
        len(found) > INLINE_MAX_ROWS
        or len(full_bytes) > INLINE_MAX_BYTES
        or validated.force_artifact_export
    )

    artifact_ref: ArtifactReference | None = None
    offloaded = False
    status: Literal["ok", "degraded"] = "ok"
    degraded_error: ToolError | None = None

    if should_offload:
        preview_rendered = _render(found[:PREVIEW_MAX_ROWS])
        inline_preview = _truncate_utf8_bytes(preview_rendered, INLINE_MAX_BYTES)
        save_fn = getattr(tool_context, "save_artifact", None) if tool_context is not None else None
        if callable(save_fn):
            filename = f"compliance_matrix_{digest[:8]}.{ext}"
            part = _build_artifact_part(full_bytes, mime_type)
            last_exc: Exception | None = None
            for _attempt in range(2):
                try:
                    version = await save_fn(filename=filename, artifact=part)
                    artifact_ref = ArtifactReference(
                        artifact_filename=filename,
                        artifact_version=int(version),
                        mime_type=mime_type,
                        byte_size=len(full_bytes),
                        sha256=digest,
                    )
                    offloaded = True
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
            if last_exc is not None:
                status = "degraded"
                degraded_error = ToolError(
                    code=ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE,
                    message="Artifact persistence failed after retry; returning truncated top-10 preview.",
                    retryable=True,
                )
        else:
            status = "degraded"
            degraded_error = ToolError(
                code=ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE,
                message="Artifact service unavailable in current context; returning truncated top-10 preview.",
                retryable=False,
            )
    else:
        inline_preview = full_rendered

    output = GenerateComplianceMatrixOutput(
        control_catalog_version=repo.catalog_version,
        title=validated.title,
        output_format=validated.output_format,
        row_count=len(found),
        missing_control_ids=missing,
        sha256=digest,
        byte_size=len(full_bytes),
        offloaded_to_artifact=offloaded,
        inline_preview=inline_preview,
        artifact=artifact_ref,
    )
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return ToolResult[GenerateComplianceMatrixOutput](
        status=status,
        data=output,
        error=degraded_error,
        metadata=ToolMetadata(
            tool_name=tool_name,
            control_catalog_version=repo.catalog_version,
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


class GcpComplianceMappingToolset(BaseToolset):
    """ADK BaseToolset exposing TOOL-004 and TOOL-005 over the versioned control catalog."""

    def __init__(
        self,
        *,
        tool_filter: ToolPredicate | list[str] | None = None,
        tool_name_prefix: str | None = None,
        repository: ControlCatalogRepository | None = None,
    ) -> None:
        super().__init__(tool_filter=tool_filter, tool_name_prefix=tool_name_prefix)
        self._repository = repository or get_control_catalog_repository()
        self._tools: list[BaseTool] = [
            FunctionTool(func=get_gcp_control_mapping),
            FunctionTool(func=generate_compliance_matrix),
        ]

    async def get_tools(
        self,
        readonly_context: ReadonlyContext | None = None,
    ) -> list[BaseTool]:
        """Return authorized GCP mapping tools matching configured tool_filter."""
        return _filter_tools(list(self._tools), self.tool_filter, readonly_context)

    async def close(self) -> None:
        """No external network resources to close (in-memory immutable catalog)."""
        return None
