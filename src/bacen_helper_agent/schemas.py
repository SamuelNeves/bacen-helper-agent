"""Canonical domain enums, Pydantic v2 schemas, and standardized tool envelopes (SPEC-00..04)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Base Pydantic v2 model forbidding unexpected fields (TOOL-PRIN-001)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegulatoryDomain(StrEnum):
    CYBER_CLOUD = "cyber_cloud"
    PIX = "pix"
    OPEN_FINANCE = "open_finance"
    OPRISK_BCM = "oprisk_bcm"
    LGPD_OVERLAP = "lgpd_overlap"


class SpecialistBucket(StrEnum):
    CYBER_CLOUD = "cyber_cloud"
    PIX_OPENFINANCE = "pix_openfinance"
    OPRISK_BCM_LGPD = "oprisk_bcm_lgpd"


class NormativoType(StrEnum):
    RESOLUCAO_CMN = "Resolução CMN"
    RESOLUCAO_BCB = "Resolução BCB"
    RESOLUCAO_CONJUNTA = "Resolução Conjunta"
    INSTRUCAO_NORMATIVA_BCB = "Instrução Normativa BCB"
    CIRCULAR = "Circular"
    LEI_FEDERAL = "Lei Federal"
    RESOLUCAO_ANPD = "Resolução CD/ANPD"


class VigenciaStatus(StrEnum):
    VIGENTE = "VIGENTE"
    VIGENTE_COM_ALTERACOES = "VIGENTE_COM_ALTERACOES"
    REVOGADA = "REVOGADA"
    PARCIALMENTE_REVOGADA = "PARCIALMENTE_REVOGADA"
    VACATIO_LEGIS = "VACATIO_LEGIS"
    UNVERIFIED_SNAPSHOT = "UNVERIFIED_SNAPSHOT"


class InstitutionCategory(StrEnum):
    IF_BANCO = "IF_BANCO"
    IF_COOPERATIVA = "IF_COOPERATIVA"
    IP = "IP"
    CTVM_DTVM_CC = "CTVM_DTVM_CC"
    SPSAV = "SPSAV"
    PSTI = "PSTI"
    FINTECH_BAAS = "FINTECH_BAAS"
    UNSPECIFIED = "UNSPECIFIED"


class PrudentialSegment(StrEnum):
    S1 = "S1"
    S2 = "S2"
    S3 = "S3"
    S4 = "S4"
    S5 = "S5"
    TIPO_2 = "TIPO_2"
    TIPO_3 = "TIPO_3"
    UNSPECIFIED = "UNSPECIFIED"


class IntentType(StrEnum):
    REGULATORY_GCP_QA = "REGULATORY_GCP_QA"
    ARCHITECTURE_CONTROL_MAPPING = "ARCHITECTURE_CONTROL_MAPPING"
    COMPLIANCE_MATRIX_GENERATION = "COMPLIANCE_MATRIX_GENERATION"
    REGULATORY_UPDATE_CHECK = "REGULATORY_UPDATE_CHECK"
    PROFILE_MANAGEMENT = "PROFILE_MANAGEMENT"
    CLARIFICATION_NEEDED = "CLARIFICATION_NEEDED"
    OUT_OF_SCOPE_REFUSAL = "OUT_OF_SCOPE_REFUSAL"


class ResponsibilityOwner(StrEnum):
    GOOGLE_CLOUD = "Google Cloud"
    CUSTOMER = "Customer"
    JOINT = "Joint"


class ToolErrorCode(StrEnum):
    ERR_TIMEOUT = "ERR_TIMEOUT"
    ERR_UPSTREAM_UNAVAILABLE = "ERR_UPSTREAM_UNAVAILABLE"
    ERR_SCHEMA_VALIDATION = "ERR_SCHEMA_VALIDATION"
    ERR_CONSENT_REQUIRED = "ERR_CONSENT_REQUIRED"
    ERR_RATE_LIMITED = "ERR_RATE_LIMITED"
    ERR_SSRF_BLOCKED = "ERR_SSRF_BLOCKED"
    ERR_NORMATIVO_NOT_FOUND = "ERR_NORMATIVO_NOT_FOUND"
    ERR_TOOL_UNAUTHORIZED = "ERR_TOOL_UNAUTHORIZED"
    ERR_PRECONDITION_FAILED = "ERR_PRECONDITION_FAILED"
    ERR_CONFLICT = "ERR_CONFLICT"
    ERR_CIRCUIT_OPEN = "ERR_CIRCUIT_OPEN"
    ERR_INTERNAL = "ERR_INTERNAL"


class ToolError(StrictModel):
    code: ToolErrorCode
    message: str = Field(max_length=500)
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class ToolMetadata(StrictModel):
    tool_name: str
    trace_id: str = ""
    corpus_version: str = "2026.12.2"
    control_catalog_version: str = "1.4.0"
    source_mode: Literal[
        "live_bcb",
        "live_bcb_cache",
        "vertex_rag",
        "local_bm25_fallback",
        "corpus_snapshot_fallback",
        "deterministic_catalog",
        "session_state",
    ] = "deterministic_catalog"
    latency_ms: float = 0.0
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


T = TypeVar("T")


class ToolResult(BaseModel, Generic[T]):
    """Unified deterministic tool response envelope (SPEC-02 Section 5)."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded", "error"]
    data: T | None = None
    error: ToolError | None = None
    metadata: ToolMetadata


class InstitutionProfile(StrictModel):
    """Sanitized organizational profile (strictly zero PII / zero credentials — MEM-LONG-001)."""

    institution_category: InstitutionCategory = InstitutionCategory.UNSPECIFIED
    prudential_segment: PrudentialSegment = PrudentialSegment.UNSPECIFIED
    operates_pix: bool = False
    pix_role: Literal["NONE", "PARTICIPANTE_DIRETO", "PARTICIPANTE_INDIRETO", "PSTI"] = "NONE"
    operates_open_finance: bool = False
    open_finance_role: Literal[
        "NONE", "TRANSMISSORA", "RECEPTORA", "ITP", "INSTITUICAO_INTEGRADORA"
    ] = "NONE"
    primary_gcp_region: str = Field(default="southamerica-east1", pattern=r"^[a-z]+-[a-z]+\d+$")
    uses_cross_border_dr: bool = False
    core_gcp_services: list[str] = Field(default_factory=list, max_length=30)
    preferred_language: Literal["pt-BR", "en-US"] = "pt-BR"
    profile_version: int = Field(default=1, ge=1)
    updated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class MemoryConsent(StrictModel):
    """Explicit LGPD Art. 18 consent state; writable ONLY via HTTP API, never LLM tool."""

    granted: bool = False
    consent_version: str = "1.0.0"
    updated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class CitedNormativoRef(StrictModel):
    """Grounded citation reference tracked across turn state and rolling summaries."""

    norm_id: str = Field(min_length=3, max_length=80)
    display_title: str = Field(min_length=3, max_length=200)
    article_ref: str = Field(default="Geral", max_length=120)
    vigencia_status: VigenciaStatus
    source_id: str = Field(min_length=1, max_length=160)
    live_verified: bool = False
    canonical_url: str = Field(default="", max_length=300)
    caveat: str = Field(default="", max_length=300)


class IntentClassification(StrictModel):
    """Structured output contract for intake_router_agent."""

    intent_type: IntentType
    detected_language: Literal["pt-BR", "en-US"]
    routed_domains: list[SpecialistBucket] = Field(default_factory=list, max_length=3)
    include_revoked_history: bool = False
    explicit_norm_mentions: list[str] = Field(default_factory=list, max_length=15)
    requires_gcp_mapping: bool = True
    requires_compliance_matrix: bool = False
    needs_entity_clarification: bool = False


class VerificationIssue(StrictModel):
    rule_id: Literal["R1", "R2", "R3", "R4", "R5"]
    severity: Literal["BLOCKING", "WARNING"] = "BLOCKING"
    excerpt: str = Field(max_length=300)
    remediation: str = Field(max_length=400)


class VerifierVerdict(StrictModel):
    status: Literal["PASS", "FAIL"]
    iteration: int = Field(ge=1, le=2)
    deterministic_passed: bool
    issues: list[VerificationIssue] = Field(default_factory=list, max_length=20)
    unverified_citation_count: int = Field(default=0, ge=0)
    revoked_without_disclaimer_count: int = Field(default=0, ge=0)


class RollingSummary(StrictModel):
    """Citation-preserving compacted session summary (SPEC-03 CTX-004)."""

    turns_compacted: int = Field(default=0, ge=0)
    established_citations: list[CitedNormativoRef] = Field(default_factory=list, max_length=50)
    recommended_control_ids: list[str] = Field(default_factory=list, max_length=50)
    user_constraints: list[str] = Field(default_factory=list, max_length=20)
    open_questions: list[str] = Field(default_factory=list, max_length=10)
    narrative_digest: str = Field(default="", max_length=2000)


# Canonical non-legal-advice disclaimers (CONST-001 / ORCH-PROMPT-003)
DISCLAIMER_PT_BR = (
    "Aviso: Esta orientação tem caráter exclusivamente técnico e informativo, não constitui "
    "parecer jurídico formal, auditoria independente ou interpretação oficial do Banco Central "
    "do Brasil (BCB), e deve ser validada pelas equipes de Jurídico, Compliance e Riscos da instituição."
)
DISCLAIMER_EN_US = (
    "Notice: This guidance is strictly technical and informational, does not constitute formal "
    "legal advice (parecer jurídico), independent audit attestation, or official Banco Central "
    "do Brasil (BCB) interpretation, and must be validated by your Legal, Compliance, and Risk teams."
)
