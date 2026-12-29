"""Canonical tool exports, 4 ADK BaseToolsets, and immutable AGENT_TOOL_ACL (SPEC-02 Section 2.4)."""

from __future__ import annotations

from bacen_helper_agent.tools.applicability_rules import (
    RULES_VERSION,
    ApplicabilityEvaluationResult,
    ApplicabilityVerdict,
    NormativeApplicabilityItem,
    evaluate_applicability,
)
from bacen_helper_agent.tools.bcb_client import (
    BcbLookupOutcome,
    BcbNormativoRecord,
    BcbNormativosClient,
    NormativoVinculo,
)
from bacen_helper_agent.tools.circuit_breaker import (
    POL_CB_BCB_LIVE,
    POL_CB_VERTEX_RAG,
    CircuitBreaker,
    CircuitOpenError,
    CircuitState,
)
from bacen_helper_agent.tools.control_catalog import (
    ControlCatalogRepository,
    ControlEntry,
    get_control_catalog_repository,
)
from bacen_helper_agent.tools.gcp_mapping_toolset import (
    ArtifactReference,
    GcpComplianceMappingToolset,
    GenerateComplianceMatrixInput,
    GenerateComplianceMatrixOutput,
    GetGcpControlMappingInput,
    GetGcpControlMappingOutput,
    MatrixFormat,
    generate_compliance_matrix,
    get_gcp_control_mapping,
)
from bacen_helper_agent.tools.profile_toolset import (
    GetInstitutionProfileInput,
    GetInstitutionProfileOutput,
    InstitutionProfileToolset,
    UpdateInstitutionProfileInput,
    UpdateInstitutionProfileOutput,
    get_institution_profile,
    update_institution_profile,
)
from bacen_helper_agent.tools.rag_retriever import (
    CorpusChunk,
    HybridSearchResult,
    LocalHybridRetriever,
    RetrievedChunk,
    get_local_hybrid_retriever,
)
from bacen_helper_agent.tools.regulatory_toolset import (
    CheckNormativeApplicabilityInput,
    LookupBcbNormativoLiveInput,
    RegulatoryResearchToolset,
    SearchBacenRegulationsInput,
    check_normative_applicability,
    lookup_bcb_normativo_live,
    search_bacen_regulations,
)
from bacen_helper_agent.tools.safe_http import (
    ALLOWED_EXTERNAL_HOSTS,
    MAX_RESPONSE_BYTES,
    PayloadTooLargeError,
    SafeHttpClient,
    SsrfBlockedError,
    validate_ip_address,
)
from bacen_helper_agent.tools.verification_toolset import (
    ApproveAndExitVerificationInput,
    ApproveAndExitVerificationOutput,
    VerificationControlToolset,
    VerifyCitationsAndVigenciaInput,
    VerifyCitationsAndVigenciaOutput,
    approve_and_exit_verification,
    verify_citations_and_vigencia,
)

# Canonical least-privilege runtime ACL matching SPEC-02 Section 2.4 verbatim.
AGENT_TOOL_ACL: dict[str, frozenset[str]] = {
    "intake_router_agent": frozenset(
        {
            "get_institution_profile",
            "update_institution_profile",
        }
    ),
    "cyber_cloud_specialist": frozenset(
        {
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
            "get_institution_profile",
        }
    ),
    "pix_openfinance_specialist": frozenset(
        {
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
            "get_institution_profile",
        }
    ),
    "oprisk_bcm_lgpd_specialist": frozenset(
        {
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
            "get_institution_profile",
        }
    ),
    "gcp_architect_mapper": frozenset(
        {
            "check_normative_applicability",
            "get_gcp_control_mapping",
            "generate_compliance_matrix",
            "get_institution_profile",
        }
    ),
    "citation_vigencia_verifier": frozenset(
        {
            "lookup_bcb_normativo_live",
            "verify_citations_and_vigencia",
            "approve_and_exit_verification",
        }
    ),
    "response_refiner": frozenset(),
}


def is_tool_authorized(agent_name: str, tool_name: str) -> bool:
    """Return True iff agent_name is explicitly authorized to invoke tool_name."""
    return tool_name in AGENT_TOOL_ACL.get(agent_name, frozenset())


__all__ = [
    "AGENT_TOOL_ACL",
    "ALLOWED_EXTERNAL_HOSTS",
    "MAX_RESPONSE_BYTES",
    "POL_CB_BCB_LIVE",
    "POL_CB_VERTEX_RAG",
    "RULES_VERSION",
    "ApplicabilityEvaluationResult",
    "ApplicabilityVerdict",
    "ApproveAndExitVerificationInput",
    "ApproveAndExitVerificationOutput",
    "ArtifactReference",
    "BcbLookupOutcome",
    "BcbNormativoRecord",
    "BcbNormativosClient",
    "CheckNormativeApplicabilityInput",
    "CircuitBreaker",
    "CircuitOpenError",
    "CircuitState",
    "ControlCatalogRepository",
    "ControlEntry",
    "CorpusChunk",
    "GcpComplianceMappingToolset",
    "GenerateComplianceMatrixInput",
    "GenerateComplianceMatrixOutput",
    "GetGcpControlMappingInput",
    "GetGcpControlMappingOutput",
    "GetInstitutionProfileInput",
    "GetInstitutionProfileOutput",
    "HybridSearchResult",
    "InstitutionProfileToolset",
    "LocalHybridRetriever",
    "LookupBcbNormativoLiveInput",
    "MatrixFormat",
    "NormativeApplicabilityItem",
    "NormativoVinculo",
    "PayloadTooLargeError",
    "RegulatoryResearchToolset",
    "RetrievedChunk",
    "SafeHttpClient",
    "SearchBacenRegulationsInput",
    "SsrfBlockedError",
    "UpdateInstitutionProfileInput",
    "UpdateInstitutionProfileOutput",
    "VerificationControlToolset",
    "VerifyCitationsAndVigenciaInput",
    "VerifyCitationsAndVigenciaOutput",
    "approve_and_exit_verification",
    "check_normative_applicability",
    "evaluate_applicability",
    "generate_compliance_matrix",
    "get_control_catalog_repository",
    "get_gcp_control_mapping",
    "get_institution_profile",
    "get_local_hybrid_retriever",
    "is_tool_authorized",
    "lookup_bcb_normativo_live",
    "search_bacen_regulations",
    "update_institution_profile",
    "validate_ip_address",
    "verify_citations_and_vigencia",
]
