"""Comprehensive offline unit and security tests for all 9 tools, SSRF guard, circuit breaker, and ACL."""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from bacen_helper_agent.config import Settings
from bacen_helper_agent.schemas import (
    DISCLAIMER_EN_US,
    DISCLAIMER_PT_BR,
    MemoryConsent,
    NormativoType,
    ToolErrorCode,
    VigenciaStatus,
)
from bacen_helper_agent.tools import (
    AGENT_TOOL_ACL,
    POL_CB_BCB_LIVE,
    POL_CB_VERTEX_RAG,
    ApplicabilityVerdict,
    ApproveAndExitVerificationInput,
    BcbNormativosClient,
    CheckNormativeApplicabilityInput,
    CircuitBreaker,
    CircuitState,
    ControlCatalogRepository,
    GcpComplianceMappingToolset,
    GenerateComplianceMatrixInput,
    GetGcpControlMappingInput,
    GetInstitutionProfileInput,
    InstitutionProfileToolset,
    LookupBcbNormativoLiveInput,
    PayloadTooLargeError,
    RegulatoryResearchToolset,
    SafeHttpClient,
    SearchBacenRegulationsInput,
    SsrfBlockedError,
    UpdateInstitutionProfileInput,
    VerificationControlToolset,
    VerifyCitationsAndVigenciaInput,
    approve_and_exit_verification,
    check_normative_applicability,
    generate_compliance_matrix,
    get_gcp_control_mapping,
    get_institution_profile,
    is_tool_authorized,
    lookup_bcb_normativo_live,
    search_bacen_regulations,
    update_institution_profile,
    validate_ip_address,
    verify_citations_and_vigencia,
)
from bacen_helper_agent.tools.gcp_mapping_toolset import _sanitize_csv_cell


@dataclass
class _FakeActions:
    escalate: bool = False


@dataclass
class _FakeToolContext:
    state: dict[str, Any] = field(default_factory=dict)
    actions: _FakeActions = field(default_factory=_FakeActions)
    agent_name: str = "test_agent"
    saved_artifacts: list[tuple[str, Any]] = field(default_factory=list)
    fail_artifact_save: bool = False

    async def save_artifact(self, *, filename: str, artifact: Any) -> int:
        if self.fail_artifact_save:
            raise RuntimeError("Simulated GCS artifact outage")
        self.saved_artifacts.append((filename, artifact))
        return len(self.saved_artifacts) - 1


def _ctx(
    state: dict[str, Any] | None = None,
    *,
    agent_name: str = "test_agent",
    fail_artifact_save: bool = False,
) -> Any:
    return _FakeToolContext(
        state=dict(state or {}),
        agent_name=agent_name,
        fail_artifact_save=fail_artifact_save,
    )


def _mock_dns(ip_addr: str) -> Any:
    family = socket.AF_INET6 if ":" in ip_addr else socket.AF_INET

    def _resolver(host: str, port: int, fam: int, socktype: int) -> list[tuple[Any, ...]]:
        return [(family, socket.SOCK_STREAM, 6, "", (ip_addr, port))]

    return _resolver


# ===========================================================================
# 1. Pydantic extra="forbid" Contract Tests Across All 9 Input Schemas
# ===========================================================================


@pytest.mark.unit
@pytest.mark.parametrize(
    ("model_cls", "valid_payload"),
    [
        (SearchBacenRegulationsInput, {"query": "computacao em nuvem CMN 4893"}),
        (
            LookupBcbNormativoLiveInput,
            {"normativo_type": "Resolução CMN", "normativo_number": "4893"},
        ),
        (CheckNormativeApplicabilityInput, {"institution_category": "IP"}),
        (GetGcpControlMappingInput, {"domains": ["cyber_cloud"]}),
        (
            GenerateComplianceMatrixInput,
            {"title": "Matriz CMN 4893", "control_ids": ["CTL-CYBER-RESIDENCY-001"]},
        ),
        (GetInstitutionProfileInput, {"include_consent_metadata": True}),
        (UpdateInstitutionProfileInput, {"institution_category": "IP"}),
        (VerifyCitationsAndVigenciaInput, {"require_live_vigencia": False}),
        (
            ApproveAndExitVerificationInput,
            {"approval_note": "All grounded citations passed Stage A checks."},
        ),
    ],
)
def test_all_nine_input_models_forbid_extra_fields(
    model_cls: type[Any],
    valid_payload: dict[str, Any],
) -> None:
    """TOOL-PRIN-001: Every tool input schema must reject undeclared extra fields."""
    assert model_cls.model_validate(valid_payload) is not None
    bad_payload = {**valid_payload, "unexpected_injected_key": "evil"}
    with pytest.raises(ValidationError):
        model_cls.model_validate(bad_payload)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_toolsets_expose_all_nine_canonical_tools_and_support_filtering() -> None:
    """All 4 ADK BaseToolsets expose the exact 9 canonical tools and honor tool_filter."""
    reg = RegulatoryResearchToolset()
    gcp = GcpComplianceMappingToolset()
    prof = InstitutionProfileToolset()
    ver = VerificationControlToolset()

    all_names = [
        t.name
        for ts in (reg, gcp, prof, ver)
        for t in await ts.get_tools()
    ]
    assert set(all_names) == {
        "search_bacen_regulations",
        "lookup_bcb_normativo_live",
        "check_normative_applicability",
        "get_gcp_control_mapping",
        "generate_compliance_matrix",
        "get_institution_profile",
        "update_institution_profile",
        "verify_citations_and_vigencia",
        "approve_and_exit_verification",
    }

    filtered = RegulatoryResearchToolset(tool_filter=["check_normative_applicability"])
    filtered_tools = await filtered.get_tools()
    assert [t.name for t in filtered_tools] == ["check_normative_applicability"]

    for ts in (reg, gcp, prof, ver, filtered):
        await ts.close()


# ===========================================================================
# 2. SSRF & Egress Negative Security Tests (SafeHttpClient)
# ===========================================================================


@pytest.mark.security
@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://www.bcb.gov.br/api/servico/sitebcb/normativos/normativo",
        "https://169.254.169.254/computeMetadata/v1/",
        "https://127.0.0.1/admin",
        "https://10.0.0.1/internal",
        "https://evil.bcb.gov.br.attacker.com/api",
        "https://sub.www.bcb.gov.br/api",
        "https://www.bcb.gov.br:8443/api",
        "https://user:pass@www.bcb.gov.br/api",
        "https://200.252.143.100/api",
        "https://www.bcb.gov.br./api",
        "https://*.bcb.gov.br/api",
    ],
)
def test_safe_http_blocks_disallowed_urls_schemes_and_ip_literals(blocked_url: str) -> None:
    """MCP-004: Reject http://, non-allowlisted hosts, subdomains, ports, creds, and IP literals."""
    client = SafeHttpClient()
    with pytest.raises(SsrfBlockedError):
        client.validate_url(blocked_url)


@pytest.mark.security
@pytest.mark.parametrize(
    "blocked_ip",
    [
        "169.254.169.254",  # GCP/AWS cloud metadata
        "127.0.0.1",  # IPv4 loopback
        "10.0.0.1",  # RFC 1918
        "172.16.5.4",  # RFC 1918
        "192.168.1.10",  # RFC 1918
        "100.64.0.1",  # RFC 6598 CGNAT
        "0.0.0.0",  # noqa: S104 - SSRF negative test fixture (unspecified IP)
        "::1",  # IPv6 loopback
        "fc00::1",  # IPv6 ULA
        "fe80::1",  # IPv6 link-local
        "::ffff:169.254.169.254",  # IPv4-mapped metadata
    ],
)
def test_safe_http_blocks_private_loopback_metadata_and_ula_ips(blocked_ip: str) -> None:
    """MCP-004: Post-DNS IP validation must block all internal, metadata, and ULA ranges."""
    with pytest.raises(SsrfBlockedError):
        validate_ip_address(blocked_ip)

    client = SafeHttpClient(dns_resolver=_mock_dns(blocked_ip))
    with pytest.raises(SsrfBlockedError):
        client.resolve_and_validate_host("www.bcb.gov.br")


@pytest.mark.security
@pytest.mark.asyncio
async def test_safe_http_blocks_http_redirects_and_oversized_responses() -> None:
    """MCP-004: SafeHttpClient must refuse 3xx redirects and responses exceeding 2 MiB."""
    redirect_transport = httpx.MockTransport(
        lambda req: httpx.Response(302, headers={"Location": "http://169.254.169.254/"})
    )
    redirect_client = SafeHttpClient(
        dns_resolver=_mock_dns("200.252.143.100"),
        transport=redirect_transport,
    )
    try:
        with pytest.raises(SsrfBlockedError):
            await redirect_client.get_bytes("https://www.bcb.gov.br/api/test")
    finally:
        await redirect_client.close()

    huge_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, content=b"x" * (2 * 1024 * 1024 + 10))
    )
    size_client = SafeHttpClient(
        dns_resolver=_mock_dns("200.252.143.100"),
        transport=huge_transport,
    )
    try:
        with pytest.raises(PayloadTooLargeError):
            await size_client.get_bytes("https://www.bcb.gov.br/api/test")
    finally:
        await size_client.close()


# ===========================================================================
# 3. Circuit Breaker State Transitions (CLOSED -> OPEN -> HALF_OPEN -> CLOSED)
# ===========================================================================


@pytest.mark.unit
def test_circuit_breaker_lifecycle_and_single_half_open_probe() -> None:
    """CircuitBreaker opens after 5 failures in 60s, recovers via single probe after 120s."""
    now = [1000.0]
    cb = CircuitBreaker(
        name="TEST_CB",
        failure_threshold=5,
        window_seconds=60.0,
        recovery_timeout_s=120.0,
        clock=lambda: now[0],
    )

    assert cb.state == CircuitState.CLOSED
    for _ in range(4):
        assert cb.allow_request() is True
        cb.record_failure()
        assert cb.state == CircuitState.CLOSED

    # 5th failure within 60s opens the circuit.
    cb.record_failure()
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    # Still OPEN before recovery_timeout_s elapses.
    now[0] += 119.0
    assert cb.state == CircuitState.OPEN
    assert cb.allow_request() is False

    # After 120s, transitions to HALF_OPEN with single in-flight probe enforcement.
    now[0] += 2.0
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.allow_request() is True
    assert cb.allow_request() is False  # Concurrent 2nd probe rejected

    # Probe failure re-opens circuit immediately.
    cb.record_failure()
    assert cb.state == CircuitState.OPEN

    # After next cooldown, probe success closes the circuit cleanly.
    now[0] += 121.0
    assert cb.state == CircuitState.HALF_OPEN
    assert cb.allow_request() is True
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert cb.allow_request() is True


@pytest.mark.unit
def test_canonical_circuit_breaker_singletons_configured() -> None:
    """Verify POL_CB_BCB_LIVE and POL_CB_VERTEX_RAG match SPEC-02 defaults."""
    assert POL_CB_BCB_LIVE.failure_threshold == 5
    assert POL_CB_BCB_LIVE.recovery_timeout_s == 120.0
    assert POL_CB_VERTEX_RAG.failure_threshold == 5


# ===========================================================================
# 4. TOOL-001 (search_bacen_regulations): Revoked Filtering & Hybrid Recall
# ===========================================================================


@pytest.mark.unit
@pytest.mark.asyncio
async def test_search_bacen_regulations_excludes_revoked_by_default_and_supports_history() -> None:
    """EARS-T001-2: Default search excludes REVOGADA; include_revoked=True prefixes historical warning."""
    ctx = _ctx(agent_name="cyber_cloud_specialist")

    # Default mode: revoked CMN 4.658/2018 MUST NOT appear.
    default_res = await search_bacen_regulations(
        query="Resolucao CMN 4658 computacao em nuvem seguranca cibernetica",
        include_revoked=False,
        top_k=10,
        tool_context=ctx,
    )
    assert default_res["status"] == "ok"
    default_chunks = default_res["data"]["chunks"]
    assert all(c["vigencia_snapshot"] != VigenciaStatus.REVOGADA.value for c in default_chunks)
    assert all(c["norm_id"] != "RES-CMN-4658-2018" for c in default_chunks)

    # Historical comparison mode: revoked CMN 4.658/2018 returned with explicit prefix.
    hist_res = await search_bacen_regulations(
        query="Resolucao CMN 4658 2018 revogada",
        normativo_number="4658",
        include_revoked=True,
        top_k=5,
        tool_context=ctx,
    )
    assert hist_res["status"] == "ok"
    hist_chunks = hist_res["data"]["chunks"]
    assert len(hist_chunks) == 1
    assert hist_chunks[0]["norm_id"] == "RES-CMN-4658-2018"
    assert hist_chunks[0]["vigencia_snapshot"] == VigenciaStatus.REVOGADA.value
    assert hist_chunks[0]["excerpt"].startswith("[HISTORICAL - REVOKED BY RES-CMN-4893-2021]")


@pytest.mark.unit
@pytest.mark.asyncio
async def test_search_bacen_regulations_bilingual_query_bounds_and_cb_degraded() -> None:
    """English queries retrieve PT-BR chunks, respect excerpt <= 600 chars, and degrade on CB OPEN."""
    ctx = _ctx(agent_name="cyber_cloud_specialist")
    res = await search_bacen_regulations(
        query="cloud outsourcing abroad supervisory agreement bank",
        domains=["cyber_cloud"],
        top_k=5,
        tool_context=ctx,
    )
    assert res["status"] == "ok"
    chunks = res["data"]["chunks"]
    assert len(chunks) >= 1
    assert any(c["norm_id"] == "RES-CMN-4893-2021" for c in chunks)
    assert all(len(c["excerpt"]) <= 600 for c in chunks)
    assert "cyber_cloud_specialist" in ctx.state["temp:specialist_findings"]

    # Validation error when top_k > 10 or query < 3 chars.
    bad = await search_bacen_regulations(query="ab", top_k=15)
    assert bad["status"] == "error"
    assert bad["error"]["code"] == ToolErrorCode.ERR_SCHEMA_VALIDATION.value

    # Degraded mode when Vertex RAG circuit breaker is OPEN.
    open_cb = CircuitBreaker(name="TEST_RAG_OPEN", failure_threshold=1)
    open_cb.record_failure()
    degraded = await search_bacen_regulations(
        query="Pix Art 46 redundancia RSFN",
        _circuit_breaker=open_cb,
    )
    assert degraded["status"] == "degraded"
    assert degraded["error"]["code"] == ToolErrorCode.ERR_CIRCUIT_OPEN.value


# ===========================================================================
# 5. TOOL-002 (lookup_bcb_normativo_live): Offline Fallback, Live Cache & Injection Block
# ===========================================================================


@pytest.mark.unit
@pytest.mark.asyncio
async def test_lookup_bcb_normativo_live_offline_fallback_and_validation() -> None:
    """EARS-T002-2 / EARS-T002-4: Air-gapped fallback returns degraded snapshot; path injection rejected."""
    ctx = _ctx(agent_name="cyber_cloud_specialist")
    airgapped_settings = Settings(
        egress_live_bcb_enabled=False,
        agent_test_mode="live",
    )
    res = await lookup_bcb_normativo_live(
        normativo_type="Resolução CMN",
        normativo_number="4893",
        year=2021,
        tool_context=ctx,
        _settings=airgapped_settings,
    )
    assert res["status"] == "degraded"
    assert res["metadata"]["source_mode"] == "corpus_snapshot_fallback"
    assert res["data"]["live_verification_performed"] is False
    assert res["data"]["staleness_warning"] is not None
    assert res["data"]["norm_id"] == "RES-CMN-4893-2021"

    # Non-digit injection rejected prior to URL construction.
    bad_res = await lookup_bcb_normativo_live(
        normativo_type="Resolução CMN",
        normativo_number="../4893&x=1",
    )
    assert bad_res["status"] == "error"
    assert bad_res["error"]["code"] == ToolErrorCode.ERR_SCHEMA_VALIDATION.value

    # Unknown normativo returns ERR_NORMATIVO_NOT_FOUND.
    missing = await lookup_bcb_normativo_live(
        normativo_type="Resolução BCB",
        normativo_number="999999",
        _settings=airgapped_settings,
    )
    assert missing["status"] == "error"
    assert missing["error"]["code"] == ToolErrorCode.ERR_NORMATIVO_NOT_FOUND.value


@pytest.mark.unit
@pytest.mark.asyncio
async def test_lookup_bcb_normativo_live_mocked_http_and_ttl_cache() -> None:
    """Live BCB client parses SiteBCB JSON cleanly and serves 2nd lookup from 24h TTL cache."""
    calls = [0]

    def _handler(request: httpx.Request) -> httpx.Response:
        calls[0] += 1
        return httpx.Response(
            200,
            json={
                "conteudo": {
                    "Tipo": "Resolução BCB",
                    "Numero": "85",
                    "DataPublicacao": "2021-04-08",
                    "Assunto": "Politica de seguranca cibernetica para IPs.",
                    "Situacao": "Vigente com alteracoes",
                    "Revogado": False,
                    "Vinculos": [
                        {
                            "TipoVinculo": "alterado_por",
                            "Normativo": "Resolução BCB nº 538/2025",
                            "Data": "2026-03-01",
                        }
                    ],
                }
            },
        )

    http = SafeHttpClient(
        dns_resolver=_mock_dns("200.252.143.100"),
        transport=httpx.MockTransport(_handler),
    )
    cb = CircuitBreaker(name="TEST_LIVE_BCB")
    live_settings = Settings(egress_live_bcb_enabled=True, agent_test_mode="live")
    client = BcbNormativosClient(settings=live_settings, http_client=http, circuit_breaker=cb)
    try:
        first = await lookup_bcb_normativo_live(
            normativo_type=NormativoType.RESOLUCAO_BCB.value,
            normativo_number="85",
            _client=client,
        )
        assert first["status"] == "ok"
        assert first["metadata"]["source_mode"] == "live_bcb"
        assert first["data"]["live_verification_performed"] is True
        assert calls[0] == 1

        second = await lookup_bcb_normativo_live(
            normativo_type=NormativoType.RESOLUCAO_BCB.value,
            normativo_number="85",
            _client=client,
        )
        assert second["status"] == "ok"
        assert second["metadata"]["source_mode"] == "live_bcb_cache"
        assert calls[0] == 1
    finally:
        await client.close()


# ===========================================================================
# 6. TOOL-003 (check_normative_applicability): IF vs IP & Prudential Segments
# ===========================================================================


@pytest.mark.unit
def test_applicability_rules_if_vs_ip_and_prudential_segments() -> None:
    """Verify CMN 4.893 vs BCB 85, BCB 198 (Tipo 2) vs BCB 265 (Tipo 3) vs CMN 4.557 (S1-S5)."""
    # Payment Institution (IP) + TIPO_2 + cross-border DR.
    ip_res = check_normative_applicability(
        institution_category="IP",
        prudential_segment="TIPO_2",
        operates_pix=True,
        pix_role="PARTICIPANTE_DIRETO",
        uses_cross_border_dr=True,
    )
    assert ip_res["status"] == "ok"
    ip_verdicts = {e["norm_id"]: e["verdict"] for e in ip_res["data"]["evaluations"]}
    assert ip_verdicts["RES-BCB-85-2021"] == ApplicabilityVerdict.APPLICABLE.value
    assert ip_verdicts["RES-BCB-538-2025"] == ApplicabilityVerdict.APPLICABLE.value
    assert ip_verdicts["RES-CMN-4893-2021"] == ApplicabilityVerdict.NOT_APPLICABLE.value
    assert ip_verdicts["RES-BCB-198-2022"] == ApplicabilityVerdict.APPLICABLE.value
    assert ip_verdicts["RES-BCB-265-2022"] == ApplicabilityVerdict.NOT_APPLICABLE.value
    assert ip_verdicts["RES-CMN-4557-2017"] == ApplicabilityVerdict.NOT_APPLICABLE.value
    assert ip_verdicts["RES-BCB-1-2020"] == ApplicabilityVerdict.APPLICABLE.value

    # Commercial Bank (IF_BANCO) + S2 + Open Finance Instituicao Integradora.
    if_res = check_normative_applicability(
        institution_category="IF_BANCO",
        prudential_segment="S2",
        operates_open_finance=True,
        open_finance_role="INSTITUICAO_INTEGRADORA",
    )
    if_verdicts = {e["norm_id"]: e["verdict"] for e in if_res["data"]["evaluations"]}
    assert if_verdicts["RES-CMN-4893-2021"] == ApplicabilityVerdict.APPLICABLE.value
    assert if_verdicts["RES-CMN-5274-2025"] == ApplicabilityVerdict.APPLICABLE.value
    assert if_verdicts["RES-BCB-85-2021"] == ApplicabilityVerdict.NOT_APPLICABLE.value
    assert if_verdicts["RES-CMN-4557-2017"] == ApplicabilityVerdict.APPLICABLE.value
    assert if_verdicts["RES-CMN-4968-2021"] == ApplicabilityVerdict.APPLICABLE.value
    assert if_verdicts["RES-CONJ-21-2026"] == ApplicabilityVerdict.APPLICABLE.value

    # Tipo 3 Conglomerate -> BCB 265/2022 + BCB 356/2023.
    t3_res = check_normative_applicability(
        institution_category="IP",
        prudential_segment="TIPO_3",
    )
    t3_verdicts = {e["norm_id"]: e["verdict"] for e in t3_res["data"]["evaluations"]}
    assert t3_verdicts["RES-BCB-265-2022"] == ApplicabilityVerdict.APPLICABLE.value
    assert t3_verdicts["RES-BCB-356-2023"] == ApplicabilityVerdict.APPLICABLE.value
    assert t3_verdicts["RES-BCB-198-2022"] == ApplicabilityVerdict.NOT_APPLICABLE.value
    assert t3_verdicts["RES-CMN-4557-2017"] == ApplicabilityVerdict.NOT_APPLICABLE.value

    # SPSAV & CTVM_DTVM_CC -> BCB 85/2021 + BCB 538/2025, NOT CMN 4893.
    for cat, ext_norm in (
        ("CTVM_DTVM_CC", "RES-BCB-368-2024"),
        ("SPSAV", "RES-BCB-520-2025"),
    ):
        res = check_normative_applicability(institution_category=cat)
        verdicts = {e["norm_id"]: e["verdict"] for e in res["data"]["evaluations"]}
        assert verdicts["RES-BCB-85-2021"] == ApplicabilityVerdict.APPLICABLE.value
        assert verdicts["RES-BCB-538-2025"] == ApplicabilityVerdict.APPLICABLE.value
        assert verdicts[ext_norm] == ApplicabilityVerdict.APPLICABLE.value
        assert verdicts["RES-CMN-4893-2021"] == ApplicabilityVerdict.NOT_APPLICABLE.value


# ===========================================================================
# 7. TOOL-004 & TOOL-005 (Control Mapping & Matrix Generation + Offloading)
# ===========================================================================


@pytest.mark.unit
@pytest.mark.asyncio
async def test_gcp_control_mapping_and_compliance_matrix_offloading() -> None:
    """Verify catalog lookup, active_gcp_services merge, JSON/MD/CSV rendering, and artifact offload."""
    ctx = _ctx(agent_name="gcp_architect_mapper")

    # Empty filters must be rejected (EARS-T004-1).
    empty = get_gcp_control_mapping(tool_context=ctx)
    assert empty["status"] == "error"
    assert empty["error"]["code"] == ToolErrorCode.ERR_SCHEMA_VALIDATION.value

    # Valid lookup updates active_gcp_services in session state.
    mapped = get_gcp_control_mapping(
        norm_ids=["RES-CMN-4893-2021"],
        domains=["cyber_cloud"],
        tool_context=ctx,
    )
    assert mapped["status"] == "ok"
    assert mapped["data"]["total_matches"] >= 4
    assert len(ctx.state["active_gcp_services"]) >= 1

    # Inline Markdown + missing control reporting (no hallucinated rows).
    md_res = await generate_compliance_matrix(
        title="Matriz CMN 4.893/2021 GCP",
        control_ids=["CTL-CYBER-RESIDENCY-001", "CTL-CYBER-KMS-001", "CTL-DOES-NOT-EXIST-999"],
        output_format="markdown",
        tool_context=ctx,
    )
    assert md_res["status"] == "ok"
    assert md_res["data"]["row_count"] == 2
    assert md_res["data"]["missing_control_ids"] == ["CTL-DOES-NOT-EXIST-999"]
    assert md_res["data"]["offloaded_to_artifact"] is False
    assert len(md_res["data"]["sha256"]) == 64

    # JSON output format parses cleanly.
    json_res = await generate_compliance_matrix(
        title="Open Finance JSON Matrix",
        control_ids=["CTL-OF-FAPI-MTLS-001", "CTL-OF-KILLSWITCH-001"],
        output_format="json",
        language="en-US",
        tool_context=ctx,
    )
    assert json_res["status"] == "ok"
    parsed_matrix = json.loads(json_res["data"]["inline_preview"])
    assert parsed_matrix["row_count"] == 2

    # Progressive disclosure offload triggered when rows > 15.
    repo = ControlCatalogRepository()
    many_ids = [c.control_id for c in repo.all_controls[:18]]
    assert len(many_ids) > 15
    offloaded = await generate_compliance_matrix(
        title="Full BACEN-to-GCP Matrix",
        control_ids=many_ids,
        output_format="markdown",
        tool_context=ctx,
    )
    assert offloaded["status"] == "ok"
    assert offloaded["data"]["offloaded_to_artifact"] is True
    assert offloaded["data"]["artifact"] is not None
    assert len(ctx.saved_artifacts) == 1
    assert len(offloaded["data"]["inline_preview"].encode("utf-8")) <= 12_288

    # CSV formula injection neutralization.
    assert _sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert _sanitize_csv_cell("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert _sanitize_csv_cell("-1+1") == "'-1+1"
    assert _sanitize_csv_cell("@HYPERLINK()") == "'@HYPERLINK()"


# ===========================================================================
# 8. TOOL-006 & TOOL-007 (Profile Consent, Zero-PII & OCC Conflict)
# ===========================================================================


@pytest.mark.security
def test_institution_profile_consent_zero_pii_and_occ_conflict() -> None:
    """Enforce user:memory_consent.granted == True, reject PII/secrets, and enforce OCC versioning."""
    ctx = _ctx(agent_name="intake_router_agent")

    # Initial read returns profile_exists=False and consent=False.
    initial = get_institution_profile(tool_context=ctx)
    assert initial["status"] == "ok"
    assert initial["data"]["profile_exists"] is False
    assert initial["data"]["memory_consent_granted"] is False

    # Write without consent MUST fail closed with ERR_CONSENT_REQUIRED.
    denied = update_institution_profile(
        institution_category="IP",
        prudential_segment="TIPO_2",
        tool_context=ctx,
    )
    assert denied["status"] == "error"
    assert denied["error"]["code"] == ToolErrorCode.ERR_CONSENT_REQUIRED.value
    assert "user:institution_profile" not in ctx.state

    # Grant consent via authenticated API state representation.
    ctx.state["user:memory_consent"] = MemoryConsent(granted=True).model_dump(mode="json")

    # Reject PII / API keys / unrecognized GCP slugs.
    pii_attempt = update_institution_profile(
        core_gcp_services=["123.456.789-01"],
        tool_context=ctx,
    )
    assert pii_attempt["status"] == "error"
    assert pii_attempt["error"]["code"] == ToolErrorCode.ERR_SCHEMA_VALIDATION.value

    secret_attempt = update_institution_profile(
        core_gcp_services=["AIzaSyDummyKeyValue123456789012345"],
        tool_context=ctx,
    )
    assert secret_attempt["status"] == "error"
    assert secret_attempt["error"]["code"] == ToolErrorCode.ERR_SCHEMA_VALIDATION.value

    # First consented write with expected_profile_version=0 succeeds -> version 1.
    created = update_institution_profile(
        institution_category="IP",
        prudential_segment="TIPO_2",
        operates_pix=True,
        pix_role="PARTICIPANTE_DIRETO",
        core_gcp_services=["cloud-kms", "vpc-service-controls"],
        preferred_language="en-US",
        expected_profile_version=0,
        tool_context=ctx,
    )
    assert created["status"] == "ok"
    assert created["data"]["profile_version"] == 1
    assert ctx.state["active_language"] == "en-US"

    # Stale OCC version (0 instead of 1) fails with ERR_CONFLICT.
    conflict = update_institution_profile(
        prudential_segment="TIPO_3",
        expected_profile_version=0,
        tool_context=ctx,
    )
    assert conflict["status"] == "error"
    assert conflict["error"]["code"] == ToolErrorCode.ERR_CONFLICT.value
    assert conflict["error"]["details"]["current_profile_version"] == 1

    # Matching OCC version (1) succeeds -> version 2.
    updated = update_institution_profile(
        prudential_segment="TIPO_3",
        expected_profile_version=1,
        tool_context=ctx,
    )
    assert updated["status"] == "ok"
    assert updated["data"]["profile_version"] == 2


# ===========================================================================
# 9. TOOL-008 & TOOL-009 (Verification & Approve/Exit Precondition Gate)
# ===========================================================================


@pytest.mark.security
def test_verify_citations_catches_fabricated_articles_revoked_norms_and_gates_approval() -> None:
    """TOOL-008 catches fabricated articles, unflagged revoked norms, and fake Org Policies; TOOL-009 gates escalate."""
    grounded_findings = {
        "cyber_cloud_specialist": [
            {
                "source_id": "RES-CMN-4893-2021#art-16-caput",
                "norm_id": "RES-CMN-4893-2021",
                "citation_key": "Resolução CMN nº 4.893/2021, Art. 16",
                "normativo_type": "Resolução CMN",
                "normativo_number": "4893",
                "article_ref": "Art. 16, caput e incisos I-V",
                "vigencia_status": VigenciaStatus.VIGENTE_COM_ALTERACOES.value,
                "canonical_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893",
                "live_verification_performed": True,
                "source_mode": "live_bcb",
            }
        ]
    }

    # Case 1: Fabricated article Art. 99 + unflagged revoked CMN 4.658/2018 + fake Org Policy.
    bad_draft = (
        "Para bancos, a Resolução CMN nº 4.893/2021, Art. 99 e a Resolução CMN nº 4.658/2018 "
        "exigem o controle constraints/gcp.inventedBacenConstraint na nuvem.\n\n"
        f"{DISCLAIMER_PT_BR}"
    )
    bad_ctx = _ctx(
        state={
            "active_language": "pt-BR",
            "temp:specialist_findings": grounded_findings,
            "temp:draft_response": bad_draft,
        },
        agent_name="citation_vigencia_verifier",
    )
    ver_fail = verify_citations_and_vigencia(tool_context=bad_ctx)
    assert ver_fail["status"] == "ok"
    assert ver_fail["data"]["verdict"]["status"] == "FAIL"
    assert bad_ctx.state["temp:verifier_verdict"] == "FAIL"
    assert bad_ctx.state["temp:_orch_det_verify_passed"] is False
    failed_rules = {issue["rule_id"] for issue in ver_fail["data"]["verdict"]["issues"]}
    assert {"R1", "R2", "R3"}.issubset(failed_rules)
    assert ver_fail["data"]["verdict"]["revoked_without_disclaimer_count"] >= 1

    # Approve MUST fail closed and MUST NOT set actions.escalate = True.
    denied_exit = approve_and_exit_verification(
        approval_note="Attempting premature approval on failing draft.",
        tool_context=bad_ctx,
    )
    assert denied_exit["status"] == "error"
    assert denied_exit["error"]["code"] == ToolErrorCode.ERR_PRECONDITION_FAILED.value
    assert bad_ctx.actions.escalate is False
    assert bad_ctx.state["temp:_orch_approved"] is False

    # Case 2: Clean grounded draft in English -> PASS -> approve_and_exit_verification escalates.
    good_draft = (
        "For Brazilian banks, Resolução CMN nº 4.893/2021, Art. 16 defines overseas cloud "
        "data residency requirements enforced with constraints/gcp.resourceLocations and "
        "CTL-CYBER-RESIDENCY-001.\n\n"
        f"{DISCLAIMER_EN_US}"
    )
    good_ctx = _ctx(
        state={
            "active_language": "en-US",
            "temp:specialist_findings": grounded_findings,
            "temp:draft_response": good_draft,
        },
        agent_name="citation_vigencia_verifier",
    )
    ver_pass = verify_citations_and_vigencia(tool_context=good_ctx)
    assert ver_pass["status"] == "ok"
    assert ver_pass["data"]["verdict"]["status"] == "PASS"
    assert good_ctx.state["temp:verifier_verdict"] == "PASS"
    assert good_ctx.state["temp:_orch_det_verify_passed"] is True

    approved = approve_and_exit_verification(
        approval_note="All grounded citations, controls, language, and disclaimer verified.",
        final_citation_count=1,
        tool_context=good_ctx,
    )
    assert approved["status"] == "ok"
    assert approved["data"]["approved"] is True
    assert approved["data"]["escalated"] is True
    assert good_ctx.actions.escalate is True
    assert good_ctx.state["temp:_orch_approved"] is True


# ===========================================================================
# 10. Least-Privilege Runtime ACL Matrix (SPEC-02 Section 2.4)
# ===========================================================================


@pytest.mark.security
def test_agent_tool_acl_matches_spec_02_least_privilege() -> None:
    """Verify exact SPEC-02 Section 2.4 ACL boundaries including zero-tool response_refiner."""
    assert AGENT_TOOL_ACL["response_refiner"] == frozenset()
    assert "approve_and_exit_verification" in AGENT_TOOL_ACL["citation_vigencia_verifier"]
    assert is_tool_authorized("citation_vigencia_verifier", "approve_and_exit_verification") is True
    assert is_tool_authorized("gcp_architect_mapper", "approve_and_exit_verification") is False
    assert is_tool_authorized("response_refiner", "approve_and_exit_verification") is False
    assert is_tool_authorized("response_refiner", "search_bacen_regulations") is False
    assert is_tool_authorized("intake_router_agent", "update_institution_profile") is True
    assert is_tool_authorized("cyber_cloud_specialist", "update_institution_profile") is False
    assert is_tool_authorized("gcp_architect_mapper", "generate_compliance_matrix") is True
    assert is_tool_authorized("unknown_agent", "get_institution_profile") is False
