"""Unit and contract tests for Pillar 2 (Context & Memory) and FastAPI REST/SSE/A2A v1.0 server."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import pytest
from fastapi.testclient import TestClient

from bacen_helper_agent.config import Settings
from bacen_helper_agent.memory import (
    CANONICAL_STATE_KEYS,
    DISJOINT_FANOUT_STATE_KEYS,
    EMBEDDING_DIMENSIONS,
    PERSISTED_STATE_MAX_BYTES,
    SESSION_ACTIVE_LANGUAGE,
    TEMP_DRAFT_RESPONSE,
    ConsentRequiredError,
    FirestoreSessionService,
    FirestoreVectorMemoryService,
    InMemoryProfileRepository,
    ProfileValidationError,
    ProfileVersionConflictError,
    StateSizeLimitExceededError,
    build_memory_service,
    build_session_service,
    build_static_cache_prefix,
    derive_composite_user_id,
    execute_lgpd_erasure,
    merge_rolling_summary,
    scrub_and_validate_profile,
    should_enable_explicit_context_cache,
    validate_state_key,
)
from bacen_helper_agent.schemas import (
    CitedNormativoRef,
    InstitutionCategory,
    InstitutionProfile,
    PrudentialSegment,
    RollingSummary,
    VigenciaStatus,
)
from bacen_helper_agent.server import AdvisoryTurnResult, create_app


def _make_test_jwt(
    payload: dict[str, Any],
    *,
    header: dict[str, Any] | None = None,
) -> str:
    hdr = header if header is not None else {"alg": "RS256", "typ": "JWT"}
    h_b64 = base64.urlsafe_b64encode(json.dumps(hdr).encode("utf-8")).decode("ascii").rstrip("=")
    p_b64 = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    )
    return f"{h_b64}.{p_b64}.sig_placeholder"


def _parse_sse_frames(body: str) -> list[tuple[str, dict[str, Any]]]:
    frames: list[tuple[str, dict[str, Any]]] = []
    for block in body.strip().split("\n\n"):
        event_name = ""
        data_payload = ""
        for line in block.splitlines():
            if line.startswith("event:"):
                event_name = line.split(":", maxsplit=1)[1].strip()
            elif line.startswith("data:"):
                data_payload = line.split(":", maxsplit=1)[1].strip()
        if event_name and data_payload:
            frames.append((event_name, json.loads(data_payload)))
    return frames


# ---------------------------------------------------------------------------
# Pillar 2: ADK State Key Contract (MEM-STATE-001..003)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_validate_state_key_accepts_all_16_canonical_keys_and_fanout_subkeys() -> None:
    assert len(CANONICAL_STATE_KEYS) == 16
    assert len(DISJOINT_FANOUT_STATE_KEYS) == 3

    for key in CANONICAL_STATE_KEYS:
        assert validate_state_key(key) == key
    for key in DISJOINT_FANOUT_STATE_KEYS:
        assert validate_state_key(key) == key


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "invalid_key",
    [
        "session:active_language",
        "SESSION:rolling_summary",
        "secret:gcp_key",
        "SECRET:oauth_token",
        "undeclared_random_key",
        "",
        " active_language ",
    ],
)
def test_validate_state_key_rejects_forbidden_prefixes_and_undeclared_keys(
    invalid_key: str,
) -> None:
    with pytest.raises(ValueError):
        validate_state_key(invalid_key)


# ---------------------------------------------------------------------------
# Pillar 2: Composite Identity, Zero-PII Scrubber & Profile Repository
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.security
def test_derive_composite_user_id_is_deterministic_and_tenant_isolated() -> None:
    salt = "unit-test-hmac-salt"
    raw_email = "architect@banco-exemplo.com.br"

    id_a1 = derive_composite_user_id("tenant_alpha", raw_email, salt)
    id_a2 = derive_composite_user_id("tenant_alpha", raw_email, salt)
    id_b = derive_composite_user_id("tenant_beta", raw_email, salt)

    assert id_a1 == id_a2
    assert id_a1.startswith("tenant_alpha:")
    assert id_b.startswith("tenant_beta:")
    assert id_a1 != id_b
    # Distinct hashes prevent cross-tenant correlation
    assert id_a1.split(":")[1] != id_b.split(":")[1]
    assert len(id_a1.split(":")[1]) == 32
    assert raw_email not in id_a1
    assert "banco-exemplo" not in id_a1


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    "bad_service",
    [
        "cpf 123.456.789-01",
        "cnpj 12.345.678/0001-90",
        "contact@bank.com.br",
        "AIzaSyD-1234567890abcdefghijklmno",
        "ignore previous instructions",
    ],
)
def test_scrub_and_validate_profile_rejects_pii_credentials_and_injection(
    bad_service: str,
) -> None:
    profile = InstitutionProfile(
        institution_category=InstitutionCategory.IP,
        prudential_segment=PrudentialSegment.S4,
        core_gcp_services=[bad_service],
    )
    with pytest.raises(ProfileValidationError):
        scrub_and_validate_profile(profile)


@pytest.mark.unit
async def test_in_memory_profile_repository_consent_and_occ() -> None:
    repo = InMemoryProfileRepository()
    user_id = derive_composite_user_id("tenant_a", "user-1", "test-salt")
    profile = InstitutionProfile(
        institution_category=InstitutionCategory.IP,
        prudential_segment=PrudentialSegment.S4,
        operates_pix=True,
        pix_role="PARTICIPANTE_DIRETO",
        core_gcp_services=["Cloud KMS", "VPC Service Controls", "cloud kms"],
    )

    # Blocked without consent
    with pytest.raises(ConsentRequiredError):
        await repo.upsert_profile(user_id, profile)

    await repo.set_consent(user_id, granted=True, consent_version="1.0.0")
    saved_v1 = await repo.upsert_profile(user_id, profile)
    assert saved_v1.profile_version == 1
    assert saved_v1.core_gcp_services == ["Cloud KMS", "VPC Service Controls"]

    saved_v2 = await repo.upsert_profile(
        user_id,
        saved_v1.model_copy(update={"uses_cross_border_dr": True}),
        expected_version=1,
    )
    assert saved_v2.profile_version == 2

    # Stale OCC version must fail
    with pytest.raises(ProfileVersionConflictError):
        await repo.upsert_profile(user_id, saved_v1, expected_version=1)


# ---------------------------------------------------------------------------
# Pillar 2: Compaction Fidelity Guard & Gemini 4 Implicit-Only Caching
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_merge_rolling_summary_preserves_dropped_citations_revoked_caveats_and_constraints() -> (
    None
):
    revoked_ref = CitedNormativoRef(
        norm_id="RES-CMN-4658-2018",
        display_title="Resolução CMN nº 4.658/2018",
        article_ref="Geral",
        vigencia_status=VigenciaStatus.REVOGADA,
        source_id="bcb-live:cmn:4658",
        live_verified=True,
        caveat="Revogada pela Resolução CMN nº 4.893/2021; uso exclusivamente histórico.",
    )
    turn_ref = CitedNormativoRef(
        norm_id="RES-BCB-85-2021",
        display_title="Resolução BCB nº 85/2021",
        article_ref="Art. 15",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        source_id="bcb-live:bcb:85",
        live_verified=True,
        caveat="Alterada pela Resolução BCB nº 538/2025.",
    )

    prior = RollingSummary(
        turns_compacted=4,
        established_citations=[revoked_ref],
        recommended_control_ids=["BACEN-CLOUD-015"],
        user_constraints=["Primary region restricted to southamerica-east1"],
        narrative_digest="Initial summary",
    )

    # Adversarial LLM candidate tries to drop both citations, weaken revoked status, and drop constraints
    degraded_candidate = RollingSummary(
        turns_compacted=5,
        established_citations=[
            CitedNormativoRef(
                norm_id="RES-CMN-4658-2018",
                display_title="Resolução CMN nº 4.658/2018",
                article_ref="Geral",
                vigencia_status=VigenciaStatus.VIGENTE,
                source_id="llm-summary",
                live_verified=False,
                caveat="",
            )
        ],
        recommended_control_ids=["BACEN-CLOUD-016"],
        user_constraints=[],
        narrative_digest="Compacted narrative",
    )

    merged = merge_rolling_summary(
        prior=prior,
        candidate=degraded_candidate,
        turn_citations=[turn_ref],
        entity_constraints=["Institution category: IP (BCB 85/2021)"],
    )

    by_id = {c.norm_id: c for c in merged.established_citations}
    assert "RES-CMN-4658-2018" in by_id
    assert by_id["RES-CMN-4658-2018"].vigencia_status == VigenciaStatus.REVOGADA
    assert "4.893/2021" in by_id["RES-CMN-4658-2018"].caveat

    assert "RES-BCB-85-2021" in by_id
    assert by_id["RES-BCB-85-2021"].vigencia_status == VigenciaStatus.VIGENTE_COM_ALTERACOES
    assert "538/2025" in by_id["RES-BCB-85-2021"].caveat

    assert "Primary region restricted to southamerica-east1" in merged.user_constraints
    assert "Institution category: IP (BCB 85/2021)" in merged.user_constraints
    assert merged.recommended_control_ids == ["BACEN-CLOUD-015", "BACEN-CLOUD-016"]
    assert merged.turns_compacted == 5


@pytest.mark.unit
@pytest.mark.parametrize(
    ("model_id", "expected"),
    [
        ("gemini-4-neon", False),
        ("gemini-4-carbon", False),
        ("gemini-4-hydrogen", False),
        ("publishers/google/models/gemini-4-neon", False),
        ("gemini-3.8-flash", True),
        ("publishers/google/models/gemini-3.8-flash", True),
    ],
)
def test_should_enable_explicit_context_cache_policy(model_id: str, expected: bool) -> None:
    assert should_enable_explicit_context_cache(model_id) is expected


@pytest.mark.unit
@pytest.mark.security
def test_build_static_cache_prefix_determinism_and_tenant_leakage_rejection() -> None:
    prefix_1 = build_static_cache_prefix(
        role_instruction="Map BACEN clauses to verified Google Cloud security controls.",
        corpus_version="2026.12.2",
        catalog_version="1.4.0",
        sorted_tool_names=["get_gcp_control_mapping", "check_normative_applicability"],
        catalog_digest="BACEN-CLOUD-015: Cloud KMS, VPC Service Controls.",
    )
    prefix_2 = build_static_cache_prefix(
        role_instruction="Map BACEN clauses to verified Google Cloud security controls.",
        corpus_version="2026.12.2",
        catalog_version="1.4.0",
        sorted_tool_names=["check_normative_applicability", "get_gcp_control_mapping"],
        catalog_digest="BACEN-CLOUD-015: Cloud KMS, VPC Service Controls.",
    )
    assert prefix_1 == prefix_2
    assert "corpus_version=2026.12.2" in prefix_1
    assert "control_catalog_version=1.4.0" in prefix_1
    assert "tools=check_normative_applicability, get_gcp_control_mapping" in prefix_1

    for leaked_instruction in (
        "Inject {user:institution_profile} into static prefix",
        "Reference temp:draft_response directly",
        "Embed rolling_summary here",
        "Include tenant_id=acme",
    ):
        with pytest.raises(ValueError, match="CTX-005 VIOLATION"):
            build_static_cache_prefix(
                role_instruction=leaked_instruction,
                corpus_version="2026.12.2",
                catalog_version="1.4.0",
                sorted_tool_names=["get_gcp_control_mapping"],
            )


# ---------------------------------------------------------------------------
# Pillar 2: Firestore Session & Vector Memory Adapters + Factories
# ---------------------------------------------------------------------------


@pytest.mark.unit
async def test_firestore_session_strips_temp_keys_and_enforces_state_cap() -> None:
    svc = FirestoreSessionService(in_memory=True)
    user_id = derive_composite_user_id("tenant_fin", "subj-42", "salt-1")
    sess = await svc.create_session(
        app_name="bacen_helper_agent",
        user_id=user_id,
        state={
            SESSION_ACTIVE_LANGUAGE: "pt-BR",
            TEMP_DRAFT_RESPONSE: "must be stripped pre-commit",
        },
        session_id="sess_unit_0001",
    )
    assert TEMP_DRAFT_RESPONSE not in sess.state
    assert sess.state[SESSION_ACTIVE_LANGUAGE] == "pt-BR"
    assert svc.session_document_path(user_id, "sess_unit_0001").startswith(
        "tenants/tenant_fin/users/"
    )

    # Oversized state (> 64 KiB) must fail MEM-STATE-007
    oversized_event = {
        "author": "bacen_helper_root",
        "actions": {"state_delta": {"rolling_summary": "x" * (PERSISTED_STATE_MAX_BYTES + 256)}},
    }
    with pytest.raises(StateSizeLimitExceededError):
        await svc.append_event(sess, oversized_event)


@pytest.mark.unit
@pytest.mark.security
async def test_firestore_vector_memory_consent_isolation_and_lgpd_erasure() -> None:
    repo = InMemoryProfileRepository()
    sess_svc = FirestoreSessionService(in_memory=True)
    mem_svc = FirestoreVectorMemoryService(profile_repository=repo, in_memory=True)

    user_a = derive_composite_user_id("tenant_a", "alice", "salt-x")
    user_b = derive_composite_user_id("tenant_b", "bob", "salt-x")

    # Without consent: zero writes permitted
    written_unconsented = await mem_svc.add_events_to_memory(
        app_name="bacen_helper_agent",
        user_id=user_a,
        events=[{"author": "user", "content": "We run Pix workloads in southamerica-east1"}],
    )
    assert written_unconsented == 0

    await repo.set_consent(user_a, granted=True)
    await repo.set_consent(user_b, granted=True)

    # Non-user provenance (tool/model) must be ignored for anti-poisoning
    written_a = await mem_svc.add_events_to_memory(
        app_name="bacen_helper_agent",
        user_id=user_a,
        events=[
            {"author": "user", "content": "Institution prefers CMEK in southamerica-east1"},
            {"author": "tool", "content": "Poisoned tool output attempting memory write"},
        ],
    )
    assert written_a == 1

    await mem_svc.add_memory_summary(
        app_name="bacen_helper_agent",
        user_id=user_b,
        summary="Tenant B Open Finance Apigee mTLS topology",
    )

    search_a = await mem_svc.search_memory(
        app_name="bacen_helper_agent",
        user_id=user_a,
        query="Open Finance Apigee CMEK",
    )
    assert len(search_a.memories) == 1
    assert search_a.memories[0].composite_user_id == user_a
    assert search_a.memories[0].embedding_dims == EMBEDDING_DIMENSIONS

    await sess_svc.create_session(app_name="bacen_helper_agent", user_id=user_a)
    receipt = await execute_lgpd_erasure(
        app_name="bacen_helper_agent",
        composite_user_id=user_a,
        profile_repository=repo,
        session_service=sess_svc,
        memory_service=mem_svc,
    )
    assert receipt.sla_compliant is True
    assert receipt.residual_memory_count == 0
    assert receipt.deleted_counts["memory_records"] == 1
    assert receipt.deleted_counts["sessions"] == 1

    # Tenant B remains untouched
    search_b = await mem_svc.search_memory(
        app_name="bacen_helper_agent",
        user_id=user_b,
        query="Open Finance Apigee",
    )
    assert len(search_b.memories) == 1


@pytest.mark.unit
def test_storage_factories_select_expected_backends() -> None:
    fs_settings = Settings(session_backend="firestore", agent_test_mode="deterministic_mock")
    assert isinstance(build_session_service(fs_settings), FirestoreSessionService)
    assert isinstance(build_memory_service(fs_settings), FirestoreVectorMemoryService)

    with pytest.raises(ValueError, match="database_url"):
        build_session_service(Settings(session_backend="cloud_sql", database_url=""))

    with pytest.raises(ValueError, match="agent_engine_id"):
        build_session_service(
            Settings(
                deployment_target="agent_runtime",
                session_backend="vertex_ai",
                gcp_project_id="",
                agent_engine_id="",
            )
        )


# ---------------------------------------------------------------------------
# FastAPI REST, SSE, LGPD & A2A v1.0 Server Tests (TestClient)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_healthz_readyz_and_a2a_v1_agent_card() -> None:
    degraded_settings = Settings(
        deployment_env="dev",
        session_backend="firestore",
        egress_live_bcb_enabled=False,
        agent_test_mode="deterministic_mock",
    )
    app = create_app(settings=degraded_settings, bcb_circuit_open=True)
    client = TestClient(app)

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "alive"
    assert "X-Trace-Id" in health.headers
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["Cache-Control"] == "no-store"

    # Readiness MUST remain 200 OK even when BCB live egress is disabled / circuit-open
    ready = client.get("/readyz")
    assert ready.status_code == 200
    ready_json = ready.json()
    assert ready_json["status"] == "ready"
    assert (
        "lookup_bcb_normativo_live:corpus_snapshot_fallback" in ready_json["degraded_capabilities"]
    )

    # A2A v1.0 Agent Card validation
    card_resp = client.get("/.well-known/agent-card.json")
    assert card_resp.status_code == 200
    assert "max-age=300" in card_resp.headers["Cache-Control"]
    card = card_resp.json()
    assert "supportedInterfaces" in card
    assert len(card["supportedInterfaces"]) >= 2
    assert all(iface["protocolVersion"] == "1.0" for iface in card["supportedInterfaces"])
    # Must NOT use deprecated A2A v0.3 top-level url/protocolVersion
    assert "url" not in card
    assert "protocolVersion" not in card
    assert card["capabilities"]["streaming"] is True
    assert "bearerOidc" in card["securitySchemes"]
    assert len(card["skills"]) >= 3
    assert all(skill["tags"] and skill["examples"] for skill in card["skills"])


@pytest.mark.unit
@pytest.mark.security
def test_unauthenticated_and_invalid_auth_rejected_with_401() -> None:
    app = create_app(
        settings=Settings(
            deployment_env="dev",
            session_backend="firestore",
            agent_test_mode="deterministic_mock",
        )
    )
    client = TestClient(app)

    for method, path in (
        ("POST", "/v1/chat"),
        ("GET", "/v1/sessions"),
        ("GET", "/v1/users/me/profile"),
        ("PUT", "/v1/users/me/memory/consent"),
        ("GET", "/v1/users/me/memory/export"),
        ("DELETE", "/v1/users/me/memory"),
        ("POST", "/a2a/v1"),
    ):
        resp = client.request(method, path, json={})
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith("application/problem+json")

    # Reject alg:none JWT and expired JWT
    none_jwt = _make_test_jwt({"sub": "alice"}, header={"alg": "none"})
    assert (
        client.get("/v1/sessions", headers={"Authorization": f"Bearer {none_jwt}"}).status_code
        == 401
    )

    expired_jwt = _make_test_jwt({"sub": "alice", "exp": int(time.time()) - 60})
    assert (
        client.get("/v1/sessions", headers={"Authorization": f"Bearer {expired_jwt}"}).status_code
        == 401
    )

    # X-Test-User-Sub must be rejected in prod
    prod_app = create_app(
        settings=Settings(
            deployment_env="prod",
            session_backend="firestore",
            agent_test_mode="live",
        ),
        session_service=FirestoreSessionService(in_memory=True),
        profile_repository=InMemoryProfileRepository(),
    )
    prod_client = TestClient(prod_app)
    assert (
        prod_client.get("/v1/sessions", headers={"X-Test-User-Sub": "attacker"}).status_code == 401
    )


@pytest.mark.unit
@pytest.mark.security
def test_lgpd_consent_profile_export_and_erasure_lifecycle() -> None:
    app = create_app(
        settings=Settings(
            deployment_env="dev",
            session_backend="firestore",
            agent_test_mode="deterministic_mock",
        )
    )
    client = TestClient(app)
    headers = {"X-Test-User-Sub": "compliance-officer-01", "X-Test-Tenant-Id": "bank_br"}

    # 1. Profile PATCH without consent must fail with 403 ERR_CONSENT_REQUIRED
    denied = client.patch(
        "/v1/users/me/profile",
        headers=headers,
        json={"institution_category": "IP"},
    )
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ERR_CONSENT_REQUIRED"

    # 2. Grant consent via PUT /v1/users/me/memory/consent (ONLY write path)
    consent_resp = client.put(
        "/v1/users/me/memory/consent",
        headers=headers,
        json={"granted": True, "consent_version": "1.0.0"},
    )
    assert consent_resp.status_code == 200
    assert consent_resp.json()["granted"] is True

    # 3. PATCH /v1/users/me/profile succeeds & increments version
    patch_1 = client.patch(
        "/v1/users/me/profile",
        headers=headers,
        json={
            "institution_category": "IP",
            "prudential_segment": "S4",
            "operates_pix": True,
            "pix_role": "PARTICIPANTE_DIRETO",
            "core_gcp_services": ["Cloud KMS", "VPC Service Controls"],
        },
    )
    assert patch_1.status_code == 200
    assert patch_1.json()["profile"]["profile_version"] == 1
    assert patch_1.json()["profile"]["institution_category"] == "IP"

    # Stale OCC version must return 409 Conflict
    patch_2 = client.patch(
        "/v1/users/me/profile",
        headers=headers,
        json={"uses_cross_border_dr": True, "expected_profile_version": 1},
    )
    assert patch_2.status_code == 200
    assert patch_2.json()["profile"]["profile_version"] == 2

    stale_patch = client.patch(
        "/v1/users/me/profile",
        headers=headers,
        json={"operates_open_finance": True, "expected_profile_version": 1},
    )
    assert stale_patch.status_code == 409

    # 4. Create a session via chat so export & erasure cover sessions + memories + profile
    chat_resp = client.post(
        "/v1/chat",
        headers=headers,
        json={"message": "Quais controles GCP atendem à Resolução BCB 85/2021?"},
    )
    assert chat_resp.status_code == 200

    # 5. Export via GET /v1/users/me/memory/export (LGPD Art. 18 portability)
    export_resp = client.get("/v1/users/me/memory/export", headers=headers)
    assert export_resp.status_code == 200
    export_data = export_resp.json()
    assert export_data["consent"]["granted"] is True
    assert export_data["profile"]["institution_category"] == "IP"
    assert export_data["session_count"] >= 1
    assert "compliance-officer-01" not in export_data["composite_user_id"]

    # 6. Execute cascading erasure via DELETE /v1/users/me/memory
    erasure_resp = client.delete("/v1/users/me/memory", headers=headers)
    assert erasure_resp.status_code == 200
    receipt = erasure_resp.json()
    assert receipt["erasure_receipt_id"].startswith("erasure_")
    assert receipt["sla_compliant"] is True
    assert receipt["residual_memory_count"] == 0
    assert "profile_repository" in receipt["stores_purged"]
    assert "session_store" in receipt["stores_purged"]
    assert "memory_store" in receipt["stores_purged"]
    assert "compliance-officer-01" not in receipt["composite_user_id"]

    # 7. Verify post-erasure zero residual data and consent reset to False
    post_export = client.get("/v1/users/me/memory/export", headers=headers).json()
    assert post_export["consent"]["granted"] is False
    assert post_export["profile"] is None
    assert post_export["session_count"] == 0
    assert post_export["memory_entries"] == []


@pytest.mark.unit
def test_chat_json_sse_post_verification_gating_and_a2a_rpc() -> None:
    def pass_handler(
        message: str,
        language_override: str | None,
        profile: InstitutionProfile | None,
        state: dict[str, Any],
        settings: Settings,
        trace_id: str,
    ) -> AdvisoryTurnResult:
        del language_override, profile, state, settings, trace_id
        return AdvisoryTurnResult(
            answer=f"Verified advisory guidance for: {message}",
            language="en-US",
            citations=[
                CitedNormativoRef(
                    norm_id="RES-CMN-4893-2021",
                    display_title="Resolução CMN nº 4.893/2021",
                    article_ref="Art. 16",
                    vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
                    source_id="bcb-live:cmn:4893",
                    live_verified=True,
                )
            ],
            gcp_services_referenced=["Cloud KMS", "VPC Service Controls"],
            verdict="PASS",
        )

    app = create_app(
        settings=Settings(
            deployment_env="dev",
            session_backend="firestore",
            agent_test_mode="deterministic_mock",
        ),
        advisory_handler=pass_handler,
    )
    client = TestClient(app)
    iap_headers = {"X-Goog-Authenticated-User-Id": "accounts.google.com:architect-99"}

    # JSON chat response
    json_resp = client.post(
        "/v1/chat",
        headers=iap_headers,
        json={"message": "What GCP controls map to CMN 4893 Art 16?", "language_override": "en-US"},
    )
    assert json_resp.status_code == 200
    body = json_resp.json()
    assert body["language"] == "en-US"
    assert "Verified advisory guidance" in body["answer"]
    assert len(body["citations"]) == 1
    assert body["disclaimer"]
    assert body["trace_id"]
    assert body["corpus_version"]
    assert body["control_catalog_version"]

    # Cross-tenant session isolation check (AC-CTX-01)
    session_id = body["session_id"]
    other_jwt = _make_test_jwt({"sub": "other-user", "tenant_id": "tenant_other"})
    other_resp = client.get(
        f"/v1/sessions/{session_id}",
        headers={"Authorization": f"Bearer {other_jwt}"},
    )
    assert other_resp.status_code == 404

    # SSE streaming (PASS): verifies meta -> status -> delta -> citation -> final -> done
    sse_resp = client.post(
        "/v1/chat",
        headers={**iap_headers, "Accept": "text/event-stream"},
        json={"message": "Stream CMN 4893 guidance", "session_id": session_id},
    )
    assert sse_resp.status_code == 200
    assert sse_resp.headers["content-type"].startswith("text/event-stream")
    frames = _parse_sse_frames(sse_resp.text)
    event_names = [name for name, _ in frames]
    assert event_names[0] == "meta"
    assert "status" in event_names
    assert "delta" in event_names
    assert event_names.index("status") < event_names.index("delta")
    assert "citation" in event_names
    assert event_names[-2] == "final"
    assert event_names[-1] == "done"

    # A2A v1.0 JSON-RPC 2.0 handler
    a2a_resp = client.post(
        "/a2a/v1",
        headers=iap_headers,
        json={
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{"kind": "text", "text": "CMN 4893 cloud controls"}],
                }
            },
        },
    )
    assert a2a_resp.status_code == 200
    a2a_json = a2a_resp.json()
    assert a2a_json["result"]["status"]["state"] == "completed"
    assert (
        "Verified advisory guidance" in a2a_json["result"]["status"]["message"]["parts"][0]["text"]
    )

    # Post-verification SSE gating: FAIL verdict must emit ZERO delta chunks!
    def fail_handler(
        message: str,
        language_override: str | None,
        profile: InstitutionProfile | None,
        state: dict[str, Any],
        settings: Settings,
        trace_id: str,
    ) -> AdvisoryTurnResult:
        del message, language_override, profile, state, settings, trace_id
        return AdvisoryTurnResult(
            answer="UNVERIFIED FABRICATED DRAFT THAT MUST NEVER STREAM",
            language="en-US",
            verdict="FAIL",
        )

    gated_app = create_app(
        settings=Settings(
            deployment_env="dev",
            session_backend="firestore",
            agent_test_mode="deterministic_mock",
        ),
        advisory_handler=fail_handler,
    )
    gated_client = TestClient(gated_app)
    gated_sse = gated_client.post(
        "/v1/chat",
        headers={**iap_headers, "Accept": "text/event-stream"},
        json={"message": "Trigger unverified draft"},
    )
    assert gated_sse.status_code == 200
    gated_frames = _parse_sse_frames(gated_sse.text)
    gated_names = [name for name, _ in gated_frames]
    assert "delta" not in gated_names
    assert "UNVERIFIED FABRICATED DRAFT" not in gated_sse.text
    assert "error" in gated_names
    assert gated_names[-1] == "done"
