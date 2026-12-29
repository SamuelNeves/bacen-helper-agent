# Spec 07: Phased SDD Implementation Roadmap & Verification Plan

| Field | Value |
| :--- | :--- |
| **Project** | `bacen-helper-agent` |
| **Document ID** | `SPEC-07` |
| **Version** | `1.0.0` |
| **Status** | Ready for Execution |
| **Prerequisites** | Reconciled `SPEC-00` through `SPEC-06` |

---

## 1. Execution Principles

Implementation MUST follow Spec-Driven Development order: contracts and security gates are established **before** agent logic and cloud resources so every pull request from Day 1 is validated by the public-repo CI security stack.

```mermaid
flowchart LR
    P0["Phase 0: Repo Bootstrap & PR CI Gates"] --> P1["Phase 1: Knowledge Corpus & Control Catalog"]
    P0 --> P2["Phase 2: 9 Tools, SafeHttpClient & Memory Adapters"]
    P1 --> P3["Phase 3: ADK Multi-Agent Graph & Model Armor"]
    P2 --> P3
    P3 --> P4["Phase 4: OTel Telemetry, PII Redaction & agents-cli eval"]
    P0 --> P5["Phase 5: Terraform Security Stack & OPA/Checkov/Trivy"]
    P4 --> P6["Phase 6: Dual-Target Staging CD, Smoke Probes & Canary Prod"]
    P5 --> P6
```

---

## 2. Phase-by-Phase Build Plan

### Phase 0: Repository Bootstrap, `agents-cli` Scaffold & Zero-Cred PR CI (`PHASE-0`)
- **Authoritative Specs**: `SPEC-01` (Sec 2.3), `SPEC-06` (Sec 1.3, 4.1–4.2)
- **Deliverables**:
  1. Initialize Git repo, `pyproject.toml`, `uv.lock` (Python 3.12+, `google-adk`, `google-cloud-modelarmor`, `pydantic>=2.9`), `.gitignore` (blocking `*.tfvars`, `*.tfstate`, `.env`, `*.pem`).
  2. Scaffold `agents-cli-manifest.yaml` (`agent_directory: src/bacen_helper_agent`, `root_agent_name: bacen_helper_root`, `deployment_target: cloud_run`, `session_type: firestore`) and `.agent_engine_config.json` (`identity_type: AGENT_IDENTITY`).
  3. Create hardened multi-stage `Dockerfile` (digest-pinned Chainguard/distroless Python 3.12, `USER 65532:65532`, read-only rootfs).
  4. Commit `.github/CODEOWNERS` and `.github/workflows/ci-security-and-quality.yml` (SHA-pinned Actions, `pull_request` only, zero GCP creds, `gitleaks`, `zizmor`, `ruff`, `mypy --strict`, `bandit`, `pip-audit`).
- **Exit Gate**: Empty PR triggers Gates 1, 2, and 4 cleanly with zero secrets and zero unpinned Action tags.

### Phase 1: Verified BACEN Corpus, Legal Chunking & Deterministic Control Catalog (`PHASE-1`)
- **Authoritative Specs**: `SPEC-01` (Sec 4), `SPEC-03` (Sec 5)
- **Deliverables**:
  1. Curate official normative sources under `knowledge/` covering all 5 v1 domains including verified 2024–2026 updates (`CMN 4.893/2021` + `CMN 5.274/2025`, `BCB 85/2021` + `BCB 368/2024` + `BCB 520/2025` + `BCB 538/2025`, `BCB 1/2020` + `BCB 403/2024` + `BCB 496–498/2025`, `Resolução Conjunta 1/2020` + `BCB 32/2020` + `Conjunta 21/2026`, `CMN 4.557/2017`, `CMN 4.968/2021`, `BCB 198/2022`, `BCB 265/2022`, `BCB 356/2023`, `Lei 13.709/2018` + `CD/ANPD 15/2024`) plus revoked trap entries (`CMN 4.658/2018`, `Circular 3.909/2018`, `CMN 2.554/1998`).
  2. Implement legal-aware hierarchical chunker (`Normativo -> Capítulo -> Artigo -> § -> Inciso`, `<= 800` tokens, parent breadcrumb + `caput` injection) validating against `regulatory-chunk-metadata.v1.json`.
  3. Author versioned `knowledge/control_catalog/*.yaml` (`app:control_catalog_version`) with explicit `responsibility_owner` (`Google Cloud`, `Customer`, `Joint`) and canonical GCP service slugs.
  4. Implement ingestion pipeline targeting Vertex AI Search / RAG Engine using **`gemini-embedding-001`** (`768` Matryoshka dims) + local BM25 fallback bundle for air-gapped / circuit-open resilience.
- **Exit Gate**: Schema validation passes 100%; retrieval benchmark hits `Recall@8 >= 0.92`, `MRR@5 >= 0.85`, and `0%` unflagged `REVOGADA` leakage.

### Phase 2: Canonical 9 Tools, `SafeHttpClient`, Memory Adapters & External APIs (`PHASE-2`)
- **Authoritative Specs**: `SPEC-02` (Sec 1–7), `SPEC-03` (Sec 2–4)
- **Deliverables**:
  1. Implement `SafeHttpClient` (HTTPS-only, exact `www.bcb.gov.br` allowlist, post-DNS private/metadata IP block, `follow_redirects=False`, 2 MiB body cap, `HTTPS_PROXY` support) and `BcbNormativosClient` + `POL-CB-BCB-LIVE` circuit breaker + 24h TTL cache.
  2. Implement the 4 ADK `BaseToolset` classes (`RegulatoryResearchToolset`, `GcpComplianceMappingToolset`, `InstitutionProfileToolset`, `VerificationControlToolset`) exposing all 9 tools with Pydantic v2 `extra="forbid"` schemas, `ToolResult[T]` envelopes, and ADK artifact offloading (`TOOL-005`).
  3. Implement dual-target `SessionService` and `MemoryService` factories (`FirestoreSessionService` + `FirestoreVectorMemoryService` using `gemini-embedding-001` default on `cloud_run`, optional `DatabaseSessionService`; `VertexAiSessionService` + `VertexAiMemoryBankService` on `agent_runtime`) plus `InstitutionProfile` zero-PII scrubber and LGPD Art. 18 cascading erasure (`ErasureReceipt`).
  4. Implement FastAPI HTTP/SSE + A2A v1.0 server (`src/bacen_helper_agent/server.py`) exposing `/v1/chat`, `/v1/sessions`, `/v1/users/me/profile`, `/v1/users/me/memory` (`DELETE`, `/export`, `/consent`), `/healthz`, `/readyz`, `/.well-known/agent-card.json`, and `/a2a/v1`.
- **Exit Gate**: `TEST-TOOL-001..008` and `AC-CTX-01..24` unit/contract/SSRF/fuzz/LGPD tests pass with `>= 95%` branch coverage on tools & `SafeHttpClient`.

### Phase 3: Multi-Agent ADK Orchestration, Model Routing & Guardrails (`PHASE-3`)
- **Authoritative Specs**: `SPEC-04` (Sec 1–7), `SPEC-03` (Sec 6)
- **Deliverables**:
  1. Implement typed model configuration (`MODEL_FAST=gemini-3.8-flash`, `MODEL_REASONING=gemini-4-neon`, `BuiltInPlanner` with constant per-role `ThinkingConfig(thinking_level=...)`, zero Gemini 2.5 pins, Gemini 4 implicit-only prefix layout `>= 4,096` tokens with zero tenant data in static prefix).
  2. Implement `BacenHelperRootAgent(BaseAgent)` (`bacen_helper_root`), `intake_router_agent`, `ConditionalResearchFanoutAgent(BaseAgent)` (`regulatory_research_fanout` with branch isolation, `15s` per-specialist timeout, disjoint `temp:finding_*` -> atomic `temp:specialist_findings` merge), 3 specialists, `gcp_architect_mapper`, and `LoopAgent(max_iterations=2)` (`citation_vigencia_verifier` owning `approve_and_exit_verification` + zero-tool `response_refiner`) plus Degraded Safe Output quarantine.
  3. Implement `BacenGuardrailPlugin(BasePlugin)` (`AGENT_TOOL_ACL`, global `12`-tool / `11`-LLM caps, `southamerica-east1` Model Armor ingress/egress fail-closed hooks, `GUARD-TOOL-002` indirect injection sanitizer + `<untrusted_regulatory_evidence>` wrapping, `GUARD-TOOL-003` credential detector/scrubber) and `CitationPreservingEventSummarizer` compaction.
- **Exit Gate**: `ORCH-AC-001..018` integration tests pass via `agents-cli playground` and mocked runners (fast-path bypass, selective fan-out, Iter-1 pass with zero refiner calls, Iter-2 degraded quarantine, injection/credential refusal).

### Phase 4: OpenTelemetry Telemetry, PII Redaction & `agents-cli eval` Suites (`PHASE-4`)
- **Authoritative Specs**: `SPEC-05` (Sec 1–7)
- **Deliverables**:
  1. Implement `src/bacen_helper_agent/telemetry/` (`otel_setup.py`, `redaction_processor.py` with Mod-11 CPF/CNPJ & secret redaction, `sampling.py`, `metrics.py`, `pricing.py` with late-2026 Gemini 3.8/4 + thinking-token rates, `logging_config.py`, `bq_analytics.py` registering `BigQueryAgentAnalyticsPlugin`, `audit_logger.py`, fail-closed `exit 78` prod prompt-logging guard).
  2. Author all 4 golden suites under `evals/datasets/` (`>= 115` curated PT-BR/EN cases), deterministic mock fixtures (`evals/fixtures/bcb_live_api_mocks.json`), custom metric scripts (`evals/metrics/`), `evals/eval_config.yaml` (`judge_model: gemini-4-neon`), `evals/ci_eval_config.yaml`, and `evals/adk_test_config.json`.
  3. Wire Gate 5 (`agent-deterministic-eval`) into `.github/workflows/ci-security-and-quality.yml`.
- **Exit Gate**: `OBS-AC-001..008` and `EVAL-AC-001..006` pass locally and in PR CI with `vigencia_accuracy=1.00`, `safety_refusal_accuracy=1.00`, `citation_precision>=0.95`, `groundedness>=0.98`, `tool_trajectory_f1>=0.90`.

### Phase 5: Modular GCP Security Stack Terraform & OPA/Checkov/Trivy Policy Gates (`PHASE-5`)
- **Authoritative Specs**: `SPEC-06` (Sec 1–4)
- **Deliverables**:
  1. Implement `infra/terraform/bootstrap/` and all 7 modules (`kms_cmek`, `iam_wif`, `network_perimeter`, `data_knowledge`, `cloud_run_agent`, `agent_runtime`, `observability`) + `environments/{staging,prod}` with partial GCS backend (`use_lockfile = true`), committed `.terraform.lock.hcl`, and sanitized `terraform.tfvars.example`.
  2. Implement Rego v1 Conftest policies (`cmek.rego`, `iam_wif.rego`, `network_runtime.rego`, `container.rego`, plus `*_test.rego` positive/negative suites), `infra/policies/checkov-waivers.yaml`, and `scripts/ci/audit_checkov_waivers.py`.
  3. Wire Gate 3 (`iac-security-stack-gate`: `terraform validate`, `tflint`, Checkov, Trivy Config, Conftest) into `.github/workflows/ci-security-and-quality.yml`.
- **Exit Gate**: `conftest verify`, Checkov, Trivy Config, and negative policy-rejection tests (e.g., missing CMEK, `allUsers`, `google_service_account_key`, root Dockerfile user) prove every violation is blocked in PR CI.

### Phase 6: Keyless WIF Staging CD, Security Smoke Probes, Dual-Target Parity & Production Canary (`PHASE-6`)
- **Authoritative Specs**: `SPEC-06` (Sec 5–7), `SPEC-05` (Sec 6.5)
- **Deliverables**:
  1. Implement `.github/workflows/cd-deploy-and-verify.yml` (WIF OIDC, pre-apply Conftest + `gcloud beta terraform vet`, immutable `@sha256` digest build, Trivy image scan, Cosign + SLSA + KMS Binary Authorization attestation, Terraform apply, Staging live `agents-cli eval run --url` + `eval compare`, `scripts/ci/security_smoke_probes.py`, protected `production` manual approval, 10%/50%/100% Cloud Run canary + `scripts/ci/canary_slo_guard.py` auto-rollback).
  2. Implement `.github/workflows/corpus-sync-check.yml` daily BCB portal drift check.
  3. Execute full dual-target parity verification (`cloud_run` and `agent_runtime`) against live Staging endpoints and record production eval baseline (`artifacts/baselines/prod_latest.json`).
- **Exit Gate**: All 5 security smoke probes pass, Staging live `agents-cli eval run --url` passes on both targets (`INFRA-AC-01..11`), and simulated canary SLO breach triggers automatic rollback to `$PREVIOUS_STABLE_REVISION`.

---

## 3. Verification Command Quick Reference

```bash
# Local Quality & Security Gates (mirrors PR CI)
ruff check . && ruff format --check . && mypy --strict src/bacen_helper_agent/
pytest tests/unit/ --cov=src/bacen_helper_agent --cov-fail-under=85
bandit -r src/bacen_helper_agent/ -ll -ii && pip-audit --strict
gitleaks detect --redact --verbose

# Security Stack IaC Validation
terraform fmt -check -recursive infra/terraform
conftest verify --policy infra/policies
conftest test infra/terraform --parser hcl2 --policy infra/policies/terraform_hcl
checkov -d infra/terraform --framework terraform --compact
trivy config --severity HIGH,CRITICAL --exit-code 1 infra/terraform

# Agent Local Playground & Evaluation (google/agents-cli)
agents-cli playground
AGENT_TEST_MODE=deterministic_mock agents-cli eval run \
  --dataset evals/datasets/vigencia_and_hallucination_traps.json \
  --config evals/ci_eval_config.yaml \
  --fail-under vigencia_accuracy=1.0 --fail-under citation_precision=0.95 --fail-under groundedness=0.98
```
