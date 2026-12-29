# Spec 00: `bacen-helper-agent` Master Specification Index & Canonical Contract

| Field | Value |
| :--- | :--- |
| **Project** | `bacen-helper-agent` (Public GitHub Repository) |
| **Document ID** | `SPEC-00` |
| **Version** | `1.0.0` |
| **Status** | Reconciled SDD Baseline |
| **Verification Date** | `2026-12-29` |
| **Runtime & ADLC** | Python 3.12+, Google ADK (`google-adk`), `google/agents-cli`, Vertex AI Gemini 3.8 / Gemini 4 |
| **Operating Mode** | Pure Advisory Q&A (BACEN/CMN/ANPD resolutions mapped to Google Cloud controls; zero customer IaC execution, zero live customer GCP credentials) |
| **Deployment Targets** | Primary Hardened: `cloud_run` (Cloud LB + Cloud Armor + IAP + Direct VPC Egress + Secure Web Proxy + VPC-SC + Firestore Native CMEK); Managed Option: `agent_runtime` (Vertex AI Agent Engine + Agent Identity + Sessions & Memory Bank) |
| **Language Policy** | English specs (preserving canonical PT-BR legal terms); bilingual PT-BR (`pt-BR`) and English (`en-US`) runtime |

---

## 1. Specification Suite Directory

This repository uses Spec-Driven Development (SDD). Implementation code, Terraform modules, OPA policies, and `agents-cli eval` datasets MUST conform strictly to the authoritative contracts below:

| Spec ID | File | Evaluation Pillar / Scope | Key Normative IDs |
| :--- | :--- | :--- | :--- |
| **`SPEC-00`** | [00-spec-index.md](./00-spec-index.md) | Master Index, Canonical Shared Contract, Late-2026 Gemini Model Review & Rubric Matrix | — |
| **`SPEC-01`** | [01-constitution-and-prd.md](./01-constitution-and-prd.md) | Project Constitution, PRD, Verified BACEN Regulatory Catalog (through Dec 2026), ADRs 001–007 | `CONST-001..010`, `REQ-FUNC-001..014`, `REQ-NFR-001..012`, `ADR-001..007`, `RISK-001..005` |
| **`SPEC-02`** | [02-tool-and-interface-design.md](./02-tool-and-interface-design.md) | **Pillar 1 — Tool & Interface Design**: 9 ADK tools, Pydantic v2 schemas, `BaseToolset`/`McpToolset`, SSRF guard, Error Envelope, REST/SSE & A2A v1.0 | `TOOL-PRIN-001..008`, `TOOL-001..009`, `MCP-001..004`, `API-001..006`, `TEST-TOOL-001..008` |
| **`SPEC-03`** | [03-context-and-memory.md](./03-context-and-memory.md) | **Pillar 2 — Context & Memory**: 4-tier state/session/memory, Firestore CMEK vs Agent Engine adapters, LGPD Art. 18 erasure, Legal-Aware Hybrid RAG, Compaction, Tier-Aware Caching | `MEM-STATE-001..007`, `MEM-SESS-001..005`, `MEM-LONG-001..006`, `RAG-001..006`, `CTX-001..005`, `AC-CTX-01..24` |
| **`SPEC-04`** | [04-orchestration-and-logic.md](./04-orchestration-and-logic.md) | **Pillar 3 — Orchestration & Logic**: 10-node ADK graph, conditional parallel fan-out, late-2026 Gemini routing, `LoopAgent(max_iterations=2)`, Model Armor callbacks, failure playbooks | `ORCH-ARCH-001..004`, `ORCH-MOD-001`, `ORCH-AGT-001..008`, `ORCH-ROUTE-001..005`, `ORCH-VER-001..003`, `GUARD-*`, `ORCH-FAIL-001..007`, `ORCH-AC-001..018` |
| **`SPEC-05`** | [05-observability-tracing-and-evals.md](./05-observability-tracing-and-evals.md) | **Pillar 4 — Observability & Tracing** + **`agents-cli eval`**: OTel `gen_ai.*` + `bacen.*` spans, Cloud Trace/Logging/Monitoring, Mod-11 PII redaction, BigQuery analytics & drift, 4 golden eval suites | `OBS-ARCH-001..008`, `OBS-TRACE-001..007`, `OBS-LOG-001..008`, `OBS-SLO-001..005`, `OBS-BQ-001..004`, `EVAL-001..011`, `OBS-AC-001..008`, `EVAL-AC-001..006` |
| **`SPEC-06`** | [06-infrastructure-security-and-cicd.md](./06-infrastructure-security-and-cicd.md) | **Pillar 5 — Infrastructure & CI/CD**: Dual-target `agents-cli` + Terraform security stack, CMEK, VPC-SC, Secure Web Proxy, Binary Auth, OPA Rego/Checkov/Trivy PR gates, keyless WIF CD canary | `INFRA-ARCH-01..05`, `SEC-STACK-*`, `INFRA-TF-01..03`, `CICD-SEC-01..05`, `CICD-CD-01..06`, `SEC-THREAT-01..08`, `INFRA-AC-01..11` |
| **`SPEC-07`** | [07-implementation-roadmap.md](./07-implementation-roadmap.md) | Phased SDD Build Order, Dependencies, Milestone Verification Commands & Go-Live Checklist | `PHASE-0..6` |

---

## 2. Verified Late-2026 Gemini Model Review (Post-Gemini 2.5 Migration)

A dedicated lifecycle and API audit was conducted on **2026-12-29** against official Google Cloud Vertex AI documentation because significant deprecations and API changes occurred after Gemini 2.5.

### 2.1 Prohibited Retired / Sunsetting Models

Production code, Terraform defaults, and `evals/eval_config.yaml` MUST NOT pin any of the following models:

| Prohibited Model ID | Official Status (as of 2026-12-29) | Architectural Risk if Used |
| :--- | :--- | :--- |
| `gemini-2.5-pro`, `gemini-2.5-flash`, `gemini-2.5-flash-lite` | **Retired for new projects Oct 20, 2026** (hard shutdowns rolling into early 2027) | Immediate deployment failure on new Vertex AI projects; uses deprecated `thinking_budget` semantics. |
| `gemini-3.6-flash`, `gemini-3.7-flash` | **Hard retirement Jan 28, 2027** (< 30 days runway) | Immediate outage risk within weeks of launch. |
| `gemini-4-argon` | **Deprecated / Auto-routed to `gemini-4-carbon`** | Unintended billing at `$4.00/$20.00` Carbon tier and hidden behavioral shift. |
| `text-embedding-005`, `text-multilingual-embedding-002` | **Hard retirement Apr 1, 2027** | Forces full RAG corpus & Firestore vector memory re-embedding within 90 days. |

### 2.2 Recommended Stable GA Model Matrix (12+ Month Support Runway)

All model IDs are externalized via runtime environment configuration (`Settings`) and pinned to GA models with verified support runways:

| Logical Tier | Config Key | Recommended GA Model ID | Support Runway | Global Pricing (per 1M tokens; Regional ~+10%) | Caching Mode | Assigned Workload |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Fast Workhorse** | `MODEL_FAST` | **`gemini-3.8-flash`** *(alt: `gemini-4-hydrogen`)* | >= **Sept 2, 2027** | Flash tier (alt `gemini-4-hydrogen`: `$1.50` in / `$7.50` out / `$0.075` cache read) | Explicit + Implicit (90% read discount; Hydrogen: implicit-only 95%) | `intake_router_agent` (`LOW`), 3 domain specialists (`MEDIUM`), `citation_vigencia_verifier` (`MEDIUM`), `response_refiner` (`MEDIUM`), session compactor |
| **Deep Reasoning** | `MODEL_REASONING` | **`gemini-4-neon`** *(alt: `gemini-4-carbon`)* | >= **12 mo from GA** (late 2027+) | **`$3.00`** in / **`$15.00`** out (incl. thinking) / **`$0.15`** cache read (Regional: `$3.30` / `$16.50`); Carbon: `$4.00` / `$20.00` / `$0.20` | **Implicit-Only** (`>= 4,096` tokens, **95% read discount**) | `gcp_architect_mapper` (`HIGH` thinking) for cross-norm GCP control synthesis & Shared Responsibility partitioning |
| **Eval Judge** | `judge_model` (`evals/eval_config.yaml`) | **`gemini-4-neon`** *(or `gemini-4-carbon`)* | >= **12 mo from GA** | Same as above (`temperature=0.0`) | Implicit-Only | `agents-cli eval` LLM-as-a-judge rubrics (groundedness, GCP control accuracy, safety) |
| **Multilingual Embeddings** | `MODEL_EMBEDDING` | **`gemini-embedding-001`** | >= **May 20, 2028** | Embedding tier (768-dim Matryoshka, 100+ languages incl. PT-BR/EN) | N/A | Vertex AI Search / RAG corpus indexing & `FirestoreVectorMemoryService` |

### 2.3 Four Breaking API / Architecture Changes Since Gemini 2.5 Codified in This Spec

1. **`ThinkingConfig.thinking_level` Replaces `thinking_budget`** (`SPEC-04` `ORCH-MOD-001`):
   - Gemini 3.x and Gemini 4.x models configure reasoning via ADK `BuiltInPlanner(thinking_config=types.ThinkingConfig(include_thoughts=False, thinking_level=types.ThinkingLevel.<MINIMAL|LOW|MEDIUM|HIGH|XHIGH>))`.
   - Mixing legacy `thinking_budget` with `thinking_level` throws HTTP `400 INVALID_ARGUMENT`.
2. **Gemini 4 Is Implicit-Caching Only** (`SPEC-03` `CTX-005`):
   - `gemini-4-neon`, `gemini-4-hydrogen`, and `gemini-4-carbon` do **NOT** support explicit `client.caches.create` / ADK `ContextCacheConfig`. They automatically apply a **95% cache-read discount** on matching static prefixes `>= 4,096` tokens.
   - Therefore, explicit `ContextCacheConfig` MUST NEVER be attached globally to an ADK `App` containing Gemini 4 agents; instead, static prefixes (`>= 4,096` tokens, strictly zero tenant data) are ordered deterministically for universal implicit caching, with optional explicit caching scoped strictly to `gemini-3.8-flash` agents if desired.
3. **`thinking_level` Affects Prompt Prefix Cache Hashes** (`SPEC-03` `CTX-005`, `SPEC-04` `ORCH-MOD-001`):
   - Toggling `thinking_level` mid-session invalidates cached prompt prefixes. Every agent node pins a constant `thinking_level` per role.
4. **Reasoning Tokens Bill as Output + Regional Residency Surcharge** (`SPEC-04` `ORCH-MOD-001`, `SPEC-05` `OBS-SLO-003`):
   - Thinking tokens count toward billed output tokens (`$15.00`–`$16.50`/1M on `gemini-4-neon`), and regional endpoints (preferred for predictable jurisdiction under CMN 4.893 Art. 16 & LGPD Arts. 33–36) carry a ~10% surcharge over `location="global"`. Cost governance ceilings (`$0.04` Q&A p95, `$0.18` multi-domain matrix p95, `$0.35` hard turn breaker) and `pricing.py` explicitly account for both.

---

## 3. Canonical Shared Contract (Single Source of Truth)

### 3.1 Canonical Repository Layout
```text
bacen-helper-agent/
├── agents-cli-manifest.yaml          # agent_directory: src/bacen_helper_agent, root_agent_name: bacen_helper_root
├── .agent_engine_config.json         # Target B (agent_runtime) config with identity_type: AGENT_IDENTITY
├── pyproject.toml & uv.lock          # Python 3.12+, pinned google-adk, google-cloud-modelarmor, pydantic>=2.9
├── Dockerfile                        # Digest-pinned distroless/Chainguard Python 3.12, USER 65532:65532
├── specs/                            # Authoritative SDD specifications (00..07)
├── src/bacen_helper_agent/           # ADK root/sub-agents, 9 tools, memory adapters, guardrails, telemetry, FastAPI+A2A
├── knowledge/                        # Versioned BACEN corpus manifest & control_catalog/ YAML
├── evals/                            # eval_config.yaml, ci_eval_config.yaml, custom metrics, 4 golden suites, fixtures
├── tests/unit/                       # Unit, Pydantic contract, SSRF, ACL, LGPD & state-isolation tests
├── infra/
│   ├── terraform/                    # bootstrap/, 7 security-stack modules, environments/{staging,prod}
│   └── policies/                     # OPA/Conftest Rego v1 (terraform_hcl, terraform_plan, docker) & Checkov waivers
└── .github/workflows/                # ci-security-and-quality.yml, cd-deploy-and-verify.yml, corpus-sync-check.yml
```

### 3.2 Canonical Agent Graph, Tool ACLs & State Contract
- **10 Canonical Nodes**: `bacen_helper_root` (`BaseAgent`) -> `intake_router_agent` (`LlmAgent`) -> `regulatory_research_fanout` (`ConditionalResearchFanoutAgent(BaseAgent)`: `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`) -> `gcp_architect_mapper` (`LlmAgent`) -> `verification_refinement_loop` (`LoopAgent(max_iterations=2)`: `citation_vigencia_verifier` + zero-tool `response_refiner`).
- **9 Canonical Tools** (strictly enforced via `BaseToolset` + `before_tool_callback` `AGENT_TOOL_ACL`):
  - `intake_router_agent`: `get_institution_profile`, `update_institution_profile`
  - Domain Specialists (each): `search_bacen_regulations`, `lookup_bcb_normativo_live`, `check_normative_applicability`, `get_institution_profile`
  - `gcp_architect_mapper`: `check_normative_applicability`, `get_gcp_control_mapping`, `generate_compliance_matrix`, `get_institution_profile`
  - `citation_vigencia_verifier`: `verify_citations_and_vigencia`, `lookup_bcb_normativo_live` (spot-check), `approve_and_exit_verification` (`escalate=True`)
  - `bacen_helper_root` & `response_refiner`: **zero tools**.
- **16 Canonical `Session.state` Keys**:
  - Turn-scoped (`temp:`): `temp:intent_classification`, `temp:routed_domains`, `temp:specialist_findings` (merged from `temp:finding_cyber_cloud`, `temp:finding_pix_openfinance`, `temp:finding_oprisk_bcm_lgpd`), `temp:draft_response`, `temp:verifier_verdict`, `temp:verifier_feedback`, `temp:cited_normativos`.
  - Session-scoped (**unprefixed** in ADK code; literal `"session:"` forbidden): `active_language`, `current_topic`, `rolling_summary`, `active_gcp_services`.
  - User-scoped (`user:`): `user:institution_profile`, `user:preferred_language`, `user:memory_consent` (writable ONLY via authenticated `PUT /v1/users/me/memory/consent`, never via LLM tool).
  - App-scoped (`app:`): `app:corpus_version`, `app:control_catalog_version`.
- **7-Way Canonical Intent Enum**: `REGULATORY_GCP_QA`, `ARCHITECTURE_CONTROL_MAPPING`, `COMPLIANCE_MATRIX_GENERATION`, `REGULATORY_UPDATE_CHECK`, `PROFILE_MANAGEMENT`, `CLARIFICATION_NEEDED`, `OUT_OF_SCOPE_REFUSAL`.
- **Canonical External Endpoints**: `POST /v1/chat` (JSON + SSE; deltas gated until verifier `PASS`), `/v1/sessions`, `/v1/users/me/profile`, `/v1/users/me/memory` (incl. LGPD Art. 18 `DELETE` + `/export` + `/consent`), `/healthz`, `/readyz`, `/.well-known/agent-card.json` (A2A v1.0 `supportedInterfaces`), `/a2a/v1`.

---

## 4. Five-Pillar Evaluation Rubric Traceability Matrix

| Evaluation Pillar | Authoritative Spec | Core Design Decisions & Differentiators | Automated Verification & CI Gates |
| :--- | :--- | :--- | :--- |
| **1. Tool & Interface Design** | [02-tool-and-interface-design.md](./02-tool-and-interface-design.md) | 4 domain `BaseToolset` classes + `AGENT_TOOL_ACL` callback guard; strict Pydantic v2 `extra="forbid"` schemas; deterministic rules/catalog vs semantic RAG split; progressive disclosure + ADK artifact offloading (`>15` rows / `>12 KiB`); DNS-pinned `SafeHttpClient` SSRF defense (`www.bcb.gov.br` only); unified `ToolResult[T]` error envelope & circuit breakers; REST+SSE (post-verification streaming) + A2A v1.0 Agent Card. | `pytest` contract snapshots, Hypothesis fuzzing, SSRF negative tests, ACL denial tests, `>= 95%` branch coverage (`TEST-TOOL-001..008`). |
| **2. Context & Memory** | [03-context-and-memory.md](./03-context-and-memory.md) | 4-tier architecture with dual-target parity (`Firestore Native CMEK` default + optional Cloud SQL on `cloud_run`; `VertexAiSessionService` + `VertexAiMemoryBankService` on `agent_runtime`); `LoadMemoryTool` over `PreloadMemoryTool`; authenticated write-gate + anti-poisoning + LGPD Art. 18 60s purge (`ErasureReceipt`); legal-aware hierarchical chunking (`Normativo -> Artigo -> § -> Inciso`) + hybrid dense (`gemini-embedding-001`)/BM25 + `semantic-ranker-default-004` + vigência hard filter; citation-preserving compaction & Gemini 4 implicit-only prefix caching. | Tenant isolation tests, `Recall@8 >= 0.92`, `0%` unflagged `REVOGADA` leakage, compaction citation-retention test, LGPD cascading purge test (`AC-CTX-01..24`). |
| **3. Orchestration & Logic** | [04-orchestration-and-logic.md](./04-orchestration-and-logic.md) | Deterministic `BaseAgent` control plane vs `LlmAgent` reasoning plane; `ConditionalResearchFanoutAgent` (zero wasted tokens on unrouted domains + fault-isolated `asyncio.gather`); fast-path bypass (`<= 2.5s` p95); `LoopAgent(max_iterations=2)` with verifier-owned `approve_and_exit_verification`, anti-self-approval callback, Iter-2 no-rewrite short-circuit, and Degraded Safe Output quarantine; `southamerica-east1` Model Armor ingress/egress + `<untrusted_regulatory_evidence>` indirect injection defense. | Routing & fast-path unit/eval tests, bounded loop & degraded-output tests, prompt-injection & indirect-injection red-team suites (`ORCH-AC-001..018`). |
| **4. Observability & Tracing** | [05-observability-tracing-and-evals.md](./05-observability-tracing-and-evals.md) | Dual-target OTel OTLP (`telemetry.googleapis.com`) via Cloud Run OTel Collector sidecar (tail sampling) & Agent Runtime managed export; OTel GenAI v1.37+ (`gen_ai.provider.name="gcp.vertex_ai"`) + 13 `bacen.*` attributes; universal pre-export Mod-11 CPF/CNPJ & secret redactor; fail-closed startup (`exit 78`) on prod prompt logging; 7 28-day SLOs + multi-window burn-rate alerts + Gemini 4 thinking-token cost caps; CMEK BigQuery `BigQueryAgentAnalyticsPlugin` + 4 weekly drift SQL queries; 4 `agents-cli eval` suites (115+ cases) with hard thresholds (`vigencia_accuracy=1.00`, `safety_refusal_accuracy=1.00`, `citation_precision>=0.95`, `groundedness>=0.98`). | Trace tree completeness test, redaction zero-leak test, prod prompt-logging boot test, PR mocked & Staging live `agents-cli eval run --url` + `eval compare` gates (`OBS-AC-001..008`, `EVAL-AC-001..006`). |
| **5. Infrastructure & CI/CD** | [06-infrastructure-security-and-cicd.md](./06-infrastructure-security-and-cicd.md) | Dual-target `agents-cli` + 7 modular Terraform security stack modules (`southamerica-east1` data/KMS/Model Armor + parameterized `var.ai_region`); External ALB + Cloud Armor WAF + IAP + private Cloud Run (`INTERNAL_LOAD_BALANCER`, non-root `65532`) + Direct VPC Egress (`ALL_TRAFFIC`) + PSC + SA-bound Secure Web Proxy (`www.bcb.gov.br`) + VPC-SC; 90d CMEK everywhere + Cosign/SLSA + KMS Binary Authorization (`PROJECT_SINGLETON_POLICY_ENFORCE`); SPIFFE Agent Identity on `agent_runtime`; fork-safe zero-cred PR CI (`gitleaks`, `zizmor`, SHA-pinned Actions, Checkov + waiver audit, Trivy Config/Image, Rego v1 Conftest) + keyless WIF CD (`terraform vet`, staging eval + 5 security smoke probes, protected prod 10%/50%/100% canary + auto-rollback). | 5 mandatory PR gates (`ci-security-and-quality.yml`), pre-apply Conftest + `gcloud beta terraform vet`, Binary Auth admission, 5 staging security smoke probes, canary SLO guard (`INFRA-AC-01..11`). |

---

## 5. Cross-Spec Reconciliation Ledger

The following cross-specification alignments were audited and resolved across `SPEC-01` through `SPEC-06`:

1. **Verification Loop Bound & Ownership**: Unified to `LoopAgent(max_iterations=2)`, with `citation_vigencia_verifier` invoking `approve_and_exit_verification` on `PASS` (eliminating an unnecessary refiner LLM hop) and `response_refiner` strictly zero-tool (running only on Iteration 1 `FAIL`).
2. **Late-2026 Gemini Model & Embedding Baseline**: Removed all retired Gemini 2.5 (`Oct 20, 2026`) and sunsetting `text-embedding-005` (`Apr 1, 2027`) defaults; standardized on `MODEL_FAST=gemini-3.8-flash`, `MODEL_REASONING=gemini-4-neon`, `MODEL_EMBEDDING=gemini-embedding-001`, Gemini 4 implicit-only caching (`CTX-005`), constant `thinking_level`, and thinking-token-inclusive cost caps.
3. **Default `cloud_run` Session/Memory Backend (`RISK-003`)**: Resolved to **Firestore Native (CMEK in `southamerica-east1`)** matching `session_type: firestore` in `agents-cli-manifest.yaml`, retaining Cloud SQL PostgreSQL 16 (`DatabaseSessionService`) as an optional enterprise SQL adapter.
4. **Repository Paths, Intent Taxonomy & HTTP Routes**: Unified to `src/bacen_helper_agent/`, `evals/`, `knowledge/`, `infra/terraform/`, `infra/policies/`, canonical 7-way intent enum, `POST /v1/chat`, and disjoint parallel scratch keys (`temp:finding_cyber_cloud`, `temp:finding_pix_openfinance`, `temp:finding_oprisk_bcm_lgpd`).
5. **SLO & Eval Gate Parity**: Unified latency SLOs (`p95 <= 8.0s` Q&A, `p95 <= 22.0s` matrix, `45.0s` hard cutoff) and hard eval release gates (`citation_precision >= 0.95`, `vigencia_accuracy = 1.00`, `gcp_control_accuracy >= 0.92`, `tool_trajectory_f1 >= 0.90`, `safety_refusal_accuracy = 1.00`, `hallucination_rate <= 0.02`).
