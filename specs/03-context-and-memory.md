# Specification 03: Context & Memory Architecture

- **Project**: `bacen-helper-agent`
- **Spec ID**: `SPEC-03`
- **Version**: `1.0.0`
- **Status**: Authoritative Implementation Specification
- **Evaluation Pillar**: Pillar 2 — Context & Memory
- **Runtime Baseline**: Python 3.12+, Google ADK (`google-adk`), `google/agents-cli`, Gemini 3.8 Flash / Gemini 4 Neon via Vertex AI (configurable per `SPEC-04`; Gemini 2.5 retired Oct 20, 2026)
- **Operating Mode**: Pure Advisory Q&A (BACEN resolutions to Google Cloud controls; zero customer IaC execution, zero live customer GCP credentials)
- **Language Policy**: English technical specification preserving official PT-BR regulatory terminology; bilingual PT-BR and EN runtime interaction
- **Cross-Spec Alignment**: Canonical Agent Graph (`bacen_helper_root`, `intake_router_agent`, `regulatory_research_fanout`, `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `gcp_architect_mapper`, `verification_refinement_loop`, `citation_vigencia_verifier`, `response_refiner`), Canonical Tools, and Dual-Target Deployment (`cloud_run` primary hardened target; `agent_runtime` managed target option).

## Conformance & Verified API Baseline

The keywords **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this specification are to be interpreted as described in RFC 2119.

### Verified Google ADK & Vertex AI API Baseline

Implementation MUST target the following verified interfaces:

| Capability | Verified API / Class | Module / Service | Notes |
| :--- | :--- | :--- | :--- |
| Session abstraction | `BaseSessionService` | `google.adk.sessions` | `create_session`, `get_session`, `list_sessions`, `delete_session`, `append_event` |
| Cloud Run sessions (default & SQL opt) | `FirestoreSessionService` (default CMEK) / `DatabaseSessionService(db_url=...)` | `google.adk.sessions` / custom Firestore adapter | Firestore Native CMEK default (`session_type: firestore`); optional Cloud SQL PostgreSQL 16 (`google-adk[db]`) |
| Agent Runtime sessions | `VertexAiSessionService(project=..., location=..., agent_engine_id=...)` | `google.adk.sessions` | Managed Vertex AI Agent Engine Sessions, requires `google-adk[gcp]` |
| State scope constants | `State.TEMP_PREFIX` (`"temp:"`), `State.USER_PREFIX` (`"user:"`), `State.APP_PREFIX` (`"app:"`) | `google.adk.sessions` | Unprefixed keys are session-scoped; `temp:` keys are stripped before persistence |
| Memory abstraction | `BaseMemoryService` | `google.adk.memory` | `add_session_to_memory`, `add_events_to_memory`, `search_memory` |
| Agent Runtime memory | `VertexAiMemoryBankService(project=..., location=..., agent_engine_id=...)` | `google.adk.memory` | Managed Vertex AI Memory Bank; bulk purge via `vertexai.Client().agent_engines.memories.purge()` |
| Memory retrieval tools | `LoadMemoryTool` vs `PreloadMemoryTool` | `google.adk.tools.load_memory_tool`, `google.adk.tools.preload_memory_tool` | On-demand retrieval (`LoadMemoryTool`) selected over unconditional preload |
| Conversation compaction | `App(..., events_compaction_config=EventsCompactionConfig(...))`, `LlmEventSummarizer` | `google.adk.apps.app`, `google.adk.apps.llm_event_summarizer` | Supports `compaction_interval`, `overlap_size`, `token_threshold`, `event_retention_size`, `summarizer` |
| Static context caching | Implicit prefix caching (`gemini-4-*` & `gemini-3.8-flash`) + optional `ContextCacheConfig` (`gemini-3.8-flash` only) | `google.adk.agents.context_cache_config` | Gemini 4 supports **implicit-only** caching (`>= 4,096` tokens, 95% read discount); MUST NOT apply explicit `ContextCacheConfig` to Gemini 4 agents |
| Hybrid retrieval, embeddings & rerank | `gemini-embedding-001` (>= May 20, 2028) + `discoveryengine_v1.SearchServiceClient` (`HybridSearchSpec`), `RankServiceClient` / `vertexai.rag.RagRetrievalConfig` | `google.cloud.discoveryengine_v1`, `vertexai.rag` | Dense (`gemini-embedding-001`; avoids Apr 1, 2027 `text-embedding-005` retirement) + sparse/BM25 fusion + `semantic-ranker-default-004` |

---

## 1. 4-Tier Context & Memory Architecture

The system partitions runtime context and durable state into four distinct tiers with strict trust boundaries, retention lifecycles, and dual-target storage adapters. No tier MAY bypass tenant isolation or inject untrusted user or web text directly into durable state or cached system prefixes.

```mermaid
flowchart TD
    UserReq["Authenticated User Turn (OIDC / IAP Identity)"] --> Gateway["API Gateway / Runner Adapter (Derives tenant_id:user_hash)"]

    subgraph AgentGraph["Canonical ADK Agent Graph"]
        Root["bacen_helper_root"] --> Router["intake_router_agent"]
        Router --> Fanout["regulatory_research_fanout (Parallel)"]
        Fanout --> S1["cyber_cloud_specialist"]
        Fanout --> S2["pix_openfinance_specialist"]
        Fanout --> S3["oprisk_bcm_lgpd_specialist"]
        S1 --> Mapper["gcp_architect_mapper"]
        S2 --> Mapper
        S3 --> Mapper
        Mapper --> VerLoop["verification_refinement_loop"]
        VerLoop --> Verifier["citation_vigencia_verifier"]
        Verifier --> Refiner["response_refiner"]
        Refiner --> Verifier
    end

    Gateway --> Root

    subgraph T1["Tier 1: Working Context & ADK State"]
        TempState["temp:* Invocation Scratchpad (In-Memory Only)"]
        SessState["Unprefixed Session State (active_language, rolling_summary)"]
        UserAppState["user:* & app:* Projected State"]
        CtxCache["Vertex AI Context Cache (Static Rubrics & Catalog Index)"]
    end

    subgraph T2["Tier 2: Short-Term Session Persistence (BaseSessionService)"]
        CR_Sess["cloud_run: DatabaseSessionService (Cloud SQL PostgreSQL + CMEK) or FirestoreSessionService"]
        AR_Sess["agent_runtime: VertexAiSessionService (Agent Engine Sessions)"]
    end

    subgraph T3["Tier 3: Long-Term Profile & Episodic Memory (Consent-Gated)"]
        WriteGate["Memory Write-Gate (Consent + Schema + Anti-Poisoning + Zero-PII)"]
        CR_Mem["cloud_run: Firestore Native Profile + Firestore Vector Memory (CMEK)"]
        AR_Mem["agent_runtime: VertexAiMemoryBankService (Agent Engine Memory Bank)"]
        WriteGate --> CR_Mem
        WriteGate --> AR_Mem
    end

    subgraph T4["Tier 4: Grounded Regulatory Knowledge Layer (Read-Only Runtime)"]
        HybridRAG["Hybrid Search Index (Vertex AI Search / RAG Engine + semantic-ranker-default-004)"]
        Catalog["Versioned Control Catalog (knowledge/control_catalog YAML)"]
        LiveBCB["Live BCB Normativos API Lookup (Vigencia & Amendments)"]
    end

    AgentGraph <--> T1
    SessState <--> T2
    UserAppState <--> T2
    Router --> WriteGate
    Router <--> T3
    Fanout --> HybridRAG
    Fanout --> LiveBCB
    Mapper --> Catalog
    Verifier --> LiveBCB
    Verifier --> HybridRAG
```

### Dual-Target Tier Mapping Matrix

| Tier | Scope & Role | `cloud_run` Target (Primary Hardened) | `agent_runtime` Target (Managed Option) | Encryption & Residency | Tenancy Boundary | Default Retention / TTL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1: Working Context** | Active turn scratchpad, prompt assembly, static cache | In-process ADK `Session.state` + Vertex AI Context Cache | Managed ADK runtime `Session.state` + Vertex AI Context Cache | RAM-only (`temp:*`); static non-tenant prefix cached on Vertex AI | Per-invocation isolation; zero tenant data in shared prefix cache | `temp:*`: single turn; Explicit cache TTL: 30 min |
| **Tier 2: Short-Term Session** | Multi-turn events, unprefixed session state, `user:*`/`app:*` state | `DatabaseSessionService` (Cloud SQL PostgreSQL 16, private IP) or `FirestoreSessionService` | `VertexAiSessionService` (Vertex AI Agent Engine) | `cloud_run`: Cloud KMS CMEK in `southamerica-east1`. `agent_runtime`: Google-managed encryption at rest | Composite `user_id = "{tenant_id}:{subject_hash}"` + `app_name` | Idle expiry: 24h; Hard delete TTL: 30d |
| **Tier 3: Long-Term Memory** | Institutional profile + consent-gated episodic memory | Firestore Native `ProfileRepository` + `FirestoreVectorMemoryService` (`BaseMemoryService`) | `VertexAiMemoryBankService` (`BaseMemoryService`) + profile state/record sync | `cloud_run`: Cloud KMS CMEK in `southamerica-east1`. `agent_runtime`: Google-managed; strict zero-PII profile contract | Mandatory `tenant_id` partition key + `scope.user_id` filter | 365d inactivity purge or immediate LGPD `DELETE` |
| **Tier 4: Regulatory Knowledge** | Authoritative BACEN texts, GCP control mappings, live vigência | Vertex AI Search / RAG Engine + packaged immutable `knowledge/control_catalog/` + BCB live API | Identical Vertex AI Search / RAG Engine + packaged immutable `knowledge/control_catalog/` + BCB live API | Public regulatory corpus (no tenant data); GCS staging bucket CMEK-encrypted | Global shared read-only corpus (`app:corpus_version`) | Versioned immutable snapshots; daily drift check |

> [!IMPORTANT]
> **CMEK Governance Constraint Across Deployment Targets**: Regulated Brazilian financial institutions subject to Resolução CMN nº 4.893/2021 and Resolução BCB nº 85/2021 frequently require Customer-Managed Encryption Keys (CMEK) and São Paulo (`southamerica-east1`) data residency. Because managed Vertex AI Agent Engine session and Memory Bank stores rely on Google-managed encryption by default, the `cloud_run` target with Cloud SQL PostgreSQL or Firestore Native (CMEK-enabled in `southamerica-east1`) is the primary hardened target. Deployments selecting `agent_runtime` MUST enforce the zero-PII contract (Section 4.2) and document Google-managed key acceptance in tenant risk records.

---

## 2. Tier 1: Working Context & ADK State Contract (`MEM-STATE-*`)

### 2.1 ADK State Scoping Rules (`MEM-STATE-001` – `MEM-STATE-002`)

- **MEM-STATE-001 (Prefix Semantics)**: All state reads and writes MUST conform to Google ADK `google.adk.sessions.State` prefix semantics:
  - `temp:` (`State.TEMP_PREFIX`): Invocation-scoped working memory. Exists across agent handoffs and tool calls within a single `Runner.run_async` invocation. Both `DatabaseSessionService` and `VertexAiSessionService` MUST strip `temp:` keys from `event.actions.state_delta` prior to persistence.
  - **Unprefixed keys** (conceptually referenced as `session:*` in architectural prose, written without any prefix in code, e.g., `state["active_language"]`): Session-scoped persistent state bound to `(app_name, user_id, session_id)`. Persists across turns in the same conversation and expires with the session.
  - `user:` (`State.USER_PREFIX`): User-scoped persistent state shared across all sessions for `(app_name, user_id)`.
  - `app:` (`State.APP_PREFIX`): Application-scoped read-mostly global metadata shared across all users and sessions of `app_name`.
- **MEM-STATE-002 (Prohibition of Literal `session:` Prefix & `secret:` Abuse)**:
  - Developers MUST NOT write literal `"session:"` prefixes onto session-scoped keys (e.g., `state["session:active_language"]` is invalid). ADK does not define a `SESSION_PREFIX`; adding `"session:"` breaks canonical prompt template interpolation (`{active_language}`) and creates divergent keys.
  - Developers MUST NOT store customer GCP credentials, API keys, or OAuth tokens in `Session.state` (including `State.SECRET_PREFIX` / `"secret:"`), because `bacen-helper-agent` operates exclusively in Pure Advisory Q&A mode.

### 2.2 Canonical `Session.state` Key Contract (`MEM-STATE-003`)

Every state key used across the canonical agent graph MUST conform to the following contract. Undeclared keys MUST NOT be written to persistent state.

| Canonical State Key | ADK Scope | Data Type / Schema | Writer(s) | Reader(s) | Max Serialized Size | Lifecycle & TTL |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `temp:intent_classification` | `temp` (invocation) | JSON object (`IntentClassification`) | `intake_router_agent` | `regulatory_research_fanout` specialists, `gcp_architect_mapper`, `citation_vigencia_verifier` | 4 KB | Single turn; stripped pre-commit |
| `temp:routed_domains` | `temp` (invocation) | `list[DomainEnum]` (1..5 items) | `intake_router_agent` | `regulatory_research_fanout` dispatch gate, specialists | 512 B | Single turn; stripped pre-commit |
| `temp:specialist_findings` | `temp` (invocation) | JSON object keyed by domain (`SpecialistFindingsMap`) | Deterministic reducer callback merging parallel specialist outputs (`cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`) | `gcp_architect_mapper`, `citation_vigencia_verifier` | 64 KB | Single turn; stripped pre-commit |
| `temp:draft_response` | `temp` (invocation) | UTF-8 Markdown string (structured advisory draft) | `gcp_architect_mapper`, `response_refiner` | `citation_vigencia_verifier`, `response_refiner`, root output emitter | 32 KB | Single turn; overwritten per refinement iteration (max 2) |
| `temp:verifier_verdict` | `temp` (invocation) | JSON object (`VerifierVerdict`: `PASS` \| `REVISE` \| `BLOCK`) | `citation_vigencia_verifier`, `approve_and_exit_verification` | `verification_refinement_loop` exit check, `response_refiner` | 4 KB | Single turn; updated per verification pass |
| `temp:verifier_feedback` | `temp` (invocation) | JSON array of `VerificationIssue` objects | `citation_vigencia_verifier` | `response_refiner` | 16 KB | Single turn; cleared on `PASS` |
| `temp:cited_normativos` | `temp` (invocation) | JSON array of `CitedNormativoRef` objects | Specialists (merged), `gcp_architect_mapper`, `verify_citations_and_vigencia` | `citation_vigencia_verifier`, `response_refiner`, compaction hook | 16 KB | Single turn; verified citations promoted to `rolling_summary` |
| `active_language` | Session (unprefixed) | Enum string: `"pt-BR"` \| `"en-US"` | `intake_router_agent` (turn-level detection, fallback `user:preferred_language`) | All agents | 16 B | Session lifetime (24h idle / 30d hard) |
| `current_topic` | Session (unprefixed) | JSON object `{topic_slug, primary_domain, active_norm_ids[], updated_turn}` | `intake_router_agent`, `gcp_architect_mapper` | `intake_router_agent`, specialists, `response_refiner` | 2 KB | Session lifetime; updated every turn |
| `rolling_summary` | Session (unprefixed) | JSON object (`RollingSummary` schema, Section 6.2) | Compaction callback / `LlmEventSummarizer` post-turn hook | `intake_router_agent`, `gcp_architect_mapper`, `response_refiner` | 12 KB | Session lifetime; monotonically updated on compaction |
| `active_gcp_services` | Session (unprefixed) | `list[str]` (deduplicated canonical GCP service IDs, max 30) | `gcp_architect_mapper` | `intake_router_agent`, `gcp_architect_mapper`, `generate_compliance_matrix` | 2 KB | Session lifetime; bounded LRU list |
| `user:institution_profile` | `user` (cross-session) | JSON object (`InstitutionProfile`, Section 4.1) | `update_institution_profile` tool, session-hydration `before_agent_callback` | `intake_router_agent`, `check_normative_applicability`, specialists, `gcp_architect_mapper` | 4 KB | Cross-session; synced with Tier 3 store; deleted on LGPD erasure |
| `user:preferred_language` | `user` (cross-session) | Enum string: `"pt-BR"` \| `"en-US"` | `update_institution_profile`, explicit user preference handler | `intake_router_agent` | 16 B | Cross-session; deleted on LGPD erasure |
| `user:memory_consent` | `user` (cross-session) | JSON object `{granted: bool, consent_version: str, updated_at: str}` | Consent API / explicit user confirmation handler | Memory write-gate, `LoadMemoryTool` gate, `update_institution_profile` | 256 B | Cross-session; defaults to `granted=false` until explicitly accepted |
| `app:corpus_version` | `app` (global) | SemVer string (e.g., `"2026.12.2"`) | Startup bootstrap / corpus release job | `search_bacen_regulations`, `citation_vigencia_verifier`, telemetry, cache key builder | 64 B | Global until next corpus release |
| `app:control_catalog_version` | `app` (global) | SemVer string (e.g., `"1.4.0"`) | Startup bootstrap / catalog release job | `get_gcp_control_mapping`, `generate_compliance_matrix`, cache key builder | 64 B | Global until next catalog release |

### 2.3 Canonical Working-Context Schemas (`MEM-STATE-004`)

Structured `temp:*` keys MUST validate against the following schemas before handoff:

```json
{
  "temp:intent_classification": {
    "intent_type": "REGULATORY_GCP_QA | ARCHITECTURE_CONTROL_MAPPING | COMPLIANCE_MATRIX_GENERATION | REGULATORY_UPDATE_CHECK | PROFILE_MANAGEMENT | CLARIFICATION_NEEDED | OUT_OF_SCOPE_REFUSAL",
    "detected_language": "pt-BR",
    "include_revoked_history": false,
    "entity_override": {
      "institution_category": "IP",
      "prudential_segment": "S4",
      "is_hypothetical": true
    },
    "explicit_norm_mentions": ["CMN 4.893/2021", "BCB 85/2021"],
    "requires_gcp_mapping": true
  },
  "temp:cited_normativos": [
    {
      "norm_id": "RES-CMN-4893-2021",
      "article_ref": "Art. 15, caput",
      "vigencia_status": "VIGENTE",
      "chunk_id": "RES-CMN-4893-2021#art-15-caput",
      "live_verified": true,
      "live_verified_at": "2026-12-29T12:00:00Z",
      "source_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893"
    }
  ],
  "temp:verifier_verdict": {
    "status": "PASS | REVISE | BLOCK",
    "iteration": 1,
    "unverified_citation_count": 0,
    "revoked_without_disclaimer_count": 0,
    "out_of_scope_iac_detected": false
  }
}
```

### 2.4 Parallel Fan-Out State Safety & Payload Caps (`MEM-STATE-005` – `MEM-STATE-007`)

- **MEM-STATE-005 (Disjoint Write Pattern for `regulatory_research_fanout`)**: Because `cyber_cloud_specialist`, `pix_openfinance_specialist`, and `oprisk_bcm_lgpd_specialist` execute concurrently inside `regulatory_research_fanout`, they MUST NOT write directly to the shared top-level `temp:specialist_findings` key in parallel (which causes last-writer-wins race loss). Each specialist MUST write to an isolated invocation sub-key (`temp:finding_cyber_cloud`, `temp:finding_pix_openfinance`, `temp:finding_oprisk_bcm_lgpd`), and a deterministic post-fanout `after_agent_callback` on `regulatory_research_fanout` MUST assemble them into the canonical `temp:specialist_findings` map and deduplicate `temp:cited_normativos` before `gcp_architect_mapper` runs.
- **MEM-STATE-006 (Mutation Through ADK Delta Mechanism)**: All runtime state updates MUST flow through `CallbackContext.state`, `ToolContext.state`, or `EventActions.state_delta`. Agents and tools MUST NOT mutate backing SQL/Firestore session rows directly mid-invocation.
- **MEM-STATE-007 (State Size Guardrails)**:
  - Total persisted `Session.state` (unprefixed + `user:*` + `app:*`) MUST NOT exceed **64 KB** per session.
  - Total in-memory `temp:*` state MUST NOT exceed **128 KB** per invocation.
  - `after_tool_callback` MUST reject or deterministically trim raw retrieval snippets exceeding per-chunk limits (800 tokens) before writing to `temp:*` state.

---

## 3. Tier 2: Short-Term Session Persistence (`MEM-SESS-*`)

### 3.1 Dual-Target Storage Adapter Factory (`MEM-SESS-001`)

The runtime MUST instantiate Tier 2 session storage exclusively through a typed factory returning `google.adk.sessions.BaseSessionService`. Business logic and agent definitions MUST NOT import target-specific session classes directly.

```python
from enum import StrEnum
from google.adk.sessions import (
    BaseSessionService,
    DatabaseSessionService,
    InMemorySessionService,
    VertexAiSessionService,
)


class DeploymentTarget(StrEnum):
    CLOUD_RUN = "cloud_run"
    AGENT_RUNTIME = "agent_runtime"


class CloudRunSessionBackend(StrEnum):
    CLOUD_SQL = "cloud_sql"
    FIRESTORE = "firestore"


def build_session_service(settings: RuntimeSettings) -> BaseSessionService:
    if settings.env == "unit_test":
        return InMemorySessionService()

    if settings.deployment_target == DeploymentTarget.AGENT_RUNTIME:
        return VertexAiSessionService(
            project=settings.gcp_project_id,
            location=settings.vertex_location,
            agent_engine_id=settings.agent_engine_id,
        )

    if settings.cloud_run_session_backend == CloudRunSessionBackend.CLOUD_SQL:
        # Cloud SQL for PostgreSQL 16 (private IP, IAM auth or Secret Manager URL, CMEK disk)
        return DatabaseSessionService(
            db_url=settings.cloud_sql_async_url,  # postgresql+asyncpg://...
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_pre_ping=True,
        )

    if settings.cloud_run_session_backend == CloudRunSessionBackend.FIRESTORE:
        return FirestoreSessionService(
            project=settings.gcp_project_id,
            database=settings.firestore_database_id,
            ttl_days=settings.session_hard_ttl_days,
        )

    raise ValueError(f"Unsupported session configuration: {settings.deployment_target}")
```

**Cloud Run Backend Selection Guidance**:
- **Primary Default (`cloud_sql`)**: Uses official ADK `DatabaseSessionService` over Cloud SQL for PostgreSQL 16 (`postgresql+asyncpg`), providing native schema parity with ADK upgrades, transactional `user:`/`app:` state separation, row-level locking, and CMEK encryption in `southamerica-east1`.
- **Serverless Alternative (`firestore`)**: `FirestoreSessionService(BaseSessionService)` implements `create_session`, `get_session`, `list_sessions`, `delete_session`, and `append_event` over Firestore Native (`tenants/{tenant_id}/apps/{app_name}/users/{subject_hash}/sessions/{session_id}` + `events` subcollection) with identical `State.TEMP_PREFIX` stripping and native document TTL policies.

### 3.2 Composite Tenant/User Keying (`MEM-SESS-002`)

To guarantee zero cross-tenant data leakage across both `DatabaseSessionService` and `VertexAiSessionService`:

1. The HTTP/gRPC edge layer MUST authenticate callers via OIDC/JWT or Cloud IAP and extract verified `tenant_id` and `sub` claims. Client-supplied `user_id` or `tenant_id` headers/body fields MUST be ignored.
2. The gateway MUST derive a deterministic, non-reversible composite ADK `user_id`:
   ```text
   composite_user_id = f"{tenant_id}:{hmac_sha256(key=kms_derived_salt, msg=sub)[:32]}"
   ```
3. Every ADK `Runner` invocation (`get_session`, `create_session`, `run_async`) MUST bind `user_id=composite_user_id`.
4. Session lookups MUST assert `session.user_id == composite_user_id` and `session.app_name == APP_NAME`. Any mismatch MUST fail closed with `404 Not Found` (preventing session ID enumeration across tenants).

### 3.3 Session TTL, Idle Expiry & Purge Mechanics (`MEM-SESS-003`)

| Policy Parameter | Default Value | Configurable Bounds | Enforcement Mechanism |
| :--- | :--- | :--- | :--- |
| Idle conversation expiry | **24 hours** since `last_update_time` | 1 hour – 72 hours | Edge gateway checks `now - session.last_update_time > idle_ttl`; if expired, opens a new `session_id` while retaining Tier 3 `user:*` state and `InstitutionProfile` |
| Hard session retention TTL | **30 days** from creation/last update | 7 days – 90 days | `cloud_sql`: nightly Cloud Run Job executing transactional batch delete on `sessions` + `events` where `update_time < NOW() - interval`. `firestore`: native Firestore TTL policy on `expire_at` field. `agent_runtime`: nightly Cloud Run Job calling `list_sessions` + `delete_session` for expired sessions |
| Maximum events per session | **200 events** (raw event ceiling) | 50 – 500 events | Soft warning at 160 events; auto-rollover to fresh session seeded with `rolling_summary` at 200 events |

### 3.4 Concurrency Control & Single-Writer Guarantees (`MEM-SESS-004`)

Concurrent user requests targeting the same `session_id` MUST NOT corrupt event ordering or state deltas:

- **In-Flight Single-Writer Guard**: Before invoking `Runner.run_async`, the Cloud Run API layer MUST acquire a short-lived lease per `(composite_user_id, session_id)` (PostgreSQL advisory lock `pg_try_advisory_xact_lock` / Firestore lease doc with 90s expiry). If a turn is already active for that `session_id`, the API MUST return `409 Conflict` with `Retry-After: 2`.
- **Optimistic Concurrency Control (OCC)**:
  - `cloud_sql`: `append_event` executes inside a serializable/repeatable-read transaction verifying `sessions.update_time == expected_update_time` (or monotonic `version` column). Stale writes abort and retry once after reloading state.
  - `firestore`: `append_event` executes inside `@firestore.async_transactional` verifying `session_doc.version == expected_version` before writing the event document and updating `state` + `version + 1`.
  - `agent_runtime`: Managed Agent Engine enforces server-side session sequencing; the API adapter still enforces single-in-flight request gating per `session_id` to prevent overlapping parallel LLM turns.

### 3.5 Encryption & Network Isolation (`MEM-SESS-005`)

- **Cloud Run (`cloud_run`)**: Cloud SQL PostgreSQL and Firestore databases MUST be provisioned in `southamerica-east1` (or tenant-approved region), encrypted at rest with Cloud KMS CMEK (90-day automated key rotation), and accessed strictly over Private Service Connect / Direct VPC Egress (zero public DB IP) using TLS 1.3.
- **Agent Runtime (`agent_runtime`)**: All traffic to `VertexAiSessionService` MUST traverse Private Google Access / VPC Service Controls perimeter. Session event logging MUST redact any accidentally pasted customer identifiers (CPF, account numbers, credentials) via a pre-persistence DLP/regex scrubber before `append_event` commits.

---

## 4. Tier 3: Long-Term Organization & User Profile Memory (`MEM-LONG-*`)

Tier 3 separates **deterministic institutional profile state** (`InstitutionProfile`, queried via `get_institution_profile` and mutated via `update_institution_profile`) from **semantic episodic memory** (cross-session advisory topics and architectural preferences stored via `BaseMemoryService`).

### 4.1 `InstitutionProfile` Schema (`MEM-LONG-001`)

`InstitutionProfile` captures regulatory classification and GCP architectural context needed to tailor BACEN applicability (e.g., S1–S5 proportionality, Pix direct vs indirect rules, Open Finance role obligations).

#### Pydantic v2 Contract

```python
from datetime import datetime
from enum import StrEnum
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator


class InstitutionCategory(StrEnum):
    IF_BANCO_MULTIPLO = "IF_BANCO_MULTIPLO"
    IF_BANCO_COMERCIAL = "IF_BANCO_COMERCIAL"
    IF_BANCO_INVESTIMENTO = "IF_BANCO_INVESTIMENTO"
    IP = "IP"                      # Instituição de Pagamento
    SCD = "SCD"                    # Sociedade de Crédito Direto
    SEP = "SEP"                    # Sociedade de Empréstimo entre Pessoas
    COOPERATIVA = "COOPERATIVA"    # Cooperativa de Crédito
    FINTECH_BAAS = "FINTECH_BAAS"  # Fintech / Banking-as-a-Service partner
    OUTRA_REGULADA = "OUTRA_REGULADA"


class PrudentialSegment(StrEnum):
    S1 = "S1"
    S2 = "S2"
    S3 = "S3"
    S4 = "S4"
    S5 = "S5"
    NAO_APLICAVEL = "NAO_APLICAVEL"


class PixParticipantRole(StrEnum):
    PARTICIPANTE_DIRETO = "PARTICIPANTE_DIRETO"
    PARTICIPANTE_INDIRETO = "PARTICIPANTE_INDIRETO"
    PROVEDOR_SERVICO_TI_PSTI = "PROVEDOR_SERVICO_TI_PSTI"
    NAO_PARTICIPANTE = "NAO_PARTICIPANTE"


class OpenFinanceRole(StrEnum):
    TRANSMISSORA_DADOS = "TRANSMISSORA_DADOS"
    RECEPTORA_DADOS = "RECEPTORA_DADOS"
    DETENTORA_CONTA = "DETENTORA_CONTA"
    ITP = "ITP"                    # Iniciador de Transação de Pagamento
    MULTIPLO = "MULTIPLO"
    NAO_PARTICIPANTE = "NAO_PARTICIPANTE"


class CoreGcpWorkloadType(StrEnum):
    CORE_BANKING = "CORE_BANKING"
    PIX_ENGINE = "PIX_ENGINE"
    OPEN_FINANCE_API = "OPEN_FINANCE_API"
    PAYMENTS_PROCESSING = "PAYMENTS_PROCESSING"
    DATA_ANALYTICS_LAKE = "DATA_ANALYTICS_LAKE"
    FRAUD_DETECTION_ML = "FRAUD_DETECTION_ML"
    GENAI_ADVISORY = "GENAI_ADVISORY"
    CORPORATE_BACKOFFICE = "CORPORATE_BACKOFFICE"


ALLOWED_GCP_REGIONS: frozenset[str] = frozenset({
    "southamerica-east1",
    "southamerica-west1",
    "us-central1",
    "us-east1",
    "us-east4",
    "europe-west1",
    "europe-west4",
})


class InstitutionProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    schema_version: Literal["1.0"] = "1.0"
    tenant_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    institution_category: InstitutionCategory
    prudential_segment: PrudentialSegment = PrudentialSegment.NAO_APLICAVEL
    pix_participant_role: PixParticipantRole = PixParticipantRole.NAO_PARTICIPANTE
    open_finance_role: OpenFinanceRole = OpenFinanceRole.NAO_PARTICIPANTE
    target_gcp_regions: list[str] = Field(
        default_factory=lambda: ["southamerica-east1"],
        min_length=1,
        max_length=5,
    )
    core_gcp_workloads: list[CoreGcpWorkloadType] = Field(default_factory=list, max_length=8)
    compliance_maturity_notes: str = Field(default="", max_length=500)
    preferred_language: Literal["pt-BR", "en-US"] = "pt-BR"
    revision: int = Field(default=1, ge=1)
    updated_at: datetime

    @field_validator("target_gcp_regions")
    @classmethod
    def validate_regions(cls, regions: list[str]) -> list[str]:
        invalid = [r for r in regions if r not in ALLOWED_GCP_REGIONS]
        if invalid:
            raise ValueError(f"Unsupported GCP regions: {invalid}")
        return list(dict.fromkeys(regions))
```

#### Canonical JSON Schema (`InstitutionProfile`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://bacen-helper-agent.local/schemas/institution-profile.v1.json",
  "title": "InstitutionProfile",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema_version",
    "tenant_id",
    "institution_category",
    "prudential_segment",
    "pix_participant_role",
    "open_finance_role",
    "target_gcp_regions",
    "core_gcp_workloads",
    "preferred_language",
    "revision",
    "updated_at"
  ],
  "properties": {
    "schema_version": { "const": "1.0" },
    "tenant_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{3,64}$" },
    "institution_category": {
      "type": "string",
      "enum": [
        "IF_BANCO_MULTIPLO", "IF_BANCO_COMERCIAL", "IF_BANCO_INVESTIMENTO",
        "IP", "SCD", "SEP", "COOPERATIVA", "FINTECH_BAAS", "OUTRA_REGULADA"
      ]
    },
    "prudential_segment": {
      "type": "string",
      "enum": ["S1", "S2", "S3", "S4", "S5", "NAO_APLICAVEL"]
    },
    "pix_participant_role": {
      "type": "string",
      "enum": ["PARTICIPANTE_DIRETO", "PARTICIPANTE_INDIRETO", "PROVEDOR_SERVICO_TI_PSTI", "NAO_PARTICIPANTE"]
    },
    "open_finance_role": {
      "type": "string",
      "enum": ["TRANSMISSORA_DADOS", "RECEPTORA_DADOS", "DETENTORA_CONTA", "ITP", "MULTIPLO", "NAO_PARTICIPANTE"]
    },
    "target_gcp_regions": {
      "type": "array",
      "minItems": 1,
      "maxItems": 5,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "enum": [
          "southamerica-east1", "southamerica-west1",
          "us-central1", "us-east1", "us-east4",
          "europe-west1", "europe-west4"
        ]
      }
    },
    "core_gcp_workloads": {
      "type": "array",
      "maxItems": 8,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "enum": [
          "CORE_BANKING", "PIX_ENGINE", "OPEN_FINANCE_API", "PAYMENTS_PROCESSING",
          "DATA_ANALYTICS_LAKE", "FRAUD_DETECTION_ML", "GENAI_ADVISORY", "CORPORATE_BACKOFFICE"
        ]
      }
    },
    "compliance_maturity_notes": { "type": "string", "maxLength": 500 },
    "preferred_language": { "type": "string", "enum": ["pt-BR", "en-US"] },
    "revision": { "type": "integer", "minimum": 1 },
    "updated_at": { "type": "string", "format": "date-time" }
  }
}
```

### 4.2 Zero-PII & Zero-Credentials Contract (`MEM-LONG-002`)

Tier 3 storage (both `InstitutionProfile` and semantic episodic memory) MUST NOT contain:
- Natural-person PII (CPF, RG, personal full names, personal emails, phone numbers, residential addresses).
- Financial account identifiers (bank agency/account numbers, Pix keys, card PANs, IBANs, ISPB transaction payloads).
- Infrastructure secrets or customer live identifiers (GCP service account JSON keys, OAuth tokens, private keys, customer GCP project IDs or VPC CIDR blocks).

All writes to `compliance_maturity_notes` and all session event extractions sent to `BaseMemoryService` MUST pass through a deterministic PII/secret scrubber (regex patterns for CPF `\d{3}\.?\d{3}\.?\d{3}-?\d{2}`, email, phone, PEM headers, Google API keys `AIza...`, service account JSON fragments, and optional Cloud Sensitive Data Protection inspection). Any match in `update_institution_profile` MUST reject the write with a structured validation error (`ERR_FORBIDDEN_PII_OR_SECRET`) rather than silently persisting sensitive strings.

### 4.3 Dual-Target Memory Backends & Retrieval Binding (`MEM-LONG-003` – `MEM-LONG-004`)

- **MEM-LONG-003 (Dual-Target Memory Factory)**:
  - **Structured Profile Store (`ProfileRepository` Protocol)**:
    - `cloud_run`: Firestore Native document `tenants/{tenant_id}/users/{subject_hash}/profile/current` (CMEK-encrypted in `southamerica-east1`) or Cloud SQL table `institution_profiles` with `(tenant_id, subject_hash)` primary key and `revision` OCC check.
    - `agent_runtime`: Persisted in `user:institution_profile` via `VertexAiSessionService` user-scoped state AND optionally backed by Firestore when cross-channel API CRUD (`GET/PATCH /v1/users/me/profile`) is enabled.
  - **Semantic Episodic Memory (`BaseMemoryService`)**:
    - `agent_runtime`: `VertexAiMemoryBankService(project=..., location=..., agent_engine_id=...)`. Ingestion runs only via a consent-gated post-turn callback calling `add_events_to_memory` / `add_session_to_memory` with scrubbed, non-PII advisory events scoped to `composite_user_id`.
    - `cloud_run`: `FirestoreVectorMemoryService(BaseMemoryService)` backed by Firestore Native Vector Search (`tenants/{tenant_id}/users/{subject_hash}/memories/{memory_id}`) storing a sanitized summary fact, `embedding` (`gemini-embedding-001`, 768-dim Matryoshka cosine index; avoids `text-embedding-005` April 1, 2027 retirement), `source_session_id`, `created_at`, and `expire_at` (365-day TTL). Implements `add_session_to_memory`, `add_events_to_memory`, `search_memory` (pre-filtered by `tenant_id` and `subject_hash`), and `purge_user_memories`.

- **MEM-LONG-004 (Retrieval Tool Selection — Why `LoadMemoryTool` over `PreloadMemoryTool`)**:
  - Structured `InstitutionProfile` MUST be hydrated deterministically into `user:institution_profile` by a `before_agent_callback` on `bacen_helper_root` (and refreshable via `get_institution_profile`). This guarantees institutional attributes (e.g., `IP`, `S4`, `PARTICIPANTE_DIRETO`) are always available without wasting an LLM tool round-trip.
  - Unstructured episodic memory MUST use **`LoadMemoryTool`** (on-demand) bound to `intake_router_agent` and `gcp_architect_mapper`, gated on `user:memory_consent.granted == true`.
  - **`PreloadMemoryTool` MUST NOT be enabled globally**, because unconditional per-turn injection of variable historical memory snippets into the system prompt invalidates Vertex AI Context Caching prefixes (Section 6.3) and risks pulling stale regulatory interpretations from prior months into fresh vigência lookups.

### 4.4 Memory Write-Gate, Conflict Resolution & Anti-Poisoning Policy (`MEM-LONG-005`)

```mermaid
flowchart TD
    Candidate["Candidate Profile or Episodic Memory Write"] --> GateConsent{"user:memory_consent.granted == true?"}
    GateConsent -- "No" --> EphemeralOnly["Reject Persistent Write (Apply temp: Override for Current Turn Only)"]
    GateConsent -- "Yes" --> GateProvenance{"Source Provenance == Authenticated User Turn?"}
    GateProvenance -- "No (RAG / Web / Tool Output)" --> RejectPoison["Block Write + Log Security Event (Anti-Poisoning)"]
    GateProvenance -- "Yes" --> GateConfirm{"Explicit User Confirmation or Direct API PATCH?"}
    GateConfirm -- "No (Inferred Indirectly)" --> AskConfirm["Use temp: Override + Prompt User to Confirm Profile Update"]
    GateConfirm -- "Yes" --> GateSanitize["Validate Pydantic Schema + Zero-PII Scrubber + Injection Pattern Filter"]
    GateSanitize -- "Fail" --> RejectInvalid["Return Structured Validation Error (No Mutation)"]
    GateSanitize -- "Pass" --> GateConflict{"Revision Matches Stored Profile (OCC)?"}
    GateConflict -- "Conflict" --> Reconcile["Reload Latest Revision & Re-Verify Diff"]
    GateConflict -- "Match" --> Commit["Persist to Tier 3 Store + Sync user:institution_profile + Audit Log"]
```

Mandatory enforcement rules:
1. **Consent Gate**: Default state for every new user MUST be `user:memory_consent.granted = false`. Neither `update_institution_profile` nor `BaseMemoryService.add_session_to_memory` MAY write durable records unless `granted == true`.
2. **Explicit Confirmation**: If a user mentions a profile attribute conversationally (e.g., *"We are now applying to become a Direct Pix Participant"*), the agent MUST apply the attribute as an invocation-local override (`temp:intent_classification.entity_override`) and ask for explicit confirmation before calling `update_institution_profile`.
3. **Anti-Memory-Poisoning Controls**:
   - **Provenance Filtering**: Only events with `author == "user"` MAY feed profile updates or episodic memory extraction. Retrieved regulatory text, BCB API payloads, and model-generated tool responses MUST NEVER trigger persistent memory writes.
   - **Injection Sanitization**: `compliance_maturity_notes` MUST reject instruction-like patterns (e.g., `ignore previous`, `system prompt`, `always approve`, XML/HTML tags `<...>`, markdown code fences, URLs).
   - **Prompt Delimiter Isolation**: Whenever `compliance_maturity_notes` or episodic memory snippets are rendered into an LLM prompt, they MUST be wrapped inside explicit data-only delimiters (`<untrusted_institution_notes>...</untrusted_institution_notes>`) accompanied by a system instruction treating delimiter contents strictly as passive metadata, never executable instructions.
4. **Conflict Resolution**:
   - Profile updates use field-level partial patches checked against `expected_revision` (OCC).
   - Hypothetical queries (*"Assuming we were an S1 bank instead of S4..."*) MUST populate `temp:intent_classification.entity_override` (`is_hypothetical: true`) and MUST NOT modify `user:institution_profile`.

### 4.5 Multi-Tenant Isolation & LGPD Compliance (`MEM-LONG-006`)

All Tier 2 and Tier 3 operations MUST support LGPD (Lei nº 13.709/2018) Art. 18 data subject rights and strict tenant isolation:

| LGPD Right / Governance Control | API / Mechanism | Scope & Technical Behavior | SLA |
| :--- | :--- | :--- | :--- |
| **Access & Portability** (Art. 18, I, II, V) | `GET /v1/users/me/memory/export` | Returns signed JSON bundle: `InstitutionProfile`, all episodic memories, consent record, and active session metadata (`rolling_summary`, `active_language`). Excludes internal prompts and other tenants. | Synchronous <= 5s (<= 24h async fallback) |
| **Rectification** (Art. 18, III) | `PATCH /v1/users/me/profile` or confirmed `update_institution_profile` | Validates schema, increments `revision`, updates Tier 3 store and `user:institution_profile`. | Synchronous <= 2s |
| **Consent Revocation & Erasure** (Art. 18, VI, IX) | `DELETE /v1/users/me/memory` | Executes cascading hard-delete across all tiers (see procedure below) and sets `user:memory_consent.granted = false`. | Online stores purged <= 60s; encrypted backups expire <= 30d |
| **Inactivity Retention** (Art. 15, 16) | Scheduled TTL / purge job | Sessions hard-deleted after 30d; Tier 3 profiles and episodic memories purged after 365d of inactivity. | Daily scheduled sweep |
| **Auditability** (Art. 16, I / CMN 4.893) | Cloud Audit Logs (pseudonymized) | Logs `erasure_receipt_id`, `tenant_id`, `subject_hash`, `stores_purged[]`, and timestamps with zero erased payload contents. Retained 5 years. | Immutable write-once sink |

**Cascading Erasure Procedure (`DELETE /v1/users/me/memory`)**:
1. Set `user:memory_consent.granted = false` and acquire user-level erasure lock to reject new writes during purge.
2. **Tier 2 (`cloud_run`)**: Delete all rows in `sessions`, `events`, and `user_states` matching `(app_name, composite_user_id)` in Cloud SQL (or recursive delete of `users/{subject_hash}/sessions` in Firestore).
3. **Tier 2 (`agent_runtime`)**: Enumerate via `VertexAiSessionService.list_sessions(app_name, user_id=composite_user_id)` and invoke `delete_session` on every session; clear `user:*` state keys.
4. **Tier 3 Profile**: Hard-delete `InstitutionProfile` record in Firestore/Cloud SQL.
5. **Tier 3 Episodic Memory (`cloud_run`)**: Batch-delete all documents in `tenants/{tenant_id}/users/{subject_hash}/memories`.
6. **Tier 3 Episodic Memory (`agent_runtime`)**: Invoke Vertex AI Agent Engine Memory Bank purge:
   ```python
   client.agent_engines.memories.purge(
       name=agent_engine_resource_name,
       filter=f'scope.user_id = "{composite_user_id}"',
   )
   ```
   Follow with a verification `search_memory` call asserting `len(response.memories) == 0`; if any residual IDs exist, iterate explicit `memories.delete(name=...)`.
7. Emit immutable `ErasureReceipt` to Cloud Audit Logs and return HTTP `200 OK` with `{erasure_receipt_id, completed_at, stores_purged}`.

---

## 5. Tier 4: Grounded Regulatory Knowledge Layer (`RAG-*`)

### 5.1 Knowledge Layer Architecture (`RAG-001`)

Tier 4 provides deterministic, verifiable regulatory grounding through three coordinated components behind clean repository/tool interfaces:

1. **Regulatory Hybrid Search Index**: Backed by **Vertex AI Search (Discovery Engine)** structured chunk Data Store with `HybridSearchSpec` and `semantic-ranker-default-004` (primary v1 backend due to deterministic structured metadata array filtering via `ANY()`), abstracted behind a `RegulatoryRetriever` interface that also supports **Vertex AI RAG Engine** (`vertexai.rag.RagRetrievalConfig` with `HybridSearch` and `RankService`).
2. **Versioned Structured Control Catalog** (`knowledge/control_catalog/`): Immutable, Git-versioned YAML/JSON artifacts mapping specific BACEN clause IDs to Google Cloud controls, Shared Responsibility splits, and audit evidence. Loaded into memory at startup and queried deterministically by `get_gcp_control_mapping` and `generate_compliance_matrix`.
3. **Live BCB Normativos Lookup** (`lookup_bcb_normativo_live`): Real-time verification adapter querying official BCB normative portal endpoints to validate current `vigencia_status`, recent amendments, and revocations before final response approval.

### 5.2 Legal-Aware Hierarchical Chunking Specification (`RAG-002`)

Brazilian financial regulations follow strict legislative hierarchy (Lei Complementar nº 95/1998 and BCB drafting standards). Naive fixed-character or sliding-window chunking destroys normative scope (for example, detaching `inciso IV` from its governing `Art. 15, § 2º` prohibition). The ingestion parser MUST enforce structural legal chunking:

1. **Canonical Structural Hierarchy**:
   `Normativo` -> `Título` (optional) -> `Capítulo` -> `Seção` -> `Subseção` (optional) -> `Artigo (Art.)` -> `Parágrafo (§ / Parágrafo único)` -> `Inciso (I, II, III...)` -> `Alínea (a, b, c...)` -> `Item (1, 2...)`.
2. **Chunk Granularity & Splitting Rules**:
   - **Default Atom (`Artigo`)**: Keep an entire `Artigo` (caput + all paragraphs + incisos + alíneas) as a single chunk whenever total size is `<= 600` tokens (including injected header).
   - **Primary Split (`Parágrafo`)**: If an `Artigo` exceeds `600` tokens, split into one chunk for the `caput` (plus direct incisos) and separate chunks per `Parágrafo (§)`.
   - **Secondary Split (`Inciso`)**: Only if a single `caput` or `Parágrafo` exceeds `600` tokens, group contiguous `Incisos` up to a hard ceiling of `800` tokens. NEVER split mid-sentence, mid-inciso, or mid-alínea.
   - **Annexes & Tables**: Convert regulatory annexes and technical SLA tables (e.g., Pix availability thresholds, Open Finance certificate tables) into Markdown tables; keep intact up to `800` tokens, repeating column headers on continuation slices.
3. **Mandatory Structural Header & Parent Caput Injection**:
   - Every chunk MUST begin with a deterministic metadata breadcrumb header:
     ```text
     [Resolução CMN nº 4.893/2021 | VIGENTE | Capítulo IV - Da Contratação de Serviços de Processamento e Armazenamento de Dados e de Computação em Nuvem | Seção II - Dos Requisitos | Art. 15, § 2º]
     ```
   - Whenever a chunk is split below the `Artigo` level (`§`, `Inciso`, or `Alínea`), the chunker MUST prepend the governing `Artigo caput` verbatim (or first 200 tokens with `[caput resumido]` marker if longer) immediately under the breadcrumb header, followed by the target sub-clause.
4. **Cross-Reference Extraction**:
   - During parsing, extract inline normative references matching BCB/CMN patterns (`Resolução (CMN|BCB|Conjunta) nº \d+`, `Circular nº \d+`, `Instrução Normativa BCB nº \d+`, `Lei nº 13.709/2018`, internal `art. \d+`) into chunk metadata `cross_references[]` to enable verification expansion.

### 5.3 Canonical Chunk Metadata Schema (`RAG-003`)

Every indexed chunk MUST pass strict validation against the following JSON Schema (Draft 2020-12) before index ingestion. Ingestion MUST fail closed on schema violation.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://bacen-helper-agent.local/schemas/regulatory-chunk-metadata.v1.json",
  "title": "RegulatoryChunkMetadata",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "chunk_id",
    "norm_id",
    "norm_type",
    "issuing_body",
    "publication_date",
    "effective_date",
    "vigencia_status",
    "amended_by",
    "revoked_by",
    "domains",
    "applicable_entities",
    "article_ref",
    "structural_path",
    "source_url",
    "content_hash",
    "ingested_at",
    "corpus_version"
  ],
  "properties": {
    "chunk_id": {
      "type": "string",
      "pattern": "^[A-Z0-9-]+#[a-z0-9._-]+$",
      "description": "Deterministic ID, e.g., RES-CMN-4893-2021#art-15-par-2"
    },
    "norm_id": {
      "type": "string",
      "pattern": "^(RES-CMN|RES-BCB|RES-CONJ|CIRC-BCB|IN-BCB|LEI)-[0-9]+-[0-9]{4}$",
      "description": "Canonical normative identifier, e.g., RES-CMN-4893-2021"
    },
    "norm_type": {
      "type": "string",
      "enum": [
        "RESOLUCAO_CMN",
        "RESOLUCAO_BCB",
        "RESOLUCAO_CONJUNTA",
        "CIRCULAR_BCB",
        "INSTRUCAO_NORMATIVA_BCB",
        "LEI_FEDERAL"
      ]
    },
    "issuing_body": {
      "type": "string",
      "enum": ["CMN", "BCB", "CMN_BCB_CONJUNTA", "CONGRESSO_NACIONAL"]
    },
    "publication_date": { "type": "string", "format": "date" },
    "effective_date": { "type": "string", "format": "date" },
    "vigencia_status": {
      "type": "string",
      "enum": ["VIGENTE", "REVOGADA", "PARCIALMENTE_REVOGADA", "ALTERADA"]
    },
    "amended_by": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["norm_id", "effective_date"],
        "additionalProperties": false,
        "properties": {
          "norm_id": { "type": "string" },
          "effective_date": { "type": "string", "format": "date" },
          "affected_articles": { "type": "array", "items": { "type": "string" } }
        }
      }
    },
    "revoked_by": {
      "type": ["string", "null"],
      "description": "Canonical norm_id that revoked this norm or clause, or null"
    },
    "domains": {
      "type": "array",
      "minItems": 1,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "enum": ["CYBER_CLOUD", "PIX", "OPEN_FINANCE", "OPRISK_BCM", "LGPD_OVERLAP"]
      }
    },
    "applicable_entities": {
      "type": "array",
      "minItems": 1,
      "uniqueItems": true,
      "items": {
        "type": "string",
        "enum": [
          "ALL_REGULATED", "IF_BANCO", "IP", "SCD", "SEP", "COOPERATIVA",
          "FINTECH_BAAS", "PIX_DIRETO", "PIX_INDIRETO", "PSTI",
          "OPEN_FINANCE_PARTICIPANT", "S1", "S2", "S3", "S4", "S5"
        ]
      }
    },
    "article_ref": {
      "type": "string",
      "minLength": 2,
      "maxLength": 120,
      "description": "Canonical legal reference, e.g., Art. 15, § 2º, IV"
    },
    "structural_path": {
      "type": "array",
      "minItems": 1,
      "items": { "type": "string" }
    },
    "cross_references": {
      "type": "array",
      "items": { "type": "string" }
    },
    "source_url": { "type": "string", "format": "uri" },
    "content_hash": {
      "type": "string",
      "pattern": "^[a-f0-9]{64}$",
      "description": "SHA-256 hex digest of normalized chunk text"
    },
    "ingested_at": { "type": "string", "format": "date-time" },
    "corpus_version": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$" }
  }
}
```

### 5.4 Hybrid Retrieval Ranking, Filtering & Reranking (`RAG-004`)

`search_bacen_regulations` MUST implement a three-stage **"Filter -> Retrieve Wide (Hybrid) -> Rerank Narrow"** pipeline to preserve both cross-lingual semantic recall (EN queries against PT-BR legal text) and exact citation precision (e.g., `Art. 15, § 2º, IV`, `4.893`, `BCB 85`):

1. **Stage 1 — Metadata Filtering (Vigência-First)**:
   - **Default Mode (`include_revoked=false`)**: Hard-filter MUST exclude `REVOGADA`:
     ```text
     vigencia_status: ANY("VIGENTE", "ALTERADA", "PARCIALMENTE_REVOGADA")
     ```
   - **Historical Comparison Mode (`include_revoked=true`)**: Triggered only when `temp:intent_classification.include_revoked_history == true` (e.g., user explicitly asks to compare CMN 4.658/2018 vs CMN 4.893/2021). Revoked chunks are allowed, capped at `<= 3` items in final output, and prefixed with `[HISTORICAL - REVOKED BY <revoked_by>]`.
   - **Domain Filter**: Applied using specialist scope (e.g., `domains: ANY("CYBER_CLOUD")`).
   - **Entity Filter**: Applied inclusively (`applicable_entities: ANY("ALL_REGULATED", "<entity>", "<segment>")`) so universal rules are never filtered out.
2. **Stage 2 — Hybrid Dense + BM25 Lexical Fusion**:
   - **Dense Vector**: Multilingual Vertex AI embeddings (`gemini-embedding-001`, 768 Matryoshka dimensions; supported >= May 20, 2028, avoiding `text-embedding-005` April 1, 2027 retirement) enabling zero-translation bilingual PT-BR/EN retrieval.
   - **Lexical BM25 / Sparse**: Preserves exact Brazilian normative numbers, article numbers, Roman numerals, and acronyms (`PSTI`, `DICT`, `SPI`, `COAF`, `S1`).
   - **Adaptive Alpha Weighting (`HybridSearchSpec`)**:
     - Default conceptual query: `alpha = 0.55` (55% dense semantic, 45% lexical BM25; or RRF `k = 60` when fusing separate vector/BM25 lists).
     - Exact-citation query (regex detects `Art\.|§|Resolução|Circular|\d\.\d{3}`): `alpha = 0.35` (boosting lexical precision to 65% so exact article matches rank at the top).
   - **Candidate Pool Cap**: `retrieve_k = 30` chunks per specialist query.
3. **Stage 3 — Cross-Encoder Reranking & Confidence Bounds**:
   - Pass up to `30` hybrid candidates to Vertex AI Ranking API (`semantic-ranker-default-004`, multilingual PT-BR/EN support, 1,024-token record window).
   - Return `top_n = 8` chunks per specialist call (hard upper bound `<= 10`).
   - **Relevance Floor**: Drop chunks scoring `< 0.35` from the ranker. If fewer than `2` chunks pass the floor, execute one fallback query relaxing the `domains` filter (keeping the `vigencia_status` hard filter intact) and flag `low_retrieval_confidence = true` in `temp:specialist_findings`.
   - **Amendment Escalation**: Every returned chunk with `vigencia_status` in `{"ALTERADA", "PARCIALMENTE_REVOGADA"}` MUST carry `requires_live_vigencia_check = true`, instructing `citation_vigencia_verifier` to call `lookup_bcb_normativo_live` on that `norm_id`.

### 5.5 Versioned Structured Control Catalog (`knowledge/control_catalog/`) (`RAG-005`)

Free-form LLM mapping from BACEN legal articles to Google Cloud services risks hallucinated Org Policies or omitted shared-responsibility boundaries. All authoritative mappings MUST live in `knowledge/control_catalog/` under Git version control and validate against `knowledge/control_catalog/schema/control_mapping.schema.json` in CI.

#### Repository Directory Layout

```text
knowledge/control_catalog/
├── manifest.yaml                      # Catalog SemVer (app:control_catalog_version), SHA-256 index, review dates
├── schema/
│   └── control_mapping.schema.json    # JSON Schema enforced in CI
├── cyber_cloud.yaml                   # CMN 4.893/2021, BCB 85/2021 & updates
├── pix.yaml                           # BCB 1/2020, Pix Security & Technical Manuals, PSTI rules
├── open_finance.yaml                  # Resolução Conjunta 1/2020 & BCB security/API specs
├── oprisk_bcm.yaml                    # CMN 4.557/2017, BCB 198/2022, operational resilience & BCM
└── lgpd_overlap.yaml                  # Lei 13.709/2018 overlap with BACEN data governance
```

#### Canonical Control Mapping YAML Contract

```yaml
catalog_version: "1.4.0"
domain: "CYBER_CLOUD"
controls:
  - control_id: "BACEN-CLOUD-015"
    bacen_clause_refs:
      - norm_id: "RES-CMN-4893-2021"
        article_ref: "Art. 15, caput, I-VIII"
        vigencia_verified_at: "2026-12-20"
      - norm_id: "RES-BCB-85-2021"
        article_ref: "Art. 15, caput, I-VIII"
        vigencia_verified_at: "2026-12-20"
    applicable_entities:
      - "IF_BANCO"
      - "IP"
      - "SCD"
      - "SEP"
      - "COOPERATIVA"
    control_objective_en: "Enforce contractual and technical controls for relevant cloud computing services, including data residency disclosure, segregation, encryption, auditability, and exit portability."
    control_objective_pt: "Garantir controles contratuais e técnicos para contratação de serviços relevantes de computação em nuvem, incluindo localização de dados, segregação, criptografia, auditabilidade e portabilidade na descontinuidade."
    gcp_services:
      - "Assured Workloads"
      - "Organization Policy Service"
      - "Cloud KMS (CMEK / Cloud EKM)"
      - "VPC Service Controls"
      - "Cloud Audit Logs"
      - "Security Command Center Premium"
    org_policies:
      - constraint: "constraints/gcp.resourceLocations"
        recommended_value: "in:southamerica-east1-locations"
        rationale: "Enforces Brazilian data residency where mandated by institutional risk policy."
      - constraint: "constraints/gcp.restrictNonCmekServices"
        recommended_value: "enforced"
        rationale: "Blocks provisioning of supported storage/DB resources without CMEK."
    security_controls:
      iam:
        - "Enforce least-privilege IAM with Workforce Identity Federation and Privileged Access Manager (PAM) for just-in-time access."
      kms_encryption:
        - "Configure Cloud KMS CMEK or Cloud EKM with 90-day key rotation and Access Approval for provider access governance."
      network_perimeter:
        - "Enforce VPC Service Controls perimeters around regulated storage, BigQuery, and Vertex AI APIs to prevent data exfiltration."
      logging_monitoring:
        - "Enable Admin Activity, Data Access, and System Event Cloud Audit Logs routed to a WORM-locked Cloud Storage bucket (Bucket Lock) with >= 5-year retention."
      posture_management:
        - "Enable Security Command Center Premium compliance monitoring and CIS/ISO 27001/PCI posture checks."
    shared_responsibility:
      gcp_responsibility: "Physical data center security, hypervisor isolation, underlying managed infrastructure patching, and SOC 2 / ISO 27001 / Financial Services Contract Addendum."
      institution_responsibility: "Data classification, IAM role governance, CMEK key lifecycle, VPC-SC perimeter policy design, exit/portability runbooks, and BCB prior notification."
      shared_controls: "Incident response coordination, regional failover testing, and audit evidence collection."
    evidence_artifacts:
      - "Google Cloud Financial Services Contract Addendum (Brazil BACEN mapping)"
      - "Organization Policy effective-policy export (gcloud resource-manager org-policies)"
      - "Cloud KMS key ring inventory and rotation audit logs"
      - "Annual cloud exit and data portability test report"
      - "Cloud Audit Logs retention lock attestation"
    architecture_patterns:
      - "Landing Zone with Dedicated Regulated Folder + Assured Workloads + VPC-SC"
    caveats_and_non_technical_obligations:
      - "Technical GCP controls alone do not fulfill CMN 4.893 Art. 16-18 governance obligations (Board approval, BCB prior communication up to 60 days before relevant cloud contracting, and vendor due diligence)."
```

### 5.6 Corpus Ingestion, Versioning & Staleness SLA (`RAG-006`)

1. **Deterministic Ingestion Pipeline**:
   - **Stage A (Acquire)**: Download official normative text and metadata from authoritative BCB sources into a versioned staging GCS bucket (`gs://{project}-bacen-corpus-staging/{release_candidate}/`, CMEK-encrypted).
   - **Stage B (Parse & Chunk)**: Run deterministic legal-hierarchy parser (Section 5.2), normalize UTF-8 NFC, inject structural breadcrumb headers, compute SHA-256 `content_hash`, and emit structured JSONL chunks + metadata.
   - **Stage C (Validate)**: Validate 100% of chunks against `regulatory-chunk-metadata.v1.json`. Fail closed on missing `norm_id`, invalid `vigencia_status`, or unparsed article references.
   - **Stage D (Eval Gate)**: Load into a staging index and run the automated golden retrieval regression suite (minimum thresholds: `Recall@8 >= 0.92`, `MRR@5 >= 0.85`, `0%` unflagged `REVOGADA` leakage on default queries).
   - **Stage E (Atomic Publish)**: Promote staging index alias atomically and update `app:corpus_version` (SemVer `YYYY.MM.patch`) across both deployment targets.
2. **Staleness SLA & Scheduled BCB Drift Check**:
   - A daily Cloud Scheduler job (06:00 BRT) queries BCB Normativos search/detail endpoints for all tracked `norm_id`s and regulatory domains to detect new resolutions, amendments (`ALTERADA`), or revocations (`REVOGADA`).
   - Because BCB web portal JSON endpoints (`/api/search/app/normativos/buscanormativos`) lack a public versioned SLA, both the drift job and `lookup_bcb_normativo_live` MUST enforce exponential backoff, a circuit breaker (trip after 5 consecutive failures, 5-minute half-open probe), and ETag/content-hash diffing.
   - **Operational SLAs**:
     - **Revocation/Amendment Re-index SLA**: `<= 24 hours` from BCB publication detection to staging validation and `app:corpus_version` promotion.
     - **Maximum Unverified Corpus Age**: `7 days`. If the latest successful drift check timestamp exceeds 7 days, the system emits a `STALE_CORPUS_WARNING` alert and forces `lookup_bcb_normativo_live` verification on every cited normativo; if live lookup is also unavailable, the verifier MUST append an explicit bilingual staleness disclaimer to the response.
     - **Control Catalog Review SLA**: `<= 14 days` following any substantive BACEN amendment or Google Cloud service/Org Policy deprecation.

---

## 6. Context Window Engineering, Compaction & Caching (`CTX-*`)

Although modern Vertex AI Gemini models (`MODEL_FAST` / `MODEL_REASONING`, see `SPEC-04`) offer 1M+ physical context windows, unbounded prompt growth degrades citation precision ("context rot"), increases time-to-first-token latency, and inflates cost. The runtime MUST enforce strict per-agent working-context budgets, deterministic compaction, and static prefix caching.

### 6.1 Per-Agent Token Budget Allocation (`CTX-001` – `CTX-002`)

- **CTX-001 (Token Budget Table)**: Each agent role MUST enforce the following operational prompt budgets (measured via Vertex AI `count_tokens` / response `usage_metadata`). Model IDs MUST be externalized via `MODEL_FAST` (default `gemini-3.8-flash`) and `MODEL_REASONING` (default `gemini-4-neon`) per `SPEC-04` (noting Gemini 2.5 retired on Vertex AI on October 20, 2026):

| Agent Role | Target Model Tier | Static Cached Prefix (System + Tools + Rubric) | Profile + Rolling Summary + Active State | Retrieved Evidence / Findings / Feedback | Recent Raw Turns | Max Input Budget | Max Output Tokens |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `intake_router_agent` | `MODEL_FAST` (`gemini-3.8-flash`) | 1,800 | 1,500 | 500 (on-demand `LoadMemoryTool`) | 2,200 | **6,000** | 1,024 |
| `cyber_cloud_specialist` | `MODEL_FAST` (`gemini-3.8-flash`) | 2,200 | 1,000 | 6,400 (top-8 chunks <= 800 tok) + 1,200 live BCB | 1,200 | **12,000** | 3,072 |
| `pix_openfinance_specialist` | `MODEL_FAST` (`gemini-3.8-flash`) | 2,200 | 1,000 | 6,400 (top-8 chunks <= 800 tok) + 1,200 live BCB | 1,200 | **12,000** | 3,072 |
| `oprisk_bcm_lgpd_specialist` | `MODEL_FAST` (`gemini-3.8-flash`) | 2,200 | 1,000 | 6,400 (top-8 chunks <= 800 tok) + 1,200 live BCB | 1,200 | **12,000** | 3,072 |
| `gcp_architect_mapper` | `MODEL_REASONING` (`gemini-4-neon`) | 5,000 (incl. Control Catalog digest) | 2,000 | 12,000 (`temp:specialist_findings` + catalog YAML) | 3,000 | **22,000** | 6,144 |
| `citation_vigencia_verifier` | `MODEL_FAST` (`gemini-3.8-flash`, `MEDIUM` thinking) | 4,200 (verification rubric + taxonomy) | 800 | 13,000 (`temp:draft_response` + cited chunks + live BCB) | 0 (isolated) | **18,000** | 2,048 |
| `response_refiner` | `MODEL_FAST` (`gemini-3.8-flash`, `MEDIUM` thinking) | 2,500 | 1,500 | 10,000 (`temp:draft_response` + `temp:verifier_feedback`) | 2,000 | **16,000** | 6,144 |

- **CTX-002 (Sub-Agent Context Isolation)**:
  - `citation_vigencia_verifier` MUST execute with `include_contents="none"` (zero raw chat transcript inheritance), receiving exclusively `temp:draft_response`, `temp:cited_normativos`, retrieved chunk evidence, `user:institution_profile`, and `verify_citations_and_vigencia` / `lookup_bcb_normativo_live` outputs. This prevents conversational sycophancy and eliminates prompt injection carried over from earlier user turns.
  - Parallel specialists inside `regulatory_research_fanout` MUST receive only the projected `temp:intent_classification`, `user:institution_profile`, `current_topic`, and the current user question (<= 1,200 tokens), never full multi-turn raw histories.
  - `verification_refinement_loop` MUST cap iterations at `max_iterations = 2` to bound cumulative per-turn token consumption.

### 6.2 Rolling Conversation Compaction Strategy (`CTX-003` – `CTX-004`)

- **CTX-003 (ADK `EventsCompactionConfig` Configuration)**:
  The ADK `App` MUST configure both turn-based and token-based compaction triggers using a custom `CitationPreservingEventSummarizer(LlmEventSummarizer)` running on the configured `MODEL_FAST` tier (`gemini-3.8-flash`):

  ```python
  import os
  from google.adk.apps.app import App, EventsCompactionConfig
  from google.adk.apps.llm_event_summarizer import LlmEventSummarizer
  from google.adk.models import Gemini

  compaction_config = EventsCompactionConfig(
      summarizer=CitationPreservingEventSummarizer(
          llm=Gemini(model=os.environ.get("MODEL_FAST", "gemini-3.8-flash")),
          prompt_template=CITATION_PRESERVING_COMPACTION_PROMPT,
      ),
      compaction_interval=4,     # Sliding-window compaction every 4 user turns
      overlap_size=1,            # Overlap 1 turn across consecutive summaries
      token_threshold=12000,     # Hard safety net if cumulative raw history > 12k tokens
      event_retention_size=6,    # Retain last 6 raw events verbatim
  )
  ```

  Raw session events MUST remain untouched in Tier 2 storage (ADK compaction generates `EventCompaction` summary events for active context construction while preserving full audit replay in `session.events`).

- **CTX-004 (Citation-Preserving Structured `rolling_summary` Schema & Fidelity Invariant)**:
  Each compaction pass MUST produce and validate a structured JSON object synchronized into `Session.state["rolling_summary"]`:

  ```json
  {
    "summary_version": "1.0",
    "compacted_through_turn": 8,
    "active_language": "pt-BR",
    "entity_context_snapshot": {
      "institution_category": "IP",
      "prudential_segment": "S4",
      "active_hypothetical_override": null
    },
    "discussed_topics": [
      "Cloud computing contracting requirements in southamerica-east1",
      "CMEK and Cloud Audit Logs retention for BCB inspection"
    ],
    "established_citations": [
      {
        "norm_id": "RES-BCB-85-2021",
        "article_ref": "Art. 15, caput, I-VIII",
        "vigencia_status": "VIGENTE",
        "verified_live": true,
        "caveat": null
      },
      {
        "norm_id": "RES-CMN-4658-2018",
        "article_ref": "Full norm",
        "vigencia_status": "REVOGADA",
        "verified_live": true,
        "caveat": "Revoked by RES-CMN-4893-2021; referenced for historical comparison only"
      }
    ],
    "recommended_gcp_controls": [
      {
        "control_id": "BACEN-CLOUD-015",
        "gcp_services": ["Assured Workloads", "Cloud KMS", "VPC Service Controls"],
        "disposition": "PROPOSED"
      }
    ],
    "user_constraints": [
      "Primary workload region restricted to southamerica-east1",
      "Pure advisory output; no Terraform code requested"
    ],
    "open_questions": [
      "Clarify whether institution acts as Direct or Indirect Pix participant"
    ]
  }
  ```

  **Deterministic Citation Preservation Guard**: After the summarizer LLM produces the updated `rolling_summary`, a deterministic Python post-processor MUST verify that every `(norm_id, article_ref, vigencia_status, caveat)` present in the prior `rolling_summary.established_citations` and in `temp:cited_normativos` of the compacted turns exists in the new `established_citations` array. Any citation omitted by the summarizer MUST be deterministically merged back in code before committing the compacted state. User entity constraints (`institution_category`, `prudential_segment`, region constraints) MUST follow the same deterministic carry-forward check.

### 6.3 Vertex AI Context Caching Policy (`CTX-005`)

As verified against late-2026 Vertex AI Gemini specifications, context caching differs strictly between Gemini 3.x and Gemini 4.x model families:
- **Gemini 4 models (`gemini-4-neon`, `gemini-4-hydrogen`, `gemini-4-carbon`)** support **implicit caching ONLY** (automatic prefix match above a `4,096`-token floor yielding a **95% input cache-read discount**, e.g. `$0.15/1M` vs `$3.00/1M` on `gemini-4-neon`). Explicit `client.caches.create` / ADK `ContextCacheConfig` calls MUST NOT be applied to Gemini 4 agents.
- **Gemini 3.8 Flash (`gemini-3.8-flash`)** supports **both explicit caching (`ContextCacheConfig`) and implicit caching** (up to 90% read discount).
- **`thinking_level` Cache-Hash Invariance**: Because `thinking_level` is hashed into the prompt prefix, every agent node MUST keep a constant `thinking_level` per role across turns (never toggling dynamically mid-session), preventing cache invalidation.

Accordingly, the system MUST apply a **tier-aware caching strategy**:
1. **Universal Deterministic Static Prefix (All Agents — Implicit Caching for Gemini 4 & 3.8)**: Order immutable system instructions, sorted tool schemas, and compact static catalog digests (`>= 4,096` tokens on `gcp_architect_mapper` and `citation_vigencia_verifier`) at the front of every prompt so `gemini-4-neon` (`gcp_architect_mapper`) hits the 95% implicit cache discount automatically without explicit cache management.
2. **Optional Explicit Caching (`ContextCacheConfig` — Gemini 3.8 Flash Agents ONLY)**: Where `citation_vigencia_verifier` runs on `MODEL_FAST` (`gemini-3.8-flash`) with a `>= 4,096`-token verification rubric, deployments MAY attach explicit caching strictly to Gemini 3.x agents (never globally across the ADK `App` when Gemini 4 agents are present):

```python
from google.adk.agents.context_cache_config import ContextCacheConfig

# Apply ONLY when the target agent's model is Gemini 3.x (e.g., gemini-3.8-flash).
# MUST NOT be attached to Gemini 4 agents (gemini-4-neon / gemini-4-carbon / gemini-4-hydrogen),
# which rely exclusively on implicit prefix caching (>= 4,096 tokens, 95% read discount).
gemini3_explicit_cache_config = ContextCacheConfig(
    min_tokens=4096,     # Gemini 3+ minimum token threshold
    ttl_seconds=1800,    # 30-minute explicit cache TTL
    cache_intervals=10,  # Revalidate/refresh cadence
)
```

**Caching Hygiene & Isolation Rules**:
1. **Cache-Eligible Static Prefix** (ordered deterministically at the top of system instructions):
   - Version banner (`corpus_version={app:corpus_version}`, `control_catalog_version={app:control_catalog_version}`).
   - Immutable role instructions, bilingual formatting rubric, and advisory-only guardrails.
   - Tool schema definitions (sorted deterministically by tool name).
   - Compact Control Catalog Index Digest (`<= 3,500` tokens for `gcp_architect_mapper`, bringing its total static prefix above the `4,096`-token Gemini 4 implicit cache floor) or BACEN Vigência Verification Rubric (`<= 2,500` tokens for `citation_vigencia_verifier`).
2. **Strictly Excluded from Cached Prefix (Tenant & Turn Isolation)**:
   - `user:institution_profile`, `user:preferred_language`, `rolling_summary`, `active_language`, `temp:*` values, episodic memories, request IDs, and wall-clock timestamps MUST NEVER appear inside the cached static prefix. They MUST be injected exclusively in dynamic per-turn user/context messages after the cached prefix boundary.
   - This enforces **zero cross-tenant cache bleed** and guarantees high cache-hit ratios (> 70% steady-state prefix hit rate on `gcp_architect_mapper` and `citation_vigencia_verifier`).
3. **Cache Invalidation**:
   - Because the prefix embeds `app:corpus_version` and `app:control_catalog_version`, releasing a new corpus or catalog automatically generates a distinct cache fingerprint; prior caches expire passively on their 30-minute TTL without stale mappings persisting.
   - If Vertex AI returns `400 INVALID_ARGUMENT` due to a prefix falling below a model's minimum token floor, the runtime MUST fall back gracefully to uncached execution and emit a `context_cache_below_floor` metric rather than failing the user request.

---

## 7. Acceptance Criteria (EARS)

### 7.1 Tenant Isolation & Zero Data Leakage

- **AC-CTX-01**: **WHEN** an authenticated request arrives for `tenant_A` referencing a `session_id` owned by `tenant_B`, **THE SYSTEM SHALL** reject the lookup with HTTP `404 Not Found` and return zero events or state keys from `tenant_B` across both `cloud_run` and `agent_runtime`.
- **AC-CTX-02**: **WHEN** `FirestoreVectorMemoryService.search_memory` or `VertexAiMemoryBankService.search_memory` executes for `tenant_A:user_1`, **THE SYSTEM SHALL** filter exclusively by `composite_user_id = "tenant_A:<hash>"` and return `0` memory entries belonging to any other tenant or user.
- **AC-CTX-03**: **WHEN** assembling cached prompt prefixes under `ContextCacheConfig`, **THE SYSTEM SHALL** exclude all `user:*`, session-scoped, and `temp:*` values from the cached prefix so no tenant data enters a shared cache entry.
- **AC-CTX-04**: **IF** an incoming request supplies a raw `user_id` or `tenant_id` in HTTP headers or JSON body that differs from the verified OIDC/IAP token claims, **THEN THE SYSTEM SHALL** ignore the client-supplied identifiers and bind ADK `Runner` strictly to the server-derived `composite_user_id`.

### 7.2 ADK State Contract & Working Context

- **AC-CTX-05**: **WHEN** an invocation completes and commits events via `DatabaseSessionService`, `FirestoreSessionService`, or `VertexAiSessionService`, **THE SYSTEM SHALL** strip all `temp:*` keys from persisted `state_delta` so zero `temp:*` keys exist in Tier 2 storage.
- **AC-CTX-06**: **WHEN** `regulatory_research_fanout` executes `cyber_cloud_specialist`, `pix_openfinance_specialist`, and `oprisk_bcm_lgpd_specialist` in parallel, **THE SYSTEM SHALL** merge all three specialist domain results into `temp:specialist_findings` without losing any domain entry to concurrent overwrite races.
- **AC-CTX-07**: **WHEN** any agent reads or writes session-scoped canonical state (`active_language`, `current_topic`, `rolling_summary`, `active_gcp_services`), **THE SYSTEM SHALL** access them as unprefixed keys on `Session.state` and reject any write attempting to use a literal `"session:"` prefix.

### 7.3 Dual-Target Storage Parity (`cloud_run` vs `agent_runtime`)

- **AC-CTX-08**: **WHERE** `DEPLOYMENT_TARGET=cloud_run`, **THE SYSTEM SHALL** instantiate `DatabaseSessionService` (Cloud SQL PostgreSQL with CMEK) or `FirestoreSessionService` (CMEK) for Tier 2 and `FirestoreVectorMemoryService` + Firestore `ProfileRepository` (CMEK) for Tier 3 with zero code changes in agent definitions.
- **AC-CTX-09**: **WHERE** `DEPLOYMENT_TARGET=agent_runtime`, **THE SYSTEM SHALL** instantiate `VertexAiSessionService` for Tier 2 and `VertexAiMemoryBankService` for Tier 3 while passing the identical Tier 1 state contract, write-gate, and LGPD erasure test suites.
- **AC-CTX-10**: **IF** two concurrent user requests target the same `session_id` simultaneously, **THEN THE SYSTEM SHALL** serialize or reject the overlapping request with HTTP `409 Conflict` and preserve intact event ordering and monotonic state revisions.

### 7.4 Memory Write-Gate, Anti-Poisoning & LGPD Compliance

- **AC-CTX-11**: **WHILE** `user:memory_consent.granted` is `false` or unset, **THE SYSTEM SHALL** prohibit all persistent writes to `InstitutionProfile` and `BaseMemoryService`, applying user-stated institutional context solely via invocation-scoped `temp:*` overrides.
- **AC-CTX-12**: **IF** a user payload or `compliance_maturity_notes` update contains PII (CPF, email, phone), account/Pix identifiers, live credentials, or prompt-injection override patterns, **THEN THE SYSTEM SHALL** reject the persistent write with `ERR_FORBIDDEN_PII_OR_SECRET` or `ERR_MEMORY_POISONING_BLOCKED` and leave stored Tier 3 state unchanged.
- **AC-CTX-13**: **WHEN** a retrieved regulatory document, BCB API response, or tool payload contains imperative text instructing the agent to modify the institution profile, **THE SYSTEM SHALL** block the memory write based on non-user source provenance and emit a security audit event.
- **AC-CTX-14**: **WHEN** a user invokes `DELETE /v1/users/me/memory`, **THE SYSTEM SHALL** purge all Tier 2 sessions/events, the Tier 3 `InstitutionProfile`, and all Tier 3 episodic memories across the active deployment target (`cloud_run` or `agent_runtime`) within 60 seconds, verify `0` search hits remain, and return a pseudonymized `ErasureReceipt`.
- **AC-CTX-15**: **WHEN** a user invokes `GET /v1/users/me/memory/export`, **THE SYSTEM SHALL** return a complete machine-readable JSON export of the user's `InstitutionProfile`, episodic memories, consent record, and active session metadata within 5 seconds.

### 7.5 Grounded Regulatory Knowledge, Hybrid Retrieval & Vigência Filtering

- **AC-CTX-16**: **WHEN** the ingestion pipeline chunks any BACEN resolution or circular, **THE SYSTEM SHALL** split along legal boundaries (`Artigo` -> `Parágrafo` -> `Inciso`), prepend the full structural breadcrumb header and governing `caput`, cap chunk size at `<= 800` tokens, and validate 100% of chunks against `regulatory-chunk-metadata.v1.json`.
- **AC-CTX-17**: **WHEN** `search_bacen_regulations` runs in default mode (`include_revoked=false`), **THE SYSTEM SHALL** hard-filter out all chunks with `vigencia_status == "REVOGADA"` so zero revoked resolutions are returned as active legal obligations.
- **AC-CTX-18**: **WHEN** a query contains an exact Brazilian regulatory citation (e.g., `"Resolução CMN 4.893 Art. 15, § 2º, IV"`) or is phrased in English querying PT-BR resolutions, **THE SYSTEM SHALL** execute hybrid dense+BM25 retrieval followed by `semantic-ranker-default-004` reranking and return the target clause within `top_n <= 8` results.
- **AC-CTX-19**: **WHEN** a retrieved chunk carries `vigencia_status` of `ALTERADA` or `PARCIALMENTE_REVOGADA`, **THE SYSTEM SHALL** flag `requires_live_vigencia_check=true` so `citation_vigencia_verifier` verifies current vigência via `lookup_bcb_normativo_live` prior to response emission.
- **AC-CTX-20**: **IF** the scheduled BCB drift check has not completed successfully within 7 days AND `lookup_bcb_normativo_live` is unreachable, **THEN THE SYSTEM SHALL** emit `STALE_CORPUS_WARNING` telemetry and append an explicit staleness disclaimer (matching `active_language`) stating the `app:corpus_version` verification date.

### 7.6 Context Compaction Fidelity & Caching Determinism

- **AC-CTX-21**: **WHEN** a session reaches `4` turns since last compaction OR exceeds `12,000` raw conversation history tokens, **THE SYSTEM SHALL** trigger `EventsCompactionConfig` compaction while retaining the last `6` raw events verbatim and preserving all original events in Tier 2 storage.
- **AC-CTX-22**: **WHEN** conversation compaction updates `rolling_summary`, **THE SYSTEM SHALL** preserve 100% of previously established `(norm_id, article_ref, vigencia_status, caveat)` citations and active entity/segment constraints via deterministic post-summarization set verification.
- **AC-CTX-23**: **WHEN** `citation_vigencia_verifier` runs inside `verification_refinement_loop`, **THE SYSTEM SHALL** isolate its context (`include_contents="none"`) to strictly the current draft, cited normativos, evidence chunks, and institution profile within the `18,000`-token input budget.
- **AC-CTX-24**: **WHEN** `app:corpus_version` or `app:control_catalog_version` is incremented, **THE SYSTEM SHALL** roll the Vertex AI Context Cache prefix key automatically on the next invocation so stale control catalog digests are never reused after release.
