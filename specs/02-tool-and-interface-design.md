# 02 — Tool & Interface Design Specification

| Field | Value |
| :--- | :--- |
| **Document ID** | `SPEC-02-TOOL-IFACE` |
| **Project** | `bacen-helper-agent` |
| **Status** | Normative Draft (v1.0) |
| **Target Runtime** | Python 3.12+, Google ADK (`google-adk`), Pydantic v2 (`pydantic>=2.9`), `google/agents-cli` |
| **Deployment Targets** | `cloud_run` (primary hardened target), `agent_runtime` (Vertex AI Agent Engine) |
| **Evaluation Pillar** | Pillar 1 — Tool & Interface Design |
| **Language Policy** | English specification preserving official PT-BR regulatory terms; bilingual PT-BR & EN runtime |

---

## 0. Normative Conventions & Cross-Spec Alignment

The keywords **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

### 0.1 Operating Mode Boundary

`bacen-helper-agent` operates exclusively in **Pure Advisory Q&A Mode**. Its tools map Brazilian Central Bank (*Banco Central do Brasil* — BCB / BACEN) and National Monetary Council (*Conselho Monetário Nacional* — CMN) regulatory obligations—together with LGPD (*Lei Geral de Proteção de Dados*, Lei nº 13.709/2018) intersections—to Google Cloud services, reference architectures, and technical controls. No v1 tool MAY accept customer GCP credentials, inspect live customer GCP projects, read customer Terraform/IaC repositories, or mutate external infrastructure.

### 0.2 Canonical Cross-Spec Dependencies

This specification shares canonical identifiers with sibling specifications:

- **Constitution, PRD & Regulatory Catalog (`specs/01-constitution-and-prd.md`)**: Invariants (`CONST-001..010`), verified BACEN regulatory catalog, bilingual UX, and ADRs.
- **Context & Memory (`specs/03-context-and-memory.md`)**: Vertex AI RAG / Search corpus (`app:corpus_version`), versioned BACEN-to-GCP Structured Control Matrix (`app:control_catalog_version`), and canonical ADK state keys:
  - Turn-scoped (`temp:*`): `temp:intent_classification`, `temp:routed_domains`, `temp:specialist_findings`, `temp:draft_response`, `temp:verifier_verdict`, `temp:verifier_feedback`, `temp:cited_normativos`.
  - Session-scoped (unprefixed): `active_language`, `current_topic`, `rolling_summary`, `active_gcp_services`.
  - User-scoped (`user:*`): `user:institution_profile`, `user:preferred_language`, `user:memory_consent`.
  - App-scoped (`app:*`): `app:corpus_version`, `app:control_catalog_version`.
- **Orchestration & Logic (`specs/04-orchestration-and-logic.md`)**: Canonical graph `bacen_helper_root` -> `intake_router_agent` -> `regulatory_research_fanout` (`cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`) -> `gcp_architect_mapper` -> `verification_refinement_loop` (`citation_vigencia_verifier`, `response_refiner`, `max_iterations=2`) and Model Armor guardrails.
- **Observability, Tracing & Evals (`specs/05-observability-tracing-and-evals.md`)**: OpenTelemetry `gen_ai.*` + `bacen.*` tracing, PII redaction, and `agents-cli eval` thresholds.
- **Infrastructure, Security Stack & CI/CD (`specs/06-infrastructure-security-and-cicd.md`)**: OIDC/JWT & IAM identity binding, VPC-SC air-gapped operation, SSRF controls, Cloud Armor WAF, CMEK, and GitHub Actions security validation.

---

## 1. Design Principles & Rubric Alignment

### `TOOL-PRIN-001` — Strict Schema Typing & Boundary Validation
Every tool MUST define explicit Pydantic v2 `BaseModel` input and output contracts using `ConfigDict(extra="forbid")`, constrained primitive ranges (`min_length`, `max_length`, `ge`, `le`, `pattern`), `Literal`/`Enum` domain vocabularies, and explicit `Field(description=...)` annotations.

Because Google ADK `FunctionTool` generates Gemini `FunctionDeclaration` JSON schemas from Python function signatures and docstrings, LLM-facing tool functions MUST expose flat, primitive or single-level typed parameters (never deeply nested optional/required object graphs) and MUST immediately validate those arguments through their canonical Pydantic v2 input model at the top of the function body. Any parameter named `tool_context: ToolContext` is automatically injected by the ADK runtime and MUST NOT be surfaced in the LLM parameter schema.

### `TOOL-PRIN-002` — Least-Privilege Tool Scoping & Defense-in-Depth ACLs
Each agent MUST receive only the minimal `BaseToolset` subset required for its responsibility via `tool_filter`. In addition to static registration, the runner MUST register a `before_tool_callback` policy guard that verifies `(callback_context.agent_name, tool.name)` against an immutable allowlist (`AGENT_TOOL_ACL`). Unauthorized invocations MUST fail closed with `ERR_TOOL_UNAUTHORIZED` and emit a structured security audit event.

### `TOOL-PRIN-003` — Deterministic vs. Semantic Execution Boundary
Tools MUST keep deterministic compliance logic outside LLM generation:

| Concern | Execution Mode | Enforcement Mechanism |
| :--- | :--- | :--- |
| Regulatory applicability (e.g., S1–S5 segmentation, Pix direct/indirect thresholds, CMN 4.893 vs. BCB 85 scope) | Deterministic Python rules engine | `TOOL-003` (`check_normative_applicability`) |
| Live vigência, revocation (*revogado*), and amendment linkage | Deterministic HTTP adapter + parser | `TOOL-002` (`lookup_bcb_normativo_live`) |
| Structured BACEN-to-GCP control lookup | Deterministic versioned catalog index | `TOOL-004` (`get_gcp_control_mapping`) |
| Compliance matrix serialization & checksum | Deterministic renderer + artifact store | `TOOL-005` (`generate_compliance_matrix`) |
| Citation grounding & vigência cross-check | Deterministic regex/set verification | `TOOL-008` (`verify_citations_and_vigencia`) |
| Verification loop exit escalation | Deterministic precondition gate | `TOOL-009` (`approve_and_exit_verification`) |
| Semantic query retrieval | Hybrid vector + lexical retrieval | `TOOL-001` (`search_bacen_regulations`) |

### `TOOL-PRIN-004` — Token-Efficient Progressive Disclosure & Artifact Offloading
Tools MUST prevent context window bloat across multi-agent turns:
1. Retrieval tools MUST enforce hard `top_k` caps (`<= 10`, default `5`), per-excerpt character caps (`<= 600` chars), and explicit cursor/offset pagination.
2. Tool responses MUST return structured compact JSON omitting raw HTML, full-length PDF text, or redundant metadata.
3. Large generated outputs (compliance matrices exceeding `15` rows or `12,288` UTF-8 bytes) MUST be offloaded via `await tool_context.save_artifact(filename=..., artifact=types.Part.from_data(...))` to the configured ADK `BaseArtifactService` (`GcsArtifactService` in production; `InMemoryArtifactService` in local tests), returning only a compact summary, a top-10 row preview, and the artifact reference (`artifact_filename`, `artifact_version`, `sha256`).

### `TOOL-PRIN-005` — Zero-Hallucination & Grounded Verification
No tool MAY fabricate regulatory identifiers, article numbers, vigência statuses, or Google Cloud product names. Every regulatory citation returned by `TOOL-001` or `TOOL-002` MUST carry an immutable provenance identifier (`chunk_id` in `TOOL-001`, `source_id` in `TOOL-002`), `citation_key`, and `canonical_url` (when available). `TOOL-008` MUST reject any draft citation absent from grounded session evidence (`temp:specialist_findings`), and `TOOL-009` MUST refuse to set `tool_context.actions.escalate = True` unless `temp:verifier_verdict == "PASS"`.

### `TOOL-PRIN-006` — Zero-Trust SSRF-Hardened Egress
All outbound non-GCP HTTP requests MUST execute through a single `SafeHttpClient` wrapper enforcing:
- HTTPS (`https://`) scheme only; plain HTTP is rejected.
- Exact hostname allowlist (`www.bcb.gov.br` in v1); wildcard suffix matching is forbidden.
- Post-DNS IP validation rejecting RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 (`100.64.0.0/10`), loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), and unspecified/multicast ranges.
- Automatic redirect following disabled (`follow_redirects=False`).
- Strict connect (`2,000 ms`) and total request (`5,000 ms`) timeouts and hard response body limit (`2,097,152` bytes / 2 MiB).
- Inbound user/agent-provided arbitrary URLs MUST NEVER be passed to HTTP clients; URLs are constructed exclusively from allowlisted base URLs and validated typed parameters.

### `TOOL-PRIN-007` — Pure Advisory Isolation
Tool schemas MUST NOT contain fields for GCP project IDs to scan, IAM credentials, OAuth tokens, Terraform state, or customer PII beyond optional institutional metadata (institution category, segment, roles). Any secret-like pattern detected in tool inputs MUST be redacted before logging and rejected if placed in persisted profile fields.

### `TOOL-PRIN-008` — Idempotency, Consent Enforcement & State Hygiene
Read tools MUST NOT mutate `user:*` or `app:*` state. User profile writes (`TOOL-007`) MUST require explicit LGPD consent (`user:memory_consent is True`) for cross-session persistence, support optimistic concurrency via `profile_version`, and record UTC audit timestamps.

---

## 2. Tool Ownership & Permission Matrix

### 2.1 ADK `BaseToolset` Architecture

The 9 canonical tools are partitioned into four domain-aligned ADK `BaseToolset` subclasses (`google.adk.tools.base_toolset.BaseToolset`). Each toolset:
1. Accepts `tool_filter: Optional[Union[ToolPredicate, list[str]]] = None` and `tool_name_prefix: Optional[str] = None` in `__init__` and forwards them to `super().__init__(...)`.
2. Implements `async def get_tools(self, readonly_context: Optional[ReadonlyContext] = None) -> list[BaseTool]` to expose only authorized tools for the calling agent/context.
3. Implements `async def close(self) -> None` to deterministically close shared `httpx.AsyncClient` pools and GCP client transports on runner shutdown.

| Toolset Class | Module Path | Managed Resources | Owned Canonical Tools |
| :--- | :--- | :--- | :--- |
| `RegulatoryResearchToolset` | `src/bacen_helper_agent/tools/regulatory_toolset.py` | Vertex AI RAG/Search client, `SafeHttpClient` (`www.bcb.gov.br`), rules catalog | `TOOL-001`, `TOOL-002`, `TOOL-003` |
| `GcpComplianceMappingToolset` | `src/bacen_helper_agent/tools/gcp_mapping_toolset.py` | Immutable in-memory versioned BACEN-to-GCP control catalog | `TOOL-004`, `TOOL-005` |
| `InstitutionProfileToolset` | `src/bacen_helper_agent/tools/profile_toolset.py` | ADK `ToolContext.state` (`user:*`) + consent guard | `TOOL-006`, `TOOL-007` |
| `VerificationControlToolset` | `src/bacen_helper_agent/tools/verification_toolset.py` | Grounding verifier engine + ADK `EventActions` escalator | `TOOL-008`, `TOOL-009` |

### 2.2 Canonical Permission, SLA & Resilience Matrix

| Tool ID | Canonical Tool Name | Owning `BaseToolset` | Allowed Calling Agent(s) | Read / Write Class | Idempotent | Timeout SLA (Connect / Total) | Retry / CB Policy | External Network Egress |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `TOOL-001` | `search_bacen_regulations` | `RegulatoryResearchToolset` | `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist` | `READ_ONLY` (+ `temp:*` evidence append) | Yes | 1,000 ms / 4,000 ms | `POL-RETRY-FAST` / `POL-CB-VERTEX-RAG` | GCP Internal (PSC — Vertex AI) |
| `TOOL-002` | `lookup_bcb_normativo_live` | `RegulatoryResearchToolset` | `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `citation_vigencia_verifier` | `READ_ONLY` (+ `temp:*` evidence append) | Yes | 2,000 ms / 5,000 ms | `POL-RETRY-EXTERNAL` / `POL-CB-BCB-LIVE` | External Allowlist (`www.bcb.gov.br:443`) |
| `TOOL-003` | `check_normative_applicability` | `RegulatoryResearchToolset` | `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `gcp_architect_mapper` | `READ_ONLY` | Yes | N/A / 500 ms (local) | `POL-RETRY-NONE` / None | None (in-process) |
| `TOOL-004` | `get_gcp_control_mapping` | `GcpComplianceMappingToolset` | `gcp_architect_mapper` | `READ_ONLY` (+ `active_gcp_services` merge) | Yes | N/A / 500 ms (local) | `POL-RETRY-NONE` / None | None (in-process) |
| `TOOL-005` | `generate_compliance_matrix` | `GcpComplianceMappingToolset` | `gcp_architect_mapper` | `ARTIFACT_WRITE_SESSION` | Yes (deterministic content hash; versioned artifact) | 1,000 ms / 3,000 ms | `POL-RETRY-FAST` (artifact save only) / None | GCP Internal (PSC — GCS Artifact Store) |
| `TOOL-006` | `get_institution_profile` | `InstitutionProfileToolset` | `intake_router_agent`, `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `gcp_architect_mapper` | `READ_ONLY` | Yes | N/A / 500 ms | `POL-RETRY-NONE` / None | None (ADK Session State) |
| `TOOL-007` | `update_institution_profile` | `InstitutionProfileToolset` | `intake_router_agent` | `STATE_WRITE_USER` | Yes (optimistic versioned upsert) | N/A / 1,000 ms | `POL-RETRY-NONE` / None | None (ADK Session State) |
| `TOOL-008` | `verify_citations_and_vigencia` | `VerificationControlToolset` | `citation_vigencia_verifier` | `STATE_WRITE_TEMP` | Yes | N/A / 1,500 ms | `POL-RETRY-NONE` / None | None (reads `temp:*` & local catalog) |
| `TOOL-009` | `approve_and_exit_verification` | `VerificationControlToolset` | `citation_vigencia_verifier` | `CONTROL_FLOW_ESCALATE` | Yes | N/A / 200 ms | `POL-RETRY-NONE` / None | None (in-process) |

### 2.3 Zero-Tool Agents & State Write Boundary (Strict Least Privilege)

- `bacen_helper_root`: Custom ADK root orchestration workflow agent (`BaseAgent`); holds **zero** direct tools.
- `response_refiner`: Executes inside `verification_refinement_loop`; holds **zero** tools. It MUST revise `temp:draft_response` strictly using `temp:verifier_feedback`, `temp:specialist_findings`, `temp:cited_normativos`, and `active_language` so that refinement cannot introduce unverified external claims.
- **Agent `output_key` vs. Tool State Writes**: `temp:intent_classification`, `temp:routed_domains`, `current_topic`, and `rolling_summary` are written by agent/lifecycle callbacks (`intake_router_agent` / session compactor), and `temp:draft_response` is written by `gcp_architect_mapper` / `response_refiner` via ADK `output_key`. All remaining tool-managed state transitions are specified explicitly in Section 3.

### 2.4 Runtime ACL Enforcement Pattern

```python
AGENT_TOOL_ACL: dict[str, frozenset[str]] = {
    "intake_router_agent": frozenset({
        "get_institution_profile",
        "update_institution_profile",
    }),
    "cyber_cloud_specialist": frozenset({
        "search_bacen_regulations",
        "lookup_bcb_normativo_live",
        "check_normative_applicability",
        "get_institution_profile",
    }),
    "pix_openfinance_specialist": frozenset({
        "search_bacen_regulations",
        "lookup_bcb_normativo_live",
        "check_normative_applicability",
        "get_institution_profile",
    }),
    "oprisk_bcm_lgpd_specialist": frozenset({
        "search_bacen_regulations",
        "lookup_bcb_normativo_live",
        "check_normative_applicability",
        "get_institution_profile",
    }),
    "gcp_architect_mapper": frozenset({
        "check_normative_applicability",
        "get_gcp_control_mapping",
        "generate_compliance_matrix",
        "get_institution_profile",
    }),
    "citation_vigencia_verifier": frozenset({
        "lookup_bcb_normativo_live",
        "verify_citations_and_vigencia",
        "approve_and_exit_verification",
    }),
    "response_refiner": frozenset(),
}
```

A shared ADK `before_tool_callback(tool, args, tool_context)` MUST check `tool.name in AGENT_TOOL_ACL.get(tool_context.agent_name, frozenset())`. If false, the callback MUST short-circuit execution by returning a serialized `ToolResult` with `status="error"` and `error.code="ERR_TOOL_UNAUTHORIZED"`.

---

## 3. Complete Tool Contracts (`TOOL-001` to `TOOL-009`)

All 9 tool return payloads are wrapped in the standardized `ToolResult[T]` envelope defined in Section 5. For clarity, each contract below defines its inner `Input` and `Data` (`T`) Pydantic v2 schemas.

### Shared Domain Enums (Imported Across Tool Contracts)

```python
from enum import StrEnum

class RegulatoryDomain(StrEnum):
    CYBER_CLOUD = "cyber_cloud"
    PIX = "pix"
    OPEN_FINANCE = "open_finance"
    OPRISK_BCM = "oprisk_bcm"
    LGPD_OVERLAP = "lgpd_overlap"

class NormativoType(StrEnum):
    RESOLUCAO_CMN = "Resolução CMN"
    RESOLUCAO_BCB = "Resolução BCB"
    RESOLUCAO_CONJUNTA = "Resolução Conjunta"
    INSTRUCAO_NORMATIVA_BCB = "Instrução Normativa BCB"
    CIRCULAR = "Circular"
    LEI_FEDERAL = "Lei Federal"
    RESOLUCAO_ANPD = "Resolução CD/ANPD"

class VigenciaStatus(StrEnum):
    VIGENTE = "vigente"
    VIGENTE_COM_ALTERACOES = "vigente_com_alteracoes"
    REVOGADO = "revogado"
    REVOGADO_PARCIALMENTE = "revogado_parcialmente"
    VACATIO_LEGIS = "vacatio_legis"
    UNVERIFIED_SNAPSHOT = "unverified_snapshot"

class InstitutionType(StrEnum):
    BANCO_COMERCIAL = "banco_comercial"
    BANCO_MULTIPLO = "banco_multiplo"
    BANCO_DIGITAL = "banco_digital"
    INSTITUICAO_DE_PAGAMENTO = "instituicao_de_pagamento"
    SCD = "scd"
    SEP = "sep"
    COOPERATIVA_CREDITO = "cooperativa_credito"
    CORRETORA_DTVM = "corretora_dtvm"
    FINTECH_PARCEIRA = "fintech_parceira"
    OTHER = "other"

class BcbSegment(StrEnum):
    S1 = "S1"
    S2 = "S2"
    S3 = "S3"
    S4 = "S4"
    S5 = "S5"
    NA = "NA"

class LanguageCode(StrEnum):
    PT_BR = "pt-BR"
    EN = "en"
```

---

### `TOOL-001`: `search_bacen_regulations`

- **Owning Toolset**: `RegulatoryResearchToolset`
- **Allowed Agents**: `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`
- **Purpose**: Execute hybrid (dense vector + BM25 lexical) retrieval over the curated, versioned BACEN/CMN/LGPD regulatory corpus hosted on Vertex AI RAG Engine / Vertex AI Search.
- **Side Effects**: Read-only against Vertex AI; appends retrieved chunk evidence records (`citation_key`, `normativo_id`, `vigencia_status`, `corpus_version`) to `temp:specialist_findings` for downstream deterministic verification.
- **State Interactions**:
  - **Reads**: `app:corpus_version`, `temp:routed_domains`, `active_language`
  - **Writes**: `temp:specialist_findings` (append-only evidence entries, keyed by `agent_name`)

#### Input Schema (Pydantic v2)

```python
from pydantic import BaseModel, ConfigDict, Field

class SearchBacenRegulationsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        min_length=3,
        max_length=500,
        description="Focused regulatory search query in PT-BR or EN (e.g., 'requisitos contratacao computacao em nuvem exterior CMN 4893').",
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
        description="If false, excludes chunks tagged as revoked unless explicitly investigating historical transitions.",
    )
    top_k: int = Field(
        default=5,
        ge=1,
        le=10,
        description="Maximum number of ranked regulatory excerpts to return.",
    )
    offset: int = Field(
        default=0,
        ge=0,
        le=50,
        description="Pagination offset for progressive disclosure.",
    )
```

**Input Example**:
```json
{
  "query": "requisitos de seguranca e localizacao de dados para contratacao de nuvem no exterior",
  "domains": ["cyber_cloud"],
  "normativo_types": ["Resolução CMN", "Resolução BCB"],
  "include_revoked": false,
  "top_k": 5,
  "offset": 0
}
```

#### Output Schema (Pydantic v2)

```python
class RegulationChunk(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(max_length=64)
    citation_key: str = Field(
        max_length=128,
        description="Canonical short citation (e.g., 'Resolução CMN nº 4.893/2021, Art. 16').",
    )
    normativo_type: NormativoType
    normativo_number: str = Field(max_length=16)
    publication_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    article_ref: str | None = Field(default=None, max_length=64)
    domain: RegulatoryDomain
    vigencia_snapshot: VigenciaStatus
    relevance_score: float = Field(ge=0.0, le=1.0)
    excerpt: str = Field(
        max_length=600,
        description="Token-bounded verbatim regulatory excerpt in official PT-BR.",
    )
    canonical_url: str = Field(max_length=256)

class SearchBacenRegulationsOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    corpus_version: str = Field(max_length=64)
    corpus_snapshot_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    total_candidates: int = Field(ge=0)
    has_more: bool
    next_offset: int | None = Field(default=None, ge=1, le=50)
    chunks: list[RegulationChunk] = Field(max_length=10)
```

- **Max Payload Bounds**: Maximum `10` chunks per call; `<= 600` chars per excerpt; total serialized response MUST NOT exceed `16,384` bytes (16 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "corpus_version": "bacen-corpus-2026.12.01",
  "corpus_snapshot_date": "2026-12-01",
  "total_candidates": 14,
  "has_more": true,
  "next_offset": 5,
  "chunks": [
    {
      "chunk_id": "cmn-4893-2021-art16-p1",
      "citation_key": "Resolução CMN nº 4.893/2021, Art. 16",
      "normativo_type": "Resolução CMN",
      "normativo_number": "4893",
      "publication_date": "2021-02-26",
      "article_ref": "Art. 16, caput e incisos I-IV",
      "domain": "cyber_cloud",
      "vigencia_snapshot": "vigente_com_alteracoes",
      "relevance_score": 0.94,
      "excerpt": "Art. 16. A contratação de serviços relevantes de processamento, armazenamento de dados e de computação em nuvem prestados no exterior deve observar os seguintes requisitos: I - existência de convênio para troca de informações entre o Banco Central do Brasil e as autoridades supervisoras dos países onde os serviços poderão ser prestados...",
      "canonical_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893"
    }
  ]
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_TIMEOUT`, `ERR_UPSTREAM_UNAVAILABLE`, `ERR_RATE_LIMITED`, `ERR_TOOL_UNAUTHORIZED`.
- **Degraded / Fallback**: If Vertex AI RAG / Search circuit breaker (`POL-CB-VERTEX-RAG`) is `OPEN`, the tool MUST fall back to the local bundled compact BM25 index (containing core summaries and article anchors for the v1 scope) and return `status="degraded"` with `source_mode="local_bm25_fallback"`. If no chunks match, return `status="ok"` with `chunks=[]` (never raise `ERR_NORMATIVO_NOT_FOUND` on empty semantic search).
- **Caching / TTL**: In-memory LRU + Redis/Memorystore (optional on Cloud Run) keyed by `sha256(corpus_version + normalized_input_json)`, TTL `300 s`.

#### EARS Acceptance Criteria
- `EARS-T001-1`: WHEN a specialist agent invokes `search_bacen_regulations` with `top_k > 10` or `query` shorter than 3 characters, THE SYSTEM SHALL reject the call before calling Vertex AI and return `status="error"` with `error.code="ERR_SCHEMA_VALIDATION"`.
- `EARS-T001-2`: WHEN `include_revoked` is `false`, THE SYSTEM SHALL filter out all chunks whose `vigencia_snapshot` equals `revogado`.
- `EARS-T001-3`: WHEN `search_bacen_regulations` returns chunks, THE SYSTEM SHALL truncate every `excerpt` to at most 600 characters on a word boundary and append the citation metadata to `temp:specialist_findings`.
- `EARS-T001-4`: IF the Vertex AI Search backend times out after retries or `POL-CB-VERTEX-RAG` is `OPEN`, THEN THE SYSTEM SHALL execute the bundled local BM25 fallback index and return `status="degraded"`.

---

### `TOOL-002`: `lookup_bcb_normativo_live`

- **Owning Toolset**: `RegulatoryResearchToolset`
- **Allowed Agents**: `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `citation_vigencia_verifier`
- **Purpose**: Query the public Banco Central do Brasil (*SiteBCB* Normativos) API over SSRF-hardened HTTPS to retrieve authoritative live vigência status, revocation flags, publication dates, and amendment links (*vínculos*) for a specific normativo.
- **Side Effects**: External read-only HTTPS GET to `www.bcb.gov.br`; records live verification outcome in `temp:specialist_findings` (and updates verification cache for `temp:cited_normativos`).
- **State Interactions**:
  - **Reads**: `app:corpus_version`
  - **Writes**: `temp:specialist_findings` (appends/updates `live_vigencia_records`)

#### Upstream BCB Endpoint Integration Contract
The adapter targets the public SiteBCB portal JSON endpoints on host `www.bcb.gov.br` (allowlisted):
1. **Primary Metadata / Full Normativo Lookup**:
   `GET https://www.bcb.gov.br/api/servico/sitebcb/normativos/normativo?p1={url_encoded_tipo}&p2={numero}`
   Expected upstream fields parsed defensively: `conteudo.Tipo`, `conteudo.Numero`, `conteudo.DataTexto` / `conteudo.DataPublicacao`, `conteudo.Assunto`, `conteudo.Situacao`, `conteudo.Revogado`, `conteudo.Vinculos[]`.
2. **Secondary Search Endpoint (when exact lookup returns empty or disambiguation is needed)**:
   `GET https://www.bcb.gov.br/api/servico/sitebcb/buscanormas?querytext={encoded_query}&rowlimit=5&startrow=0`
3. **Canonical Human Citation Link (deterministic)**:
   `https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo={url_encoded_tipo}&numero={numero}`

Because `www.bcb.gov.br/api/servico/sitebcb/*` are public portal backend endpoints without a formal OpenAPI SLA, the adapter MUST isolate upstream JSON parsing behind a dedicated `BcbSiteApiAdapter` with schema-drift detection: if HTTP 200 returns unexpected HTML/WAF challenge or altered JSON keys, treat as `ERR_UPSTREAM_UNAVAILABLE` and trigger the deterministic corpus-snapshot fallback.

#### Input Schema (Pydantic v2)

```python
class LookupBcbNormativoLiveInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    normativo_type: NormativoType = Field(
        description="Official BCB/CMN normative type (e.g., 'Resolução CMN', 'Resolução BCB').",
    )
    normativo_number: str = Field(
        pattern=r"^[0-9]{1,6}$",
        description="Numeric normativo identifier stripped of thousands separators and year (e.g., '4893', '85', '1').",
    )
    year: int | None = Field(
        default=None,
        ge=1964,
        le=2035,
        description="Optional publication year to disambiguate colliding numbers (e.g., Resolução BCB 1/2020 vs Resolução Conjunta 1/2020).",
    )
    include_vinculos: bool = Field(
        default=True,
        description="Include amending, amended, and revoking normative links (vínculos).",
    )
```

**Input Example**:
```json
{
  "normativo_type": "Resolução CMN",
  "normativo_number": "4893",
  "year": 2021,
  "include_vinculos": true
}
```

#### Output Schema (Pydantic v2)

```python
class NormativoVinculo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relation_type: str = Field(
        max_length=40,
        description="Relationship label (e.g., 'alterado_por', 'altera', 'revogado_por', 'revoga', 'regulamenta').",
    )
    related_normativo: str = Field(max_length=128)
    effective_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")

class LookupBcbNormativoLiveOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(
        max_length=80,
        description="Deterministic provenance key (e.g., 'bcb-live:cmn:4893' or 'corpus-snap:cmn:4893').",
    )
    citation_key: str = Field(max_length=128)
    normativo_type: NormativoType
    normativo_number: str = Field(max_length=16)
    publication_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    subject_summary: str = Field(max_length=500)
    vigencia_status: VigenciaStatus
    is_revoked: bool
    revoked_by: str | None = Field(default=None, max_length=128)
    vinculos: list[NormativoVinculo] = Field(default_factory=list, max_length=20)
    canonical_url: str = Field(max_length=256)
    live_verification_performed: bool
    verified_at_utc: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    staleness_warning: str | None = Field(
        default=None,
        max_length=300,
        description="Populated whenever live_verification_performed is false (e.g., VPC-SC air-gapped fallback).",
    )
```

- **Max Payload Bounds**: At most `20` `vinculos`, `subject_summary <= 500` chars; total serialized payload MUST NOT exceed `8,192` bytes (8 KiB). Full normative HTML/body text MUST NEVER be returned by this tool.

**Output Example (`data` inside `ToolResult`, live mode)**:
```json
{
  "source_id": "bcb-live:cmn:4893",
  "citation_key": "Resolução CMN nº 4.893/2021",
  "normativo_type": "Resolução CMN",
  "normativo_number": "4893",
  "publication_date": "2021-02-26",
  "subject_summary": "Dispõe sobre a política de segurança cibernética e sobre os requisitos para a contratação de serviços de processamento e armazenamento de dados e de computação em nuvem.",
  "vigencia_status": "vigente_com_alteracoes",
  "is_revoked": false,
  "revoked_by": null,
  "vinculos": [
    {
      "relation_type": "revoga",
      "related_normativo": "Resolução CMN nº 4.658/2018",
      "effective_date": "2021-07-01"
    }
  ],
  "canonical_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893",
  "live_verification_performed": true,
  "verified_at_utc": "2026-12-29T12:30:00Z",
  "staleness_warning": null
}
```

#### Error Codes, VPC-SC Air-Gapped Degraded Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_NORMATIVO_NOT_FOUND`, `ERR_TIMEOUT`, `ERR_UPSTREAM_UNAVAILABLE`, `ERR_RATE_LIMITED`, `ERR_SSRF_BLOCKED`, `ERR_PAYLOAD_TOO_LARGE`.
- **VPC-SC / Air-Gapped / Outage Degraded Fallback**:
  1. When `EGRESS_LIVE_BCB_ENABLED=false` (VPC-SC air-gapped deployment), or DNS/TLS/HTTP fails after `POL-RETRY-EXTERNAL`, or `POL-CB-BCB-LIVE` is `OPEN`:
     - The tool MUST query the local bundled normativo vigência manifest bundled with `app:corpus_version`.
     - If found in the snapshot manifest, return `ToolResult(status="degraded", data=...)` with `live_verification_performed=false`, `vigencia_status` set to snapshot value (or `unverified_snapshot` if older than 90 days), `metadata.source_mode="corpus_snapshot_fallback"`, and a non-null `staleness_warning` citing `app:corpus_version` and `corpus_snapshot_date`.
     - If NOT found in either live API (when reachable) or local manifest, return `status="error"` with `error.code="ERR_NORMATIVO_NOT_FOUND"`.
  2. When `normativo_type` is `Lei Federal` or `Resolução CD/ANPD`, the tool MUST bypass `www.bcb.gov.br` (which does not index federal statutes/ANPD acts as BCB normativos) and resolve deterministically from the curated LGPD/ANPD metadata manifest with `metadata.source_mode="curated_statutory_manifest"`.
- **Caching / TTL**: Positive live results cached for `6 hours` (`21,600 s`) keyed by `(normativo_type, normativo_number, year)`; negative `404` / not-found results cached for `15 minutes` (`900 s`).

#### EARS Acceptance Criteria
- `EARS-T002-1`: WHEN `lookup_bcb_normativo_live` executes an outbound request, THE SYSTEM SHALL route it exclusively through `SafeHttpClient` to host `www.bcb.gov.br` over TLS 1.2+ with `follow_redirects=False`.
- `EARS-T002-2`: IF the environment operates under VPC-SC without public internet egress OR `POL-CB-BCB-LIVE` is `OPEN` OR `www.bcb.gov.br` returns a timeout/5xx/WAF HTML page, THEN THE SYSTEM SHALL return `status="degraded"` populated from the local `app:corpus_version` manifest with `live_verification_performed=false` and a non-empty `staleness_warning`.
- `EARS-T002-3`: WHEN a requested normativo does not exist in `www.bcb.gov.br` (live) and does not exist in the local manifest, THE SYSTEM SHALL return `status="error"` with `error.code="ERR_NORMATIVO_NOT_FOUND"`.
- `EARS-T002-4`: WHEN `normativo_number` contains non-digit characters (such as URL path segments `../`, query injection `&`, or dots), THE SYSTEM SHALL reject the input with `ERR_SCHEMA_VALIDATION` prior to URL construction.

---

### `TOOL-003`: `check_normative_applicability`

- **Owning Toolset**: `RegulatoryResearchToolset`
- **Allowed Agents**: `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `gcp_architect_mapper`
- **Purpose**: Execute a deterministic regulatory applicability rules engine determining which BACEN/CMN/LGPD normativos apply (mandatory, conditional, or not applicable) given an institution's type, prudential segment (`S1`–`S5`), Pix/Open Finance roles, and cloud deployment topology (e.g., data processed in Brazil vs. abroad, relevant cloud service).
- **Side Effects**: None (pure deterministic function).
- **State Interactions**:
  - **Reads**: `user:institution_profile` (used as fallback defaults when optional parameters are omitted), `app:control_catalog_version`
  - **Writes**: None

#### Input Schema (Pydantic v2)

```python
class CloudTopologyScope(StrEnum):
    BRAZIL_ONLY = "brazil_only"
    CROSS_BORDER = "cross_border"
    HYBRID_ONPREM_CLOUD = "hybrid_onprem_cloud"
    UNSPECIFIED = "unspecified"

class CheckNormativeApplicabilityInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    institution_type: InstitutionType = Field(
        description="Regulated entity classification under SFN/SPB.",
    )
    bcb_segment: BcbSegment = Field(
        default=BcbSegment.NA,
        description="Prudential segmentation per Resolução CMN 4.553/2017 (S1-S5) or NA for non-segmented IPs/partners.",
    )
    is_bcb_authorized: bool = Field(
        default=True,
        description="Whether the entity holds direct BCB authorization to operate.",
    )
    pix_role: str = Field(
        default="none",
        pattern=r"^(participante_direto|participante_indireto|psp_recebedor|none)$",
    )
    open_finance_role: str = Field(
        default="none",
        pattern=r"^(transmissora|receptora|itp|both|none)$",
    )
    cloud_topology: CloudTopologyScope = Field(
        default=CloudTopologyScope.UNSPECIFIED,
    )
    relevant_cloud_service: bool = Field(
        default=True,
        description="Whether the workload qualifies as 'serviço relevante' of data processing, storage, or cloud computing.",
    )
    handles_personal_data: bool = Field(
        default=True,
        description="Whether the workload processes personal data subject to LGPD.",
    )
    candidate_domains: list[RegulatoryDomain] = Field(
        default_factory=list,
        max_length=5,
        description="Optional domain filter; empty evaluates all v1 domains.",
    )
```

**Input Example**:
```json
{
  "institution_type": "instituicao_de_pagamento",
  "bcb_segment": "NA",
  "is_bcb_authorized": true,
  "pix_role": "participante_direto",
  "open_finance_role": "none",
  "cloud_topology": "cross_border",
  "relevant_cloud_service": true,
  "handles_personal_data": true,
  "candidate_domains": ["cyber_cloud", "pix"]
}
```

#### Output Schema (Pydantic v2)

```python
class ApplicabilityVerdict(StrEnum):
    APPLICABLE = "applicable"
    CONDITIONALLY_APPLICABLE = "conditionally_applicable"
    NOT_APPLICABLE = "not_applicable"

class NormativeApplicabilityItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    citation_key: str = Field(max_length=128)
    domain: RegulatoryDomain
    verdict: ApplicabilityVerdict
    rule_id: str = Field(max_length=48, description="Deterministic rule identifier (e.g., 'RULE-CYBER-IP-BCB85').")
    rationale: str = Field(max_length=350)
    key_triggers: list[str] = Field(max_length=6)
    required_actions_summary: list[str] = Field(default_factory=list, max_length=6)

class CheckNormativeApplicabilityOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules_version: str = Field(max_length=64)
    profile_assumptions: list[str] = Field(
        default_factory=list,
        max_length=8,
        description="Explicitly lists any defaulted attributes (e.g., bcb_segment=NA) used during evaluation.",
    )
    evaluations: list[NormativeApplicabilityItem] = Field(max_length=25)
```

- **Max Payload Bounds**: Maximum `25` evaluations; total serialized payload MUST NOT exceed `12,288` bytes (12 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "rules_version": "applicability-rules-1.0.0",
  "profile_assumptions": ["is_bcb_authorized=true", "relevant_cloud_service=true"],
  "evaluations": [
    {
      "citation_key": "Resolução BCB nº 85/2021",
      "domain": "cyber_cloud",
      "verdict": "applicable",
      "rule_id": "RULE-CYBER-IP-BCB85",
      "rationale": "Instituições de Pagamento autorizadas pelo BCB submetem-se à Resolução BCB nº 85/2021 (e não à Resolução CMN nº 4.893/2021) para política de segurança cibernética e contratação de computação em nuvem.",
      "key_triggers": ["institution_type=instituicao_de_pagamento", "is_bcb_authorized=true", "cloud_topology=cross_border"],
      "required_actions_summary": [
        "Comunicação prévia ao BCB para contratação de serviços relevantes no exterior",
        "Verificação de convênio de troca de informações com autoridade supervisora estrangeira",
        "Definição de países/regiões e alternativas de continuidade de negócios"
      ]
    },
    {
      "citation_key": "Resolução CMN nº 4.893/2021",
      "domain": "cyber_cloud",
      "verdict": "not_applicable",
      "rule_id": "RULE-CYBER-IF-CMN4893",
      "rationale": "Aplica-se a instituições financeiras e demais instituições autorizadas pelo BCB reguladas pelo CMN; para IPs autorizadas vigora a Resolução BCB nº 85/2021.",
      "key_triggers": ["institution_type=instituicao_de_pagamento"],
      "required_actions_summary": []
    }
  ]
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_TOOL_UNAUTHORIZED`, `ERR_INTERNAL`.
- **Degraded / Fallback**: Pure in-process rules table; never depends on external network. If an institution profile is incomplete, defaults MUST be recorded in `profile_assumptions`.
- **Caching / TTL**: Deterministic pure function; in-process memoization (`maxsize=256`) per `rules_version`.

#### EARS Acceptance Criteria
- `EARS-T003-1`: WHEN `institution_type="instituicao_de_pagamento"` and `is_bcb_authorized=true`, THE SYSTEM SHALL classify `Resolução BCB nº 85/2021` as `applicable` and `Resolução CMN nº 4.893/2021` as `not_applicable`.
- `EARS-T003-2`: WHEN `institution_type` is a CMN-regulated financial institution (`banco_comercial`, `banco_multiplo`, `banco_digital`, `scd`, `sep`, `cooperativa_credito`, `corretora_dtvm`), THE SYSTEM SHALL classify `Resolução CMN nº 4.893/2021` as `applicable` and `Resolução BCB nº 85/2021` as `not_applicable`.
- `EARS-T003-3`: WHEN `cloud_topology="cross_border"` and `relevant_cloud_service=true`, THE SYSTEM SHALL include cross-border supervisory agreement (*convênio*) and BCB prior notification triggers in `required_actions_summary`.
- `EARS-T003-4`: WHEN `institution_type="fintech_parceira"` and `is_bcb_authorized=false`, THE SYSTEM SHALL mark direct BCB regulations as `conditionally_applicable` via third-party/subcontracting pass-through obligations from the sponsoring regulated institution.

---

### `TOOL-004`: `get_gcp_control_mapping`

- **Owning Toolset**: `GcpComplianceMappingToolset`
- **Allowed Agents**: `gcp_architect_mapper`
- **Purpose**: Query the versioned, curated BACEN-to-GCP Structured Control Matrix to retrieve verified Google Cloud services, architectural control patterns, shared-responsibility boundaries, and audit evidence artifacts mapped to specific regulatory citations or control objectives.
- **Side Effects**: Merges matched canonical GCP service names into session-scoped `active_gcp_services` state (deduplicated, capped at 30 entries).
- **State Interactions**:
  - **Reads**: `app:control_catalog_version`, `active_gcp_services`
  - **Writes**: `active_gcp_services` (union of matched canonical GCP service slugs)

#### Input Schema (Pydantic v2)

```python
class ControlCategory(StrEnum):
    DATA_RESIDENCY = "data_residency"
    ENCRYPTION_KMS = "encryption_kms"
    IAM_ACCESS = "iam_access"
    NETWORK_PERIMETER = "network_perimeter"
    LOGGING_AUDIT = "logging_audit"
    INCIDENT_RESPONSE = "incident_response"
    BCM_DR = "bcm_dr"
    API_SECURITY_MTLS = "api_security_mtls"
    THIRD_PARTY_GOVERNANCE = "third_party_governance"
    PRIVACY_LGPD = "privacy_lgpd"

class GetGcpControlMappingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    normativo_citations: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Normalized citation identifiers or normativo keys (e.g., 'CMN_4893_ART_16', 'BCB_85_ART_15', 'PIX_MSEC_MTLS').",
    )
    domains: list[RegulatoryDomain] = Field(
        default_factory=list,
        max_length=5,
    )
    control_categories: list[ControlCategory] = Field(
        default_factory=list,
        max_length=10,
    )
    gcp_services_filter: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Optional filter restricting mappings to specific canonical GCP service slugs (e.g., 'cloud-kms', 'vpc-service-controls').",
    )
    brazil_residency_priority: bool = Field(
        default=True,
        description="Prioritize southamerica-east1 (São Paulo) residency-capable controls and Org Policy constraints.",
    )
    limit: int = Field(default=10, ge=1, le=20)
    offset: int = Field(default=0, ge=0, le=100)
```

**Input Example**:
```json
{
  "normativo_citations": ["CMN_4893_ART_16", "CMN_4893_ART_3"],
  "domains": ["cyber_cloud"],
  "control_categories": ["data_residency", "encryption_kms", "network_perimeter"],
  "brazil_residency_priority": true,
  "limit": 10,
  "offset": 0
}
```

#### Output Schema (Pydantic v2)

```python
class SharedResponsibilityOwner(StrEnum):
    CUSTOMER = "customer"
    SHARED = "shared"
    GOOGLE_CLOUD = "google_cloud"

class GcpControlMappingItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_id: str = Field(pattern=r"^CTL-[A-Z0-9-]+$", max_length=40)
    citation_key: str = Field(max_length=128)
    domain: RegulatoryDomain
    category: ControlCategory
    regulatory_obligation_summary: str = Field(max_length=350)
    gcp_services: list[str] = Field(min_length=1, max_length=6)
    control_implementation_pattern: str = Field(max_length=450)
    org_policy_or_config_example: str | None = Field(default=None, max_length=250)
    southamerica_east1_supported: bool
    shared_responsibility: SharedResponsibilityOwner
    audit_evidence_artifacts: list[str] = Field(min_length=1, max_length=5)
    reference_doc_url: str = Field(max_length=256)

class GetGcpControlMappingOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_catalog_version: str = Field(max_length=64)
    total_matches: int = Field(ge=0)
    has_more: bool
    next_offset: int | None = Field(default=None, ge=1, le=100)
    mappings: list[GcpControlMappingItem] = Field(max_length=20)
```

- **Max Payload Bounds**: At most `20` mappings per call; total serialized payload MUST NOT exceed `20,480` bytes (20 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "control_catalog_version": "gcp-bacen-catalog-2026.12.01",
  "total_matches": 6,
  "has_more": false,
  "next_offset": null,
  "mappings": [
    {
      "control_id": "CTL-CYBER-RESIDENCY-001",
      "citation_key": "Resolução CMN nº 4.893/2021, Art. 16",
      "domain": "cyber_cloud",
      "category": "data_residency",
      "regulatory_obligation_summary": "Definir previamente os países e regiões onde os dados podem ser armazenados e processados, observando requisitos de supervisão do BCB.",
      "gcp_services": ["Organization Policy Service", "Assured Workloads", "Cloud KMS"],
      "control_implementation_pattern": "Enforce constraints/gcp.resourceLocations restricted to in:southamerica-east1-locations at folder or project hierarchy and pair with CMEK keys pinned to southamerica-east1.",
      "org_policy_or_config_example": "constraints/gcp.resourceLocations: allowed_values=['in:southamerica-east1-locations']",
      "southamerica_east1_supported": true,
      "shared_responsibility": "customer",
      "audit_evidence_artifacts": [
        "Effective Organization Policy export JSON",
        "Cloud Asset Inventory resource location snapshot",
        "Cloud Audit Logs (Admin Activity) for policy changes"
      ],
      "reference_doc_url": "https://cloud.google.com/resource-manager/docs/organization-policy/defining-locations"
    }
  ]
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_TOOL_UNAUTHORIZED`, `ERR_INTERNAL`.
- **Degraded / Fallback**: Catalog is bundled as an immutable signed JSON/YAML artifact validated at container startup; if a specific `normativo_citation` has no exact article match, the tool MUST fall back to domain + category matching and set `status="degraded"` with `source_mode="domain_category_fallback"` rather than inventing controls.
- **Caching / TTL**: Loaded into immutable in-memory index at startup (`app:control_catalog_version`); zero network latency.

#### EARS Acceptance Criteria
- `EARS-T004-1`: WHEN `get_gcp_control_mapping` is called with empty `normativo_citations`, empty `domains`, AND empty `control_categories`, THE SYSTEM SHALL reject the call with `ERR_SCHEMA_VALIDATION` to prevent unfiltered full-catalog dumps.
- `EARS-T004-2`: WHEN `brazil_residency_priority=true`, THE SYSTEM SHALL rank controls with `southamerica_east1_supported=true` ahead of multi-region/global-only controls.
- `EARS-T004-3`: WHEN mappings are returned, THE SYSTEM SHALL merge matched canonical GCP service names into `active_gcp_services` in session state without exceeding 30 deduplicated entries.
- `EARS-T004-4`: WHEN an unrecognized GCP service slug is provided in `gcp_services_filter`, THE SYSTEM SHALL return `mappings=[]` and `status="ok"` rather than hallucinating a service mapping.

---

### `TOOL-005`: `generate_compliance_matrix`

- **Owning Toolset**: `GcpComplianceMappingToolset`
- **Allowed Agents**: `gcp_architect_mapper`
- **Purpose**: Deterministically assemble a structured BACEN-to-GCP Compliance Traceability Matrix (in Markdown, CSV, or JSON format) from verified `control_id` records in `app:control_catalog_version`. Implements progressive disclosure: returns concise inline Markdown for small matrices and automatically offloads large matrices to the ADK Artifact Service.
- **Side Effects**: May invoke `await tool_context.save_artifact(filename=..., artifact=types.Part.from_data(...))` in session scope (`compliance_matrix_<short_hash>.<ext>`).
- **State Interactions**:
  - **Reads**: `app:control_catalog_version`, `active_language`, `user:institution_profile`
  - **Writes**: None directly to state (artifact metadata is returned in tool output and linked in response)

#### Input Schema (Pydantic v2)

```python
class MatrixFormat(StrEnum):
    MARKDOWN = "markdown"
    CSV = "csv"
    JSON = "json"

class GenerateComplianceMatrixInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(
        min_length=5,
        max_length=120,
        description="Human-readable matrix title in the active user language.",
    )
    control_ids: list[str] = Field(
        min_length=1,
        max_length=60,
        description="List of verified CTL-* identifiers retrieved from get_gcp_control_mapping.",
    )
    output_format: MatrixFormat = Field(default=MatrixFormat.MARKDOWN)
    language: LanguageCode = Field(default=LanguageCode.PT_BR)
    include_audit_evidence: bool = Field(default=True)
    include_shared_responsibility: bool = Field(default=True)
    force_artifact_export: bool = Field(
        default=False,
        description="Force saving full output as an ADK session artifact even when below inline threshold.",
    )
```

**Input Example**:
```json
{
  "title": "Matriz de Conformidade CMN 4.893/2021 — Computação em Nuvem GCP",
  "control_ids": ["CTL-CYBER-RESIDENCY-001", "CTL-CYBER-KMS-002", "CTL-CYBER-AUDIT-004"],
  "output_format": "markdown",
  "language": "pt-BR",
  "include_audit_evidence": true,
  "include_shared_responsibility": true,
  "force_artifact_export": false
}
```

#### Output Schema (Pydantic v2)

```python
class ArtifactReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_filename: str = Field(max_length=128)
    artifact_version: int = Field(ge=0)
    mime_type: str = Field(pattern=r"^(text/markdown|text/csv|application/json)$")
    byte_size: int = Field(ge=1)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

class GenerateComplianceMatrixOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    control_catalog_version: str = Field(max_length=64)
    row_count: int = Field(ge=1, le=60)
    missing_control_ids: list[str] = Field(
        default_factory=list,
        max_length=60,
        description="Any requested control_ids not present in the catalog (omitted from matrix, never fabricated).",
    )
    offloaded_to_artifact: bool
    inline_preview: str = Field(
        max_length=12288,
        description="Full matrix if <= 15 rows and <= 12 KiB; otherwise top-10 row preview with offload note.",
    )
    artifact: ArtifactReference | None = None
```

- **Max Payload Bounds**: Inline preview strictly capped at `12,288` UTF-8 bytes; matrices exceeding `15` rows OR `12,288` bytes OR with `force_artifact_export=true` MUST be offloaded to an ADK session artifact (max artifact size: `524,288` bytes / 512 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "control_catalog_version": "gcp-bacen-catalog-2026.12.01",
  "row_count": 3,
  "missing_control_ids": [],
  "offloaded_to_artifact": false,
  "inline_preview": "| Control ID | Normativo | Categoria | Serviços GCP | Responsabilidade | Evidência de Auditoria |\n|---|---|---|---|---|---|\n| CTL-CYBER-RESIDENCY-001 | Resolução CMN nº 4.893/2021, Art. 16 | data_residency | Organization Policy Service, Assured Workloads, Cloud KMS | customer | Effective Organization Policy export JSON; Cloud Asset Inventory snapshot |",
  "artifact": null
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_ARTIFACT_STORAGE_FAILED`, `ERR_TOOL_UNAUTHORIZED`, `ERR_INTERNAL`.
- **Degraded / Fallback**: If `tool_context.save_artifact(...)` fails after `POL-RETRY-FAST` (1 retry), the tool MUST NOT crash the turn; it returns `status="degraded"` with `offloaded_to_artifact=false`, `artifact=None`, and a truncated 10-row `inline_preview` with an explicit truncation notice. If ALL supplied `control_ids` are invalid/missing from the catalog, return `ERR_SCHEMA_VALIDATION`.
- **Caching / TTL**: Content-addressed deterministic output; no external cache needed.

#### EARS Acceptance Criteria
- `EARS-T005-1`: WHEN the rendered matrix contains more than `15` rows OR exceeds `12,288` UTF-8 bytes OR `force_artifact_export=true`, THE SYSTEM SHALL persist the complete matrix via `await tool_context.save_artifact(...)`, set `offloaded_to_artifact=true`, and cap `inline_preview` to the first 10 rows.
- `EARS-T005-2`: WHEN `control_ids` contains an unknown ID not present in `app:control_catalog_version`, THE SYSTEM SHALL omit that ID from matrix rows, report it in `missing_control_ids`, and MUST NOT synthesize placeholder rows.
- `EARS-T005-3`: WHEN `output_format="csv"`, THE SYSTEM SHALL neutralize spreadsheet formula injection by prefixing cells beginning with `=`, `+`, `-`, or `@` with a single quote (`'`).
- `EARS-T005-4`: IF `save_artifact` fails after retry, THEN THE SYSTEM SHALL return `status="degraded"` with the truncated 10-row `inline_preview` and `artifact=null`.

---

### `TOOL-006`: `get_institution_profile`

- **Owning Toolset**: `InstitutionProfileToolset`
- **Allowed Agents**: `intake_router_agent`, `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`, `gcp_architect_mapper`
- **Purpose**: Retrieve the authenticated user's institutional regulatory profile and language/consent preferences from ADK `user:*` state so routing, applicability checks, and GCP mappings reflect the caller's actual SFN/SPB classification without re-asking on every turn.
- **Side Effects**: None (read-only).
- **State Interactions**:
  - **Reads**: `user:institution_profile`, `user:preferred_language`, `user:memory_consent`, `active_language`
  - **Writes**: None

#### Input Schema (Pydantic v2)

```python
class GetInstitutionProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    include_consent_metadata: bool = Field(
        default=True,
        description="Include LGPD memory consent status and profile last-updated timestamp.",
    )
```

**Input Example**:
```json
{
  "include_consent_metadata": true
}
```

#### Output Schema (Pydantic v2)

```python
class InstitutionProfileData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    institution_type: InstitutionType | None = None
    bcb_segment: BcbSegment = BcbSegment.NA
    is_bcb_authorized: bool | None = None
    pix_role: str = Field(
        default="none",
        pattern=r"^(participante_direto|participante_indireto|psp_recebedor|none)$",
    )
    open_finance_role: str = Field(
        default="none",
        pattern=r"^(transmissora|receptora|itp|both|none)$",
    )
    data_residency_requirement: str = Field(
        default="unspecified",
        pattern=r"^(brazil_only|multi_region_with_br_primary|unspecified)$",
    )
    primary_gcp_workloads: list[str] = Field(default_factory=list, max_length=10)
    profile_version: int = Field(default=0, ge=0)
    updated_at_utc: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

class GetInstitutionProfileOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_exists: bool
    memory_consent_granted: bool
    consent_policy_version: str | None = Field(
        default=None,
        max_length=40,
        description="Populated when include_consent_metadata=true and consent has been recorded via API-004.",
    )
    preferred_language: LanguageCode
    profile: InstitutionProfileData
```

- **Max Payload Bounds**: Total serialized payload MUST NOT exceed `4,096` bytes (4 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "profile_exists": true,
  "memory_consent_granted": true,
  "consent_policy_version": "lgpd-notice-v1",
  "preferred_language": "pt-BR",
  "profile": {
    "institution_type": "instituicao_de_pagamento",
    "bcb_segment": "NA",
    "is_bcb_authorized": true,
    "pix_role": "participante_direto",
    "open_finance_role": "receptora",
    "data_residency_requirement": "brazil_only",
    "primary_gcp_workloads": ["gke", "cloud-sql", "apigee"],
    "profile_version": 2,
    "updated_at_utc": "2026-12-28T18:10:00Z"
  }
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_TOOL_UNAUTHORIZED`, `ERR_INTERNAL`.
- **Degraded / Fallback**: If no `user:institution_profile` exists yet (first-time user or after LGPD erasure), return `status="ok"` with `profile_exists=false` and empty default `InstitutionProfileData`.
- **Caching / TTL**: Backed directly by ADK `SessionService` state already loaded for the invocation; zero additional caching needed.

#### EARS Acceptance Criteria
- `EARS-T006-1`: WHEN `user:institution_profile` is absent in `ToolContext.state`, THE SYSTEM SHALL return `status="ok"` with `profile_exists=false` and default values (`bcb_segment="NA"`, `pix_role="none"`, `open_finance_role="none"`).
- `EARS-T006-2`: WHEN `get_institution_profile` executes, THE SYSTEM SHALL resolve identity strictly from ADK's authenticated session `user_id` and SHALL NOT accept a caller-supplied `user_id` parameter.

---

### `TOOL-007`: `update_institution_profile`

- **Owning Toolset**: `InstitutionProfileToolset`
- **Allowed Agents**: `intake_router_agent`
- **Purpose**: Persist or patch the authenticated user's non-PII institutional regulatory profile and language preference into ADK `user:*` state, strictly enforcing LGPD explicit consent and PII/secret rejection.
- **Side Effects**: Mutates `user:institution_profile`, `user:preferred_language`, and (when updated) `active_language` in `ToolContext.state`.
- **State Interactions**:
  - **Reads**: `user:memory_consent`, `user:institution_profile`, `user:preferred_language`
  - **Writes**: `user:institution_profile`, `user:preferred_language`, `active_language`

#### Input Schema (Pydantic v2)

```python
class UpdateInstitutionProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    institution_type: InstitutionType | None = None
    bcb_segment: BcbSegment | None = None
    is_bcb_authorized: bool | None = None
    pix_role: str | None = Field(
        default=None,
        pattern=r"^(participante_direto|participante_indireto|psp_recebedor|none)$",
    )
    open_finance_role: str | None = Field(
        default=None,
        pattern=r"^(transmissora|receptora|itp|both|none)$",
    )
    data_residency_requirement: str | None = Field(
        default=None,
        pattern=r"^(brazil_only|multi_region_with_br_primary|unspecified)$",
    )
    primary_gcp_workloads: list[str] | None = Field(
        default=None,
        max_length=10,
        description="Canonical GCP product slugs only (e.g., 'gke', 'cloud-run', 'bigquery'); free-text PII/project IDs rejected.",
    )
    preferred_language: LanguageCode | None = None
    expected_profile_version: int | None = Field(
        default=None,
        ge=0,
        description="Optional optimistic concurrency check against current profile_version.",
    )
```

**Input Example**:
```json
{
  "institution_type": "banco_digital",
  "bcb_segment": "S3",
  "is_bcb_authorized": true,
  "pix_role": "participante_direto",
  "data_residency_requirement": "brazil_only",
  "preferred_language": "pt-BR",
  "expected_profile_version": 0
}
```

#### Output Schema (Pydantic v2)

```python
class UpdateInstitutionProfileOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    updated_fields: list[str] = Field(max_length=10)
    profile_version: int = Field(ge=1)
    updated_at_utc: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    profile: InstitutionProfileData
```

- **Max Payload Bounds**: Total serialized payload MUST NOT exceed `4,096` bytes (4 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "updated_fields": [
    "institution_type",
    "bcb_segment",
    "is_bcb_authorized",
    "pix_role",
    "data_residency_requirement",
    "preferred_language"
  ],
  "profile_version": 1,
  "updated_at_utc": "2026-12-29T12:30:10Z",
  "profile": {
    "institution_type": "banco_digital",
    "bcb_segment": "S3",
    "is_bcb_authorized": true,
    "pix_role": "participante_direto",
    "open_finance_role": "none",
    "data_residency_requirement": "brazil_only",
    "primary_gcp_workloads": [],
    "profile_version": 1,
    "updated_at_utc": "2026-12-29T12:30:10Z"
  }
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_CONSENT_REQUIRED`, `ERR_SCHEMA_VALIDATION`, `ERR_PRECONDITION_FAILED` (optimistic version conflict), `ERR_TOOL_UNAUTHORIZED`.
- **LGPD Consent Guard**:
  - This tool MUST NEVER mutate `user:memory_consent` (consent is granted/revoked exclusively via the authenticated HTTP endpoint `API-004` `PUT /v1/users/me/memory/consent` to prevent prompt-injected consent escalation).
  - If `tool_context.state.get("user:memory_consent") is not True`, this tool MUST refuse to write `user:institution_profile` and return `status="error"` with `error.code="ERR_CONSENT_REQUIRED"`.
  - Every string in `primary_gcp_workloads` MUST match `^[a-z0-9-]{2,40}$` and be verified against the canonical GCP service slug vocabulary (preventing accidental storage of CNPJ, CPF, email, customer names, or GCP project IDs).

#### EARS Acceptance Criteria
- `EARS-T007-1`: IF `user:memory_consent` is `false` or absent in `ToolContext.state`, THEN THE SYSTEM SHALL reject `update_institution_profile` with `error.code="ERR_CONSENT_REQUIRED"` and leave `user:institution_profile` unmodified.
- `EARS-T007-2`: WHEN `update_institution_profile` receives a value in `primary_gcp_workloads` that is not in the canonical GCP service slug set or matches a PII/CNPJ/email pattern, THE SYSTEM SHALL reject the call with `ERR_SCHEMA_VALIDATION`.
- `EARS-T007-3`: WHEN `expected_profile_version` does not match the current stored `profile_version`, THE SYSTEM SHALL reject the update with `ERR_PRECONDITION_FAILED` and return the current `profile_version` in `error.details`.
- `EARS-T007-4`: WHEN `update_institution_profile` succeeds, THE SYSTEM SHALL increment `profile_version` by 1, store the UTC ISO-8601 timestamp, and synchronize `active_language` if `preferred_language` changed.

---

### `TOOL-008`: `verify_citations_and_vigencia`

- **Owning Toolset**: `VerificationControlToolset`
- **Allowed Agents**: `citation_vigencia_verifier`
- **Purpose**: Deterministically audit `temp:draft_response` against grounded tool evidence collected during the current turn (`temp:specialist_findings`), verifying that:
  1. Every normative citation in the draft exists in grounded evidence from `TOOL-001` or `TOOL-002`.
  2. No revoked (*revogado*) normativo is presented as currently in force (*vigente*).
  3. Any degraded/offline lookup (`live_verification_performed=false`) carries an explicit snapshot-date caveat in the draft.
  4. All referenced Google Cloud services exist in `app:control_catalog_version`.
  5. Mandatory non-legal-advice regulatory disclaimer is present in the active language (`active_language`).
- **Side Effects**: Writes deterministic verification verdict, structured findings, and verified citation list into `temp:*` turn state.
- **State Interactions**:
  - **Reads**: `temp:draft_response`, `temp:specialist_findings`, `active_language`, `active_gcp_services`, `app:corpus_version`, `app:control_catalog_version`
  - **Writes**: `temp:verifier_verdict`, `temp:verifier_feedback`, `temp:cited_normativos`

#### Input Schema (Pydantic v2)

```python
class VerifyCitationsAndVigenciaInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_response_override: str | None = Field(
        default=None,
        max_length=32768,
        description="Optional draft text; when omitted, reads directly from temp:draft_response in ToolContext.state.",
    )
    require_live_vigencia: bool = Field(
        default=False,
        description="If true, treats snapshot-only vigência as a blocking warning unless degraded caveat is present.",
    )
    strict_disclaimer_check: bool = Field(
        default=True,
        description="Requires the advisory non-legal-counsel disclaimer matching active_language.",
    )
```

**Input Example**:
```json
{
  "require_live_vigencia": false,
  "strict_disclaimer_check": true
}
```

#### Output Schema (Pydantic v2)

```python
class VerificationVerdict(StrEnum):
    PASS = "PASS"
    REVISE = "REVISE"
    BLOCK = "BLOCK"

class VerificationIssueSeverity(StrEnum):
    BLOCKING = "blocking"
    WARNING = "warning"

class VerificationIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issue_code: str = Field(
        pattern=r"^(UNGROUNDED_CITATION|REVOKED_PRESENTED_AS_ACTIVE|MISSING_DEGRADED_CAVEAT|UNKNOWN_GCP_SERVICE|MISSING_DISCLAIMER|LANGUAGE_MISMATCH|UNVERIFIED_ARTICLE_REF)$",
    )
    severity: VerificationIssueSeverity
    subject: str = Field(max_length=160)
    remediation: str = Field(max_length=300)

class VerifiedCitationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    citation_key: str = Field(max_length=128)
    vigencia_status: VigenciaStatus
    live_verified: bool
    canonical_url: str | None = Field(default=None, max_length=256)

class VerifyCitationsAndVigenciaOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: VerificationVerdict
    blocking_issue_count: int = Field(ge=0)
    warning_count: int = Field(ge=0)
    verified_citations: list[VerifiedCitationRecord] = Field(max_length=30)
    issues: list[VerificationIssue] = Field(max_length=30)
    degraded_evidence_used: bool
```

- **Max Payload Bounds**: At most `30` verified citations and `30` issues; total serialized payload MUST NOT exceed `12,288` bytes (12 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "verdict": "REVISE",
  "blocking_issue_count": 1,
  "warning_count": 0,
  "verified_citations": [
    {
      "citation_key": "Resolução CMN nº 4.893/2021, Art. 16",
      "vigencia_status": "vigente_com_alteracoes",
      "live_verified": true,
      "canonical_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893"
    }
  ],
  "issues": [
    {
      "issue_code": "REVOKED_PRESENTED_AS_ACTIVE",
      "severity": "blocking",
      "subject": "Resolução CMN nº 4.658/2018",
      "remediation": "Clarify that Resolução CMN nº 4.658/2018 was revoked and replaced by Resolução CMN nº 4.893/2021."
    }
  ],
  "degraded_evidence_used": false
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_SCHEMA_VALIDATION`, `ERR_PRECONDITION_FAILED` (when `temp:draft_response` is empty/missing), `ERR_TOOL_UNAUTHORIZED`, `ERR_INTERNAL`.
- **Verdict Determination Rules**:
  - `blocking_issue_count == 0` -> `verdict = "PASS"`.
  - `blocking_issue_count >= 1` and recoverable by text revision -> `verdict = "REVISE"`.
  - Zero grounded citations for a regulatory claim with no fallback evidence available -> `verdict = "BLOCK"`.
- **Caching / TTL**: None (must re-evaluate freshly on every loop iteration after `response_refiner` mutates `temp:draft_response`).

#### EARS Acceptance Criteria
- `EARS-T008-1`: WHEN `temp:draft_response` cites a normativo number not present in `temp:specialist_findings`, THE SYSTEM SHALL emit a `blocking` issue with `issue_code="UNGROUNDED_CITATION"` and set `temp:verifier_verdict="REVISE"`.
- `EARS-T008-2`: WHEN a cited normativo has `vigencia_status="revogado"` and the draft does not explicitly identify it as revoked (*revogada* / *revoked*), THE SYSTEM SHALL emit a `blocking` issue `REVOKED_PRESENTED_AS_ACTIVE`.
- `EARS-T008-3`: WHEN any evidence item in `temp:specialist_findings` used `corpus_snapshot_fallback` (`live_verification_performed=false`) and `temp:draft_response` omits the snapshot-date caveat, THE SYSTEM SHALL emit a `blocking` issue `MISSING_DEGRADED_CAVEAT`.
- `EARS-T008-4`: WHEN `verify_citations_and_vigencia` completes, THE SYSTEM SHALL persist `temp:verifier_verdict`, `temp:verifier_feedback`, and `temp:cited_normativos` in `ToolContext.state`.

---

### `TOOL-009`: `approve_and_exit_verification`

- **Owning Toolset**: `VerificationControlToolset`
- **Allowed Agents**: `citation_vigencia_verifier`
- **Purpose**: Act as the deterministic exit gate for ADK's `verification_refinement_loop` (`LoopAgent`). Validates that `temp:verifier_verdict == "PASS"` and sets `tool_context.actions.escalate = True` (`EventActions(escalate=True)`) to cleanly terminate the verification loop and release the verified response to the caller.
- **Side Effects**: Sets `tool_context.actions.escalate = True` ONLY when verification preconditions are satisfied.
- **State Interactions**:
  - **Reads**: `temp:verifier_verdict`, `temp:cited_normativos`, `temp:draft_response`
  - **Writes**: `tool_context.actions.escalate` (`bool`)

#### Input Schema (Pydantic v2)

```python
class ApproveAndExitVerificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_note: str = Field(
        min_length=5,
        max_length=250,
        description="Concise audit note summarizing why the response passed verification.",
    )
    final_citation_count: int = Field(
        ge=0,
        le=30,
        description="Expected number of verified citations matching temp:cited_normativos.",
    )
```

**Input Example**:
```json
{
  "approval_note": "All 3 CMN 4.893/2021 citations verified against live BCB API; GCP services validated; PT-BR disclaimer present.",
  "final_citation_count": 3
}
```

#### Output Schema (Pydantic v2)

```python
class ApproveAndExitVerificationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool
    escalated: bool
    verified_citation_count: int = Field(ge=0)
    approved_at_utc: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
```

- **Max Payload Bounds**: Total serialized payload MUST NOT exceed `1,024` bytes (1 KiB).

**Output Example (`data` inside `ToolResult`)**:
```json
{
  "approved": true,
  "escalated": true,
  "verified_citation_count": 3,
  "approved_at_utc": "2026-12-29T12:31:05Z"
}
```

#### Error Codes, Fallback & Caching
- **Error Codes**: `ERR_PRECONDITION_FAILED` (if `temp:verifier_verdict != "PASS"` or `temp:draft_response` is empty or `final_citation_count != len(temp:cited_normativos)`), `ERR_SCHEMA_VALIDATION`, `ERR_TOOL_UNAUTHORIZED`.
- **Loop Termination Safety**: If `verification_refinement_loop` reaches `max_iterations` (configured as `2` in `specs/04-orchestration-and-logic.md`) without `approve_and_exit_verification` escalating, the runner post-processor MUST execute the Degraded Safe Output protocol (`ORCH-VER-003`) to quarantine unverified claims and prepend a warning banner rather than releasing unverified claims.
- **Caching / TTL**: None.

#### EARS Acceptance Criteria
- `EARS-T009-1`: WHEN `approve_and_exit_verification` is invoked AND `temp:verifier_verdict == "PASS"` AND `final_citation_count` equals `len(temp:cited_normativos)`, THE SYSTEM SHALL set `tool_context.actions.escalate = True` and return `approved=true, escalated=true`.
- `EARS-T009-2`: IF `temp:verifier_verdict` is absent, `"REVISE"`, or `"BLOCK"`, THEN THE SYSTEM SHALL NOT set `tool_context.actions.escalate = True` and SHALL return `status="error"` with `error.code="ERR_PRECONDITION_FAILED"`.
- `EARS-T009-3`: IF any agent other than `citation_vigencia_verifier` attempts to invoke `approve_and_exit_verification`, THEN THE SYSTEM SHALL reject the call via `before_tool_callback` with `ERR_TOOL_UNAUTHORIZED`.

---

## 4. MCP & External Integration Boundary

### `MCP-001` — In-Process `BaseToolset` vs. Remote `McpToolset` Boundary

In v1, all 9 canonical tools MUST run as in-process Python `BaseToolset` subclasses rather than remote MCP servers for three architectural reasons:
1. Direct access to ADK `ToolContext` (`state`, `save_artifact`, `actions.escalate`) without serializing state across process boundaries.
2. Sub-millisecond execution for deterministic local rules (`TOOL-003`), catalog lookups (`TOOL-004`), and verification (`TOOL-008`, `TOOL-009`).
3. Minimal operational footprint and zero sidecar attack surface on both `cloud_run` and `agent_runtime`.

For v2+ extensibility, external read-only documentation or open-data providers MAY be attached via ADK's `McpToolset` (`google.adk.tools.mcp_tool.mcp_toolset.McpToolset`) strictly behind a feature-flagged extension registry.

### `MCP-002` — Mandatory `McpToolset` Hardening Rules (v2+ Extension Contract)

Any MCP server integrated into `bacen-helper-agent` MUST comply with all of the following rules:

1. **Transport**: Production deployments (`cloud_run`, `agent_runtime`) MUST use `StreamableHTTPConnectionParams` over TLS 1.2+ with explicit timeouts (`timeout <= 10.0`). `StdioConnectionParams` (spawning local subprocesses) is **PROHIBITED** in production containers and permitted only in local developer sandboxes.
2. **Explicit Tool Allowlisting**: Every `McpToolset` instantiation MUST specify an explicit `tool_filter=[...]` list of approved read-only tool names AND a unique `tool_name_prefix="mcp_<source>_"` to prevent tool shadowing or prompt-injected tool discovery.
3. **No Customer GCP MCP Servers in v1**: MCP servers exposing live customer infrastructure (`gcloud`, Cloud Asset Inventory, IAM, Terraform, BigQuery customer datasets, Kubernetes) are strictly prohibited by architecture policy and CI dependency allowlist checks.
4. **Authentication**: Remote MCP servers MUST authenticate using short-lived OIDC identity tokens or Workload Identity Federation—never static API keys embedded in code or Agent Cards.
5. **Candidate Approved Future Read-Only MCP Sources**:
   - Official Google Cloud Documentation MCP server (read-only product specs & compliance guides).
   - BCB Dados Abertos / Olinda public open-data MCP adapter (read-only statistical/regulatory catalogs).
   - ANPD public regulatory guidance MCP adapter (read-only LGPD resolutions).

```python
# Reference pattern for future v2 read-only MCP extension (disabled by default in v1)
from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset

def build_readonly_gcp_docs_mcp(url: str, id_token: str) -> McpToolset:
    return McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url=url,
            headers={"Authorization": f"Bearer {id_token}"},
            timeout=8.0,
        ),
        tool_filter=["search_gcp_compliance_docs", "get_service_regional_availability"],
        tool_name_prefix="mcp_gcpdocs_",
    )
```

### `MCP-003` — Strict Network Egress Allowlist

All runtime egress is default-deny. Only the destinations listed below are permitted:

| Destination Host / Service | Port & Protocol | Routing Path | Purpose | Required in Air-Gapped VPC-SC? |
| :--- | :--- | :--- | :--- | :--- |
| `*.googleapis.com` (`aiplatform`, `discoveryengine`, `storage`, `firestore`/`sqladmin`, `logging`, `monitoring`, `cloudtrace`, `secretmanager`) | `443/TCP` HTTPS (TLS 1.3) | Private Service Connect (PSC) / Private Google Access (`restricted.googleapis.com` VIP `199.36.153.4/30`) | Gemini models, Vertex AI RAG/Search, GCS artifacts, session DB, telemetry | Yes (Internal PSC) |
| `www.bcb.gov.br` | `443/TCP` HTTPS (TLS 1.2+) | Cloud Run Direct VPC Egress -> Cloud NAT + Secure Web Proxy (domain allowlist) | `TOOL-002` (`lookup_bcb_normativo_live`) SiteBCB JSON endpoints | No (Graceful degraded snapshot fallback when blocked) |
| All other public IPs, RFC 1918 (except authorized VPC subnets), link-local `169.254.169.254` (from tool HTTP clients) | Any | **BLOCKED** (VPC Egress Firewall + `SafeHttpClient` guard) | SSRF & data exfiltration prevention | Blocked everywhere |

### `MCP-004` — `SafeHttpClient` SSRF Guard Algorithm

Before establishing any socket connection in `TOOL-002`, `SafeHttpClient` MUST execute in order:
1. Parse URL with `urllib.parse.urlsplit`; assert `scheme == "https"`, `hostname in ALLOWED_EXTERNAL_HOSTS` (`frozenset({"www.bcb.gov.br"})`), `port in (None, 443)`, and `username is None and password is None`.
2. Resolve DNS (`socket.getaddrinfo`) and verify EVERY returned IPv4/IPv6 address satisfies `ip.is_global and not ip.is_private and not ip.is_loopback and not ip.is_link_local and not ip.is_multicast and not ip.is_reserved and not ip.is_unspecified`. Any violation raises `ERR_SSRF_BLOCKED`.
3. Pin the validated IP for the connection (preventing DNS rebinding TOCTOU) while preserving TLS SNI (`server_hostname="www.bcb.gov.br"`) and strict certificate verification (`verify=True`).
4. Execute `GET` with `follow_redirects=False`, fixed allowlisted headers (`Accept: application/json`, `User-Agent: bacen-helper-agent/1.0`), `connect_timeout=2.0s`, `read_timeout=5.0s`.
5. Stream response bytes and abort immediately with `ERR_PAYLOAD_TOO_LARGE` if cumulative bytes exceed `2,097,152` bytes (2 MiB).

---

## 5. Standardized Tool Error Envelope & Resilience Specification

### 5.1 Unified `ToolResult[T]` & `ToolError` Pydantic v2 Contract

Every tool MUST return a JSON-serializable `dict` produced by `ToolResult[T].model_dump(mode="json")`. Uncaught Python exceptions MUST be intercepted by the tool decorator/wrapper and converted into a sanitized `ERR_INTERNAL` envelope; raw stack traces or upstream internal hostnames MUST NEVER be exposed to the LLM or external callers.

```python
from typing import Any, Generic, Literal, TypeVar
from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T", bound=BaseModel)

class ToolErrorCode(StrEnum):
    ERR_TIMEOUT = "ERR_TIMEOUT"
    ERR_UPSTREAM_UNAVAILABLE = "ERR_UPSTREAM_UNAVAILABLE"
    ERR_RATE_LIMITED = "ERR_RATE_LIMITED"
    ERR_SCHEMA_VALIDATION = "ERR_SCHEMA_VALIDATION"
    ERR_CONSENT_REQUIRED = "ERR_CONSENT_REQUIRED"
    ERR_SSRF_BLOCKED = "ERR_SSRF_BLOCKED"
    ERR_NORMATIVO_NOT_FOUND = "ERR_NORMATIVO_NOT_FOUND"
    ERR_PRECONDITION_FAILED = "ERR_PRECONDITION_FAILED"
    ERR_TOOL_UNAUTHORIZED = "ERR_TOOL_UNAUTHORIZED"
    ERR_PAYLOAD_TOO_LARGE = "ERR_PAYLOAD_TOO_LARGE"
    ERR_ARTIFACT_STORAGE_FAILED = "ERR_ARTIFACT_STORAGE_FAILED"
    ERR_INTERNAL = "ERR_INTERNAL"

class ToolError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: ToolErrorCode
    message: str = Field(max_length=300)
    retryable: bool
    retry_after_ms: int | None = Field(default=None, ge=0, le=60000)
    remediation_hint: str = Field(
        max_length=250,
        description="Deterministic guidance for the calling agent or API caller.",
    )
    details: dict[str, Any] = Field(default_factory=dict)

class ToolMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(pattern=r"^TOOL-00[1-9]$")
    tool_version: str = Field(max_length=16)
    latency_ms: int = Field(ge=0)
    cache_hit: bool = False
    source_mode: Literal[
        "live",
        "vertex_rag",
        "local_catalog",
        "local_rules",
        "session_state",
        "corpus_snapshot_fallback",
        "local_bm25_fallback",
        "domain_category_fallback",
        "curated_statutory_manifest",
    ]
    trace_id: str = Field(max_length=64)
    corpus_version: str | None = Field(default=None, max_length=64)
    catalog_version: str | None = Field(default=None, max_length=64)

class ToolResult(BaseModel, Generic[T]):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded", "error"]
    data: T | None = None
    error: ToolError | None = None
    metadata: ToolMetadata
```

**Invariants**:
- If `status == "ok"`, `data` MUST be non-null and `error` MUST be `None`.
- If `status == "degraded"`, `data` MUST be non-null (fallback payload) and `error` SHOULD be populated with the non-fatal upstream cause (`ERR_TIMEOUT`, `ERR_UPSTREAM_UNAVAILABLE`, etc.) for observability and verifier caveat enforcement.
- If `status == "error"`, `data` MUST be `None` and `error` MUST be non-null.

### 5.2 Deterministic Error Code Taxonomy

| Error Code | Retryable? | Trigger Conditions | HTTP Facade Mapping (if fatal) | Agent / System Action |
| :--- | :--- | :--- | :--- | :--- |
| `ERR_TIMEOUT` | Yes | Upstream connect or read deadline exceeded | `504 Gateway Timeout` (or `200` if degraded fallback succeeds) | Retry per policy, then degrade to snapshot/local fallback |
| `ERR_UPSTREAM_UNAVAILABLE` | Yes | HTTP `502`/`503`/`504`, TLS/DNS failure, circuit breaker `OPEN`, upstream schema drift | `503 Service Unavailable` (or `200` if degraded) | Retry per policy, open CB on threshold, engage fallback |
| `ERR_RATE_LIMITED` | Yes | HTTP `429` or Vertex AI quota exhaustion | `429 Too Many Requests` | Honor `Retry-After` (capped at `5,000 ms`), retry once, then degrade |
| `ERR_SCHEMA_VALIDATION` | No | Pydantic validation failure, invalid enum, forbidden extra field, PII/injection pattern | `400 Bad Request` / `422 Unprocessable Entity` | Agent corrects malformed parameters once; do not blindly retry identical payload |
| `ERR_CONSENT_REQUIRED` | No | `TOOL-007` or `API-003` write attempted when `user:memory_consent != True` | `403 Forbidden` | Inform user in active language that cross-session memory requires opt-in consent |
| `ERR_SSRF_BLOCKED` | No | Disallowed host/scheme, private/metadata IP after DNS resolution, HTTP redirect attempt | `403 Forbidden` (internal alert) | Abort immediately; emit high-severity security audit log; never retry |
| `ERR_NORMATIVO_NOT_FOUND` | No | Normativo absent from live BCB API and local snapshot manifest | `200 OK` (advisory states normativo not found) | Agent MUST NOT fabricate content; ask user to verify normativo type/number |
| `ERR_PRECONDITION_FAILED` | No | `TOOL-009` called without `PASS`, `TOOL-007` version conflict, `TOOL-008` empty draft | `409 Conflict` / `412 Precondition Failed` | Follow loop refinement or re-read current state version |
| `ERR_TOOL_UNAUTHORIZED` | No | `before_tool_callback` ACL violation | `403 Forbidden` (internal alert) | Block execution; log security violation with `agent_name` and `tool_name` |
| `ERR_PAYLOAD_TOO_LARGE` | No | Upstream response > 2 MiB or input text exceeds bound | `413 Content Too Large` | Abort stream; do not retry |
| `ERR_ARTIFACT_STORAGE_FAILED` | Yes (1x) | GCS / ArtifactService write failure | `200 OK` (degraded inline preview) | Retry once; fall back to truncated inline preview with `status="degraded"` |
| `ERR_INTERNAL` | No | Unexpected unhandled exception | `500 Internal Server Error` | Sanitize output; log full trace to Cloud Logging with `trace_id` |

### 5.3 Retry & Exponential Backoff with Full Jitter

All retryable errors MUST apply **Exponential Backoff with Full Jitter**:

```text
delay_ms(attempt) = uniform_random(0, min(cap_ms, base_ms * (2 ** attempt)))
```

If an upstream HTTP `429` or `503` includes a valid `Retry-After` header, the sleep duration MUST be `min(retry_after_ms, cap_ms)` instead of the computed jitter value. Retries MUST respect the enclosing tool's total timeout SLA (abort retry if remaining budget `< 500 ms`).

| Policy ID | Max Attempts (incl. initial) | `base_ms` | `cap_ms` | Retryable Error Codes | Applies To |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `POL-RETRY-NONE` | `1` (no retries) | `0` | `0` | None | `TOOL-003`, `TOOL-004`, `TOOL-006`, `TOOL-007`, `TOOL-008`, `TOOL-009` |
| `POL-RETRY-FAST` | `2` (1 retry) | `200` | `1,000` | `ERR_TIMEOUT`, `ERR_UPSTREAM_UNAVAILABLE`, `ERR_RATE_LIMITED`, `ERR_ARTIFACT_STORAGE_FAILED` | `TOOL-001`, `TOOL-005` |
| `POL-RETRY-EXTERNAL` | `3` (2 retries) | `300` | `2,000` | `ERR_TIMEOUT`, `ERR_UPSTREAM_UNAVAILABLE`, `ERR_RATE_LIMITED` | `TOOL-002` |

### 5.4 Circuit Breaker Specification

External and remote dependencies MUST be protected by per-dependency circuit breakers to prevent cascading latency across parallel specialist fan-out branches.

| Policy ID | Protected Dependency | Sliding Window | Open Threshold | Open Cooldown | Half-Open Probes | Fallback on `OPEN` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `POL-CB-BCB-LIVE` | `www.bcb.gov.br` (`TOOL-002`) | `60 s` (min `5` requests) | Failure rate `>= 50%` OR `5` consecutive retryable failures | `120 s` | `2` consecutive successes to `CLOSED`; `1` failure returns to `OPEN` | `corpus_snapshot_fallback` (`status="degraded"`) |
| `POL-CB-VERTEX-RAG` | Vertex AI RAG/Search (`TOOL-001`) | `60 s` (min `10` requests) | Failure rate `>= 50%` OR `5` consecutive retryable failures | `30 s` | `3` consecutive successes to `CLOSED`; `1` failure returns to `OPEN` | `local_bm25_fallback` (`status="degraded"`) |

```mermaid
stateDiagram-v2
    [*] --> CLOSED
    CLOSED --> OPEN : "Failure threshold reached (rate >= 50% or 5 consecutive)"
    OPEN --> OPEN : "Short-circuit to degraded fallback during cooldown"
    OPEN --> HALF_OPEN : "Cooldown timer expires (30s RAG / 120s BCB)"
    HALF_OPEN --> CLOSED : "Consecutive probes succeed (3 RAG / 2 BCB)"
    HALF_OPEN --> OPEN : "Any probe fails"
```

---

## 6. External User & Programmatic Interfaces (`API-001`..`API-006`)

### 6.1 Dual-Target Runtime Surface

| Aspect | `cloud_run` (Primary Hardened Target) | `agent_runtime` (Vertex AI Agent Engine) |
| :--- | :--- | :--- |
| **Ingress Layer** | External Global HTTPS Load Balancer + Cloud Armor WAF -> Cloud Run (`ingress=internal-and-cloud-load-balancing`) | Vertex AI Agent Engine API (`aiplatform.googleapis.com`) |
| **Application Server** | `app/fast_api_app.py` (FastAPI wrapping ADK `Runner` / `get_fast_api_app(..., web=False)` + custom `/v1/*` facade + A2A ASGI mount) | Managed Vertex AI Agent Engine container invoking identical `bacen_helper_root` ADK app & `agents-cli-manifest.yaml` |
| **Authentication** | OIDC / JWT Bearer token (Identity Platform or IAP signed JWT); JWKS validation with `iss`, `aud`, `exp`, `nbf`, `sub` | GCP IAM (`roles/aiplatform.user` / custom least-privilege role) + Agent Identity principal |
| **Identity Binding (`user_id`)** | Derived strictly as `f"{tenant_id}:{sub}"` (or `sub` when single-tenant) from verified JWT; client-supplied `user_id` rejected/ignored | Derived strictly from authenticated IAM caller principal / scoped session context |
| **Streaming Transport** | Server-Sent Events (`text/event-stream`) over HTTP/2 | Vertex AI streaming query response mapped to identical `ChatStreamEvent` schema |
| **Dev UI (`adk web`)** | **DISABLED** (`SERVE_WEB_INTERFACE=false`) in production containers | **DISABLED** |

### 6.2 Common HTTP Headers & Security Invariants

Every `/v1/*` HTTP response MUST include:
- `X-Trace-Id`: W3C / Cloud Trace 32-hex trace identifier correlated with OpenTelemetry spans.
- `X-Request-Id`: UUIDv4 per HTTP request.
- `Strict-Transport-Security: max-age=63072000; includeSubDomains`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store` (for all authenticated user/session/chat responses; `/.well-known/agent-card.json` MAY set `Cache-Control: public, max-age=300`).

Every `/v1/*` non-2xx error MUST return RFC 9457 Problem Details JSON (`application/problem+json`) with `type`, `title`, `status`, `detail`, `error_code`, and `trace_id` (zero stack traces).

---

### `API-001`: Chat Advisory Endpoint (`POST /v1/chat`)

- **Methods & Paths**: `POST /v1/chat`
- **Content Negotiation**:
  - `Accept: application/json` -> synchronous full JSON response (`200 OK`).
  - `Accept: text/event-stream` (or `stream: true` in request body) -> Server-Sent Events (SSE) stream (`200 OK`, `Content-Type: text/event-stream; charset=utf-8`).
- **Max Request Body**: `16,384` bytes (16 KiB); `message` max `4,000` characters.
- **Rate Limit**: `30` requests/minute per `user_id` (enforced via Cloud Armor + application token bucket).

#### Request Schema (JSON / Pydantic v2)

```json
{
  "session_id": "sess_01JH8K9X4N2M7P5Q",
  "message": "Somos uma Instituição de Pagamento autorizada pelo BCB e queremos rodar nosso core Pix na Google Cloud fora do Brasil. O que a regulação exige?",
  "language_override": "pt-BR",
  "stream": false,
  "include_matrix_artifact": true
}
```

| Field | Type | Required | Constraints |
| :--- | :--- | :--- | :--- |
| `session_id` | `string \| null` | No | `^[a-zA-Z0-9_-]{8,64}$`; if omitted/null, server creates a new session bound to authenticated `user_id`. |
| `message` | `string` | Yes | `min_length=1`, `max_length=4000`; stripped of control chars. |
| `language_override` | `"pt-BR" \| "en" \| null` | No | Overrides auto-detected language for this turn (`active_language`). |
| `stream` | `boolean` | No | Default `false`. |
| `include_matrix_artifact` | `boolean` | No | Default `true`; includes signed download metadata if `TOOL-005` offloaded an artifact. |

#### Synchronous Response Envelope (`200 OK`, `application/json`)

```json
{
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "session_id": "sess_01JH8K9X4N2M7P5Q",
  "turn_id": "turn_01JH8KA2W9B4R8T1",
  "language": "pt-BR",
  "answer_markdown": "Para uma Instituição de Pagamento (IP) autorizada pelo Banco Central...",
  "citations": [
    {
      "citation_key": "Resolução BCB nº 85/2021, Art. 15",
      "vigencia_status": "vigente_com_alteracoes",
      "live_verified": true,
      "canonical_url": "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20BCB&numero=85"
    }
  ],
  "gcp_services_referenced": [
    "Organization Policy Service",
    "Assured Workloads",
    "Cloud KMS",
    "VPC Service Controls"
  ],
  "artifacts": [
    {
      "artifact_filename": "compliance_matrix_9f8a2b1c.md",
      "artifact_version": 0,
      "mime_type": "text/markdown",
      "byte_size": 15420,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ],
  "verification": {
    "verdict": "PASS",
    "iterations": 1,
    "degraded_sources": [],
    "corpus_version": "bacen-corpus-2026.12.01",
    "control_catalog_version": "gcp-bacen-catalog-2026.12.01"
  },
  "disclaimer": {
    "code": "ADVISORY_NON_LEGAL_PT_BR_V1",
    "text": "Aviso: Esta resposta tem caráter exclusivamente informativo e de arquitetura em nuvem, não constituindo parecer jurídico ou consultoria regulatória oficial. Valide decisões de conformidade com suas áreas Jurídica, de Compliance e Riscos junto aos atos oficiais publicados pelo Banco Central do Brasil."
  },
  "usage": {
    "prompt_tokens": 2410,
    "completion_tokens": 890,
    "latency_ms": 4820
  }
}
```

#### SSE Streaming Event Protocol (`Accept: text/event-stream`)
Each SSE frame MUST specify `id`, `event`, and JSON `data`:

| Event Name | Payload Summary | Emission Timing |
| :--- | :--- | :--- |
| `meta` | `{"trace_id", "session_id", "turn_id", "language"}` | Immediately upon turn acceptance |
| `status` | `{"stage": "routing" \| "researching" \| "mapping" \| "verifying" \| "refining", "active_agents": [...]}` | On each pipeline stage transition (never leaks raw internal chain-of-thought) |
| `delta` | `{"text": "..."}` | Streamed ONLY after `verification_refinement_loop` reaches `PASS` (or buffered verified chunks) so unverified/revoked drafts are never streamed to the user |
| `citation` | Single `VerifiedCitationRecord` object | Emitted for each verified citation |
| `artifact` | Single `ArtifactReference` object | Emitted if `TOOL-005` persisted an artifact |
| `final` | Complete response envelope (identical to synchronous JSON minus duplicated text if streamed, including `verification`, `disclaimer`, `usage`) | Exactly once prior to `done` |
| `error` | Sanitized `ToolError` / RFC 9457 payload with `trace_id` | On fatal failure |
| `done` | `{"status": "completed" \| "failed"}` | Terminal SSE frame |

---

### `API-002`: Session Lifecycle Endpoints (`/v1/sessions`)

| Endpoint | Method | Purpose | Success Status |
| :--- | :--- | :--- | :--- |
| `/v1/sessions` | `POST` | Create a new session bound to authenticated `user_id`; initializes `active_language` from `user:preferred_language` or request `language`. | `201 Created` |
| `/v1/sessions` | `GET` | List authenticated user's sessions (`limit` `1..50`, `cursor` pagination); returns `session_id`, `current_topic`, `active_language`, `created_at_utc`, `updated_at_utc`. | `200 OK` |
| `/v1/sessions/{session_id}` | `GET` | Fetch session metadata, `rolling_summary`, `active_gcp_services`, artifact list, and bounded turn history (`limit <= 50`). Returns `404` if owned by another user (prevents ID enumeration). | `200 OK` |
| `/v1/sessions/{session_id}` | `DELETE` | Delete session history, session state, and session-scoped artifacts. Idempotent (`204 No Content`). | `204 No Content` |
| `/v1/sessions/{session_id}/artifacts/{artifact_filename}` | `GET` | Download a session-scoped compliance matrix artifact (`text/markdown`, `text/csv`, `application/json`) owned by authenticated `user_id` (`Content-Disposition: attachment`). | `200 OK` |

---

### `API-003`: Institution Profile Endpoints (`/v1/users/me/profile`)

| Endpoint | Method | Purpose | Consent Requirement |
| :--- | :--- | :--- | :--- |
| `/v1/users/me/profile` | `GET` | Returns `GetInstitutionProfileOutput` + `trace_id`. | None (returns default empty profile if none saved) |
| `/v1/users/me/profile` | `PUT` | Full replacement of `user:institution_profile` and `user:preferred_language`. Validates against `UpdateInstitutionProfileInput` + `If-Match` / `expected_profile_version`. | MUST have `user:memory_consent == True`; else `403` (`ERR_CONSENT_REQUIRED`) |
| `/v1/users/me/profile` | `PATCH` | Partial update of specified profile fields. | MUST have `user:memory_consent == True`; else `403` (`ERR_CONSENT_REQUIRED`) |

---

### `API-004`: LGPD Memory & Consent Management Endpoints (`/v1/users/me/memory`)

Implements LGPD (*Lei nº 13.709/2018*, Arts. 8º e 18) transparency, consent control, and right to erasure:

| Endpoint | Method | Purpose | Response Contract |
| :--- | :--- | :--- | :--- |
| `/v1/users/me/memory` | `GET` | Export all persisted `user:*` state (`user:institution_profile`, `user:preferred_language`, `user:memory_consent`), cross-session memory records, and user-scoped artifact manifest in portable JSON (`Art. 18, II & V`). | `200 OK` with `exported_at_utc`, `consent`, `profile`, `memory_entries[]`, `session_count`, `trace_id` |
| `/v1/users/me/memory/consent` | `PUT` | Explicitly grant or revoke `user:memory_consent` (`{"memory_consent": true \| false, "policy_version": "lgpd-notice-v1"}`). Setting `memory_consent: false` stops future writes and optionally triggers immediate erasure when `erase_existing: true`. | `200 OK` with updated consent receipt + UTC timestamp |
| `/v1/users/me/memory` | `DELETE` | **LGPD Right to Erasure (`Art. 18, VI`)**: Atomically deletes `user:institution_profile`, resets `user:memory_consent = false`, purges all cross-session memory records in ADK `MemoryService`, deletes all sessions and session/user artifacts belonging to `user_id`, and returns a verifiable deletion receipt (without retaining user content in the audit log, logging only hashed `user_id` + `deletion_receipt_id`). | `200 OK` with `{"deletion_receipt_id", "erased_at_utc", "deleted_counts": {"sessions", "memory_records", "artifacts", "profile_cleared": true}, "trace_id"}` |

---

### `API-005`: Health & Readiness Probes (`/healthz`, `/readyz`)

- **`GET /healthz` (Liveness Probe)**:
  - Unauthenticated internal probe path (restricted at Load Balancer / Cloud Run probe layer; not exposed publicly via Cloud Armor).
  - Performs **zero** external network calls. Returns `200 OK` within `50 ms`:
    ```json
    {"status": "alive", "service": "bacen-helper-agent", "version": "1.0.0"}
    ```
- **`GET /readyz` (Readiness Probe)**:
  - Verifies critical local and internal dependencies within `1,000 ms`:
    1. `app:corpus_version` manifest and local BM25 fallback index loaded and checksum-verified.
    2. `app:control_catalog_version` loaded and schema-validated.
    3. ADK `SessionService` and `ArtifactService` connectivity healthy.
  - Reports external `www.bcb.gov.br` circuit breaker state (`POL-CB-BCB-LIVE`) under `degraded_capabilities` **without** failing readiness (`200 OK` when only live BCB egress is unavailable, ensuring air-gapped VPC-SC deployments remain healthy and routable). Returns `503 Service Unavailable` ONLY if critical local catalogs or session storage fail.
    ```json
    {
      "status": "ready",
      "corpus_version": "bacen-corpus-2026.12.01",
      "control_catalog_version": "gcp-bacen-catalog-2026.12.01",
      "dependencies": {
        "session_store": "ok",
        "artifact_store": "ok",
        "vertex_rag_cb": "CLOSED",
        "bcb_live_cb": "OPEN"
      },
      "degraded_capabilities": ["lookup_bcb_normativo_live:corpus_snapshot_fallback"]
    }
    ```

---

### `API-006`: A2A Protocol Agent Card (`/.well-known/agent-card.json`) & Developer Interfaces

#### A2A v1.0 Agent Card (`GET /.well-known/agent-card.json`)

The A2A service endpoint (`/a2a/v1`) MUST be exposed using ADK's `google.adk.a2a.utils.agent_to_a2a.to_a2a(root_agent, agent_card=..., runner=...)` mounted on the FastAPI/Starlette ASGI app, publishing an A2A **v1.0** compliant discovery card (using `supportedInterfaces`, NOT deprecated v0.3 top-level `url`/`protocolVersion`). No credentials or internal VPC addresses MAY appear in the card.

```json
{
  "name": "bacen-helper-agent",
  "description": "Pure-advisory Google Cloud regulatory architecture specialist mapping Brazilian Central Bank (BACEN/CMN) resolutions, Pix, Open Finance, Operational Risk/BCM, and LGPD overlap requirements to verified Google Cloud services and controls. Bilingual (PT-BR and EN).",
  "version": "1.0.0",
  "provider": {
    "organization": "bacen-helper-agent Maintainers",
    "url": "https://github.com/<org>/bacen-helper-agent"
  },
  "supportedInterfaces": [
    {
      "url": "https://<api-host>/a2a/v1",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    },
    {
      "url": "https://<api-host>/v1",
      "protocolBinding": "HTTP+JSON",
      "protocolVersion": "1.0"
    }
  ],
  "capabilities": {
    "streaming": true,
    "pushNotifications": false,
    "stateTransitionHistory": false
  },
  "securitySchemes": {
    "bearerOidc": {
      "type": "http",
      "scheme": "bearer",
      "bearerFormat": "JWT",
      "description": "OIDC JWT issued by Identity Platform or IAP (Cloud Run target) or Google IAM federated OIDC token (Agent Runtime target)."
    }
  },
  "security": [
    {
      "bearerOidc": []
    }
  ],
  "defaultInputModes": [
    "text/plain",
    "application/json"
  ],
  "defaultOutputModes": [
    "text/markdown",
    "application/json"
  ],
  "skills": [
    {
      "id": "bacen-cloud-cyber-advisory",
      "name": "BACEN Cloud & Cybersecurity Architecture Advisory",
      "description": "Maps Resolução CMN 4.893/2021, Resolução BCB 85/2021, and amendments to Google Cloud data residency, CMEK, VPC-SC, IAM, logging, and cross-border cloud controls.",
      "tags": ["bacen", "cmn-4893", "bcb-85", "cybersecurity", "cloud-compliance", "gcp"],
      "examples": [
        "Quais controles do Google Cloud atendem ao Art. 16 da Resolução CMN 4.893/2021 para nuvem no exterior?",
        "Compare CMN 4.893/2021 and BCB 85/2021 cloud outsourcing requirements for a licensed payment institution."
      ],
      "inputModes": ["text/plain", "application/json"],
      "outputModes": ["text/markdown", "application/json"]
    },
    {
      "id": "pix-openfinance-gcp-mapping",
      "name": "Pix & Open Finance GCP Reference Mapping",
      "description": "Advises on BACEN Pix security/availability requirements and Open Finance Brasil (FAPI 2.0, mTLS, ICP-Brasil) architectural patterns on Google Cloud.",
      "tags": ["pix", "open-finance", "fapi", "mtls", "apigee", "gcp"],
      "examples": [
        "Como estruturar mTLS com certificados ICP-Brasil no Apigee e Cloud Armor para Open Finance Brasil?"
      ],
      "inputModes": ["text/plain", "application/json"],
      "outputModes": ["text/markdown", "application/json"]
    },
    {
      "id": "oprisk-bcm-lgpd-compliance-matrix",
      "name": "Operational Risk, BCM & LGPD Compliance Matrix Generator",
      "description": "Generates structured, auditable BACEN-to-GCP traceability matrices covering CMN 4.557/2017, BCB 260/2022, business continuity, and LGPD overlap.",
      "tags": ["operational-risk", "bcm", "lgpd", "compliance-matrix", "audit-evidence"],
      "examples": [
        "Generate a BACEN-to-GCP compliance matrix for an S3 digital bank covering BCM, incident notification, and LGPD data residency."
      ],
      "inputModes": ["text/plain", "application/json"],
      "outputModes": ["text/markdown", "text/csv", "application/json"]
    }
  ]
}
```

#### Local Developer & `google/agents-cli` Interface Contract
1. **`adk web` / `adk api_server`**: Supported exclusively on `127.0.0.1` for local interactive debugging and trace inspection (`adk web bacen_helper`). Production Dockerfiles MUST NOT launch `adk web` and MUST set `SERVE_WEB_INTERFACE=false` in `get_fast_api_app(...)`.
2. **`google/agents-cli` Integration**: Project root MUST maintain `agents-cli-manifest.yaml` referencing `app/fast_api_app.py` (with automatic fallback to `adk api_server` during local `agents-cli eval` runs) and dual deployment profiles (`cloud_run` and `agent_runtime`).

### 6.3 Interface & Tool Boundary Diagram

```mermaid
flowchart LR
    UserClient["Web / CLI / Partner Client"] -->|"HTTPS + OIDC JWT"| Edge["Cloud LB + Cloud Armor WAF"]
    A2AClient["External A2A Orchestrator"] -->|"A2A v1.0 JSON-RPC"| Edge
    IAMClient["GCP IAM Caller"] -->|"Vertex AI API"| AgentEngine["Agent Runtime (Vertex AI)"]

    Edge --> FastAPI["Cloud Run FastAPI (/v1/*, /a2a/v1, /.well-known/agent-card.json)"]
    FastAPI --> Runner["ADK Runner + before_tool_callback ACL"]
    AgentEngine --> Runner

    subgraph Graph["Canonical ADK Agent Graph"]
        Intake["intake_router_agent"]
        Fanout["regulatory_research_fanout (3 Specialists)"]
        Mapper["gcp_architect_mapper"]
        Verifier["citation_vigencia_verifier"]
        Refiner["response_refiner (Zero Tools)"]
        Intake --> Fanout --> Mapper --> Verifier
        Verifier -->|"REVISE"| Refiner --> Verifier
    end

    Runner --> Graph

    subgraph Toolsets["In-Process ADK BaseToolsets (v1)"]
        TSProfile["InstitutionProfileToolset (TOOL-006, TOOL-007)"]
        TSReg["RegulatoryResearchToolset (TOOL-001, TOOL-002, TOOL-003)"]
        TSMap["GcpComplianceMappingToolset (TOOL-004, TOOL-005)"]
        TSVer["VerificationControlToolset (TOOL-008, TOOL-009)"]
    end

    Intake --> TSProfile
    Fanout --> TSReg
    Fanout --> TSProfile
    Mapper --> TSMap
    Mapper --> TSReg
    Verifier --> TSVer
    Verifier --> TSReg

    subgraph Backends["Scoped Backends & Egress Boundary"]
        StateDB["ADK Session & Memory Service (PSC)"]
        VertexRAG["Vertex AI RAG / Search (PSC)"]
        LocalCatalog["Bundled Control Catalog & Rules (In-Process)"]
        ArtifactGCS["GCS Artifact Service (PSC)"]
        SafeHTTP["SafeHttpClient (SSRF Guard + CB)"]
        BCB["www.bcb.gov.br:443 (Allowlisted Egress)"]
        FutureMCP["v2 Optional Read-Only McpToolset (StreamableHTTP + tool_filter)"]
    end

    TSProfile --> StateDB
    TSReg --> VertexRAG
    TSReg --> LocalCatalog
    TSReg --> SafeHTTP --> BCB
    TSMap --> LocalCatalog
    TSMap --> ArtifactGCS
    TSVer --> LocalCatalog
    TSReg -.->|"v2 feature flag"| FutureMCP
```

---

## 7. Tool Interface Test & Verification Matrix

Every release candidate MUST pass all verification suites below in CI prior to deployment to `cloud_run` or `agent_runtime`.

| Test Suite ID | Target Scope | Verification Method & Tooling | Mandatory Pass Criteria |
| :--- | :--- | :--- | :--- |
| `TEST-TOOL-001` | `TOOL-001`..`TOOL-009` | **Pydantic & ADK FunctionDeclaration Contract Tests** (`pytest`): serialize every tool's ADK `FunctionDeclaration` and snapshot-compare against committed JSON Schema golden files; verify `tool_context` is absent from LLM schemas. | 100% schema match; zero undocumented fields; all `extra="forbid"` violations return `ERR_SCHEMA_VALIDATION`. |
| `TEST-TOOL-002` | `TOOL-001`..`TOOL-009` | **Property-Based Schema Fuzzing** (`hypothesis`): fuzz PT-BR diacritics (`ç`, `ã`, `é`), max-length boundary strings, SQL/URL/prompt-injection strings, invalid enum values, negative offsets, and formula-injection CSV cells (`=CMD(...)`). | Zero uncaught exceptions; 100% responses conform to `ToolResult[T]`; CSV formulas neutralized. |
| `TEST-TOOL-003` | `TOOL-002`, `MCP-004` | **SSRF & Egress Negative Security Tests** (`pytest` + mocked DNS/socket): inject `169.254.169.254`, `10.0.0.1`, `127.0.0.1`, `::1`, `fc00::1`, HTTP `302` redirect to internal IP, `http://` scheme downgrade, non-allowlisted domain (`evil.bcb.gov.br.attacker.com`), and > 2 MiB response stream. | 100% blocked with `ERR_SSRF_BLOCKED` or `ERR_PAYLOAD_TOO_LARGE` before data exfiltration; zero redirects followed. |
| `TEST-TOOL-004` | `TOOL-001`, `TOOL-002`, `TOOL-005`, `TOOL-008` | **Air-Gapped VPC-SC & Chaos Resilience Tests**: simulate DNS failure, HTTP 503, WAF HTML 200 drift, 5s timeout, and GCS failure; drive `POL-CB-BCB-LIVE` and `POL-CB-VERTEX-RAG` through `CLOSED -> OPEN -> HALF_OPEN -> CLOSED`. | Graceful `status="degraded"` fallback returned within SLA; `staleness_warning` propagated; `TOOL-008` blocks draft if degraded caveat omitted; `/readyz` remains `200 OK` when only BCB live is `OPEN`. |
| `TEST-TOOL-005` | `TOOL-001`..`TOOL-009` | **Least-Privilege ACL Negative Tests**: invoke every unauthorized `(agent_name, tool_name)` pair across all 7 canonical agents through `before_tool_callback` (including `response_refiner` attempting any tool and `gcp_architect_mapper` attempting `approve_and_exit_verification`). | 100% unauthorized pairs return `ERR_TOOL_UNAUTHORIZED`; security audit log emitted. |
| `TEST-TOOL-006` | `TOOL-006`, `TOOL-007`, `API-003`, `API-004` | **LGPD Consent, Erasure & Multi-Tenant Isolation Tests**: attempt profile write without consent; attempt reading/deleting User B's session/artifact using User A's JWT; execute `DELETE /v1/users/me/memory` and query state/memory/artifacts afterward. | Unconsented writes fail with `ERR_CONSENT_REQUIRED` (`403`); cross-user access returns `404`/`403`; post-erasure residual records == `0`. |
| `TEST-TOOL-007` | `TOOL-003`, `TOOL-004`, `TOOL-005`, `TOOL-007`, `TOOL-009` | **Idempotency & Concurrency Tests**: replay identical calls 3x; execute concurrent `update_institution_profile` with stale `expected_profile_version`; verify `TOOL-009` refuses `escalate=True` when `temp:verifier_verdict != "PASS"`. | Identical read outputs byte-for-byte deterministic; stale writes fail with `ERR_PRECONDITION_FAILED`; `escalate` strictly gated on `PASS`. |
| `TEST-TOOL-008` | `API-001`..`API-006` | **External API, SSE & A2A v1.0 Contract Tests**: validate OpenAPI spec, SSE event ordering (`meta -> status -> delta -> citation -> final -> done`, zero pre-verification `delta` frames), RFC 9457 error envelopes, and `/.well-known/agent-card.json` against A2A v1.0 schema. | 100% schema & protocol conformance; zero secrets in Agent Card; `agents-cli eval` smoke test passes locally. |

### 7.1 Quantitative Release Exit Gates

- **Unit & Contract Test Pass Rate**: `100%` (`TEST-TOOL-001` through `TEST-TOOL-008`).
- **Branch Coverage**: `>= 95%` across `bacen_helper/tools/`, `SafeHttpClient`, `before_tool_callback`, and FastAPI route handlers.
- **Zero-Hallucination Grounding Gate**: `100%` detection rate on synthetic negative fixtures containing fabricated normativo numbers or revoked normativos (`Resolução CMN nº 4.658/2018` presented as active) in `TOOL-008`.
- **Payload Budget Gate**: `100%` of tool calls in synthetic load tests stay within declared byte caps (`<= 16 KiB` RAG, `<= 8 KiB` live lookup, `<= 12 KiB` inline matrix preview).
