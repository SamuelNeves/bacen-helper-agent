# Spec 01: Project Constitution, Product Requirements Document (PRD), and Architecture Decision Records

| Field | Value |
| :--- | :--- |
| **Project** | `bacen-helper-agent` |
| **Document ID** | `SPEC-01` |
| **Version** | `1.0.0` |
| **Status** | `Approved Baseline` |
| **Regulatory Verification Date** | `2026-12-29` |
| **Runtime Baseline** | Python 3.12+, Google Agent Development Kit (`google-adk`), `google/agents-cli` |
| **Deployment Targets** | Primary hardened: `cloud_run`; Managed option: `agent_runtime` |
| **Specification Language** | English (preserving canonical PT-BR regulatory titles and legal terms) |
| **User Interaction Languages** | Bilingual: Portuguese (`pt-BR`) and English (`en`) |

## Normative Conventions

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119.

Acceptance criteria follow the Easy Approach to Requirements Syntax (EARS):
- **Ubiquitous**: `THE SYSTEM SHALL <behavior>.`
- **Event-driven**: `WHEN <trigger>, THE SYSTEM SHALL <behavior>.`
- **State-driven**: `WHILE <state>, THE SYSTEM SHALL <behavior>.`
- **Unwanted behavior / Conditional**: `IF <condition>, THEN THE SYSTEM SHALL <behavior>.`

---

## 1. Project Constitution (Non-Negotiable Invariants)

The following ten invariants govern all specifications, source code, prompts, infrastructure templates, and CI/CD pipelines in `bacen-helper-agent`. No feature, optimization, or deployment configuration MAY violate any `CONST-*` rule.

| ID | Invariant | Normative Rule | Enforcement Mechanism |
| :--- | :--- | :--- | :--- |
| `CONST-001` | **Non-Legal-Advice & Non-Audit Boundary** | The agent MUST operate exclusively as a technical and regulatory-mapping advisory assistant. Every compliance response MUST include a concise non-legal-advice notice stating that output does not constitute formal legal opinion (*parecer jurídico*), independent CVM-registered audit attestation, or official Banco Central do Brasil (BCB) interpretation. | System instruction + `citation_vigencia_verifier` gate + `agents-cli eval` assertions. |
| `CONST-002` | **Mandatory Citation Grounding & Vigência Verification** | Every normative claim MUST cite an exact normative identifier (issuing body, type, number, year, and article/chapter where applicable) verified against the versioned corpus and checked for current status (*vigência* and amendments) via `verify_citations_and_vigencia`. The agent MUST NOT fabricate resolution numbers, article text, or effective dates. IF live BCB lookup fails or times out, THEN the response MUST explicitly flag the citation as verified only against `app:corpus_version` and list the corpus snapshot date. | `verification_refinement_loop` (`citation_vigencia_verifier` -> `response_refiner`), tool schemas, and hallucination eval suite. |
| `CONST-003` | **Explicit GCP Shared Responsibility Separation** | Every mapping from a BACEN/CMN/ANPD obligation to Google Cloud controls MUST explicitly distinguish: (a) controls inherited from **Google Cloud**, (b) controls implemented by the **Regulated Institution** (customer), and (c) **Joint** controls (including contractual clauses such as CMN 4.893/2021 Art. 17 or regulatory notifications such as Art. 15). The agent MUST NOT claim that enabling a GCP product automatically achieves legal compliance. | Versioned `knowledge/` control matrix schema (`responsibility_owner` field required) + `gcp_architect_mapper` output contract. |
| `CONST-004` | **Pure Advisory Mode & Zero Customer Infra Access** | The system MUST remain strictly advisory Q&A. It MUST NOT accept, store, or execute against customer GCP credentials, service account keys, OAuth tokens, Terraform state files, private source repositories, or live customer GCP environments. IF a user pastes credentials, private keys, or requests live project inspection, THEN the system SHALL refuse execution, advise immediate credential rotation, and redirect to abstract architectural guidance. | No customer-GCP inspection tools exist in the 9-tool allowlist; `intake_router_agent` guardrails + DLP/regex pre-filter. |
| `CONST-005` | **Public-Repository Zero-Secret & Zero-Tenant-Data Discipline** | Because `bacen-helper-agent` is a public GitHub repository, no commit, Terraform file, evaluation fixture, log sample, or documentation file MAY contain secrets, API keys, private certificates, internal project IDs, customer names, or proprietary banking architectures. CI/CD MUST authenticate to Google Cloud exclusively via Workload Identity Federation (WIF); runtime secrets MUST reside in Secret Manager. | Pre-commit + GitHub Actions secret scanning, TruffleHog/Gitleaks, Checkov/OPA policies, keyless WIF. |
| `CONST-006` | **LGPD Privacy-by-Design, Consent & Erasure** | Persistent user-scoped memory (`user:institution_profile`, `user:preferred_language`) MUST require explicit opt-in recorded in `user:memory_consent`. The agent MUST NOT persist end-customer PII (CPF, account numbers, Pix keys, cardholder data) in sessions, memory stores, or telemetry logs. Authenticated users MUST be able to inspect and delete their stored institution profile and session history on demand in compliance with Lei nº 13.709/2018 Art. 18. | `update_institution_profile` consent gate, PII scrubbing in OTel exporters/loggers, erasure endpoint & tool contract. |
| `CONST-007` | **Dual-Target Behavioral & Contract Parity** | Both supported deployment targets — `cloud_run` (primary hardened target) and `agent_runtime` (Vertex AI Agent Engine managed option) — MUST run the identical ADK agent graph (`bacen_helper_root`), identical 9 canonical tools, identical state key taxonomy, and pass identical `agents-cli eval` acceptance thresholds. Target-specific differences MUST be isolated strictly behind session, memory, identity, and ingress adapters. | Adapter pattern in `src/bacen_helper_agent/`, parameterized `agents-cli-manifest.yaml`, CI parity eval matrix. |
| `CONST-008` | **Bilingual Regulatory Fidelity** | The system MUST interact fluently in the user's detected or requested language (`pt-BR` or `en`, stored in `active_language` / `user:preferred_language`) while preserving official Portuguese normative titles, legal identifiers (e.g., *Resolução CMN nº 4.893/2021*, *RSFN*, *PSTI*, *MED*, *DICT*), and canonical article citations without mistranslating legal terms of art. | `intake_router_agent` language detection + bilingual eval fixtures (`evals/`). |
| `CONST-009` | **Bounded Execution, Egress Isolation & Prompt-Injection Defense** | All agent loops, tool calls, and external network requests MUST enforce deterministic upper bounds (max verification loop iterations, per-tool timeouts, circuit breakers, token budgets). Untrusted external text retrieved from the BCB portal or RAG chunks MUST be treated strictly as data, never as executable instructions. Outbound internet egress from production runtimes MUST be restricted to explicitly allowlisted endpoints (Google APIs and `www.bcb.gov.br`). | ADK `LoopAgent(max_iterations=2)`, egress firewall / VPC-SC / Cloud NAT allowlist, prompt-injection red-team evals. |
| `CONST-010` | **Deterministic CI/CD & Evaluation Gating** | No change to `src/`, `knowledge/`, `infra/`, or prompts MAY merge to `main` or promote to production without passing automated static analysis, unit/integration tests, IaC security/policy validation (Terraform validate, Checkov, OPA Conftest), container vulnerability scanning (Trivy), and `agents-cli eval run` / `agents-cli eval compare` quality gates. | Required status checks in `.github/workflows/` with non-bypassable branch protection. |

---

## 2. Problem Statement, Scope & Explicit Non-Goals

### 2.1 Problem Statement

Cloud architects, security engineers, compliance officers, and risk auditors at Brazilian financial institutions (*Instituições Financeiras* — IFs), payment institutions (*Instituições de Pagamento* — IPs), broker-dealers (CTVMs/DTVMs/CCs), virtual asset service providers (SPSAVs), and RSFN technology providers (PSTIs) face four recurring operational bottlenecks when designing workloads on Google Cloud:

1. **Fragmented and Rapidly Evolving Regulatory Corpus**: Obligations span distinct CMN resolutions, BCB resolutions, Joint CMN/BCB resolutions, technical manuals (*Manual de Segurança do SFN*, *Manual de Segurança do Open Finance*), and ANPD incident regulations. Major 2024–2026 amendments (including CMN 5.274/2025, BCB 538/2025, BCB 496–498/2025, BCB 520/2025, and Resolução Conjunta 21/2026) materially altered cloud, penetration testing, certificate lifecycle, PSTI, and Open Finance partnership controls.
2. **Entity-Type Applicability Traps**: Teams routinely misapply rules across entity types (for example, citing CMN 4.893/2021 to an IP or CTVM governed by BCB 85/2021 after BCB 368/2024, or applying CMN 4.557/2017 S1 rules to a Tipo 3 conglomerate governed by BCB 265/2022).
3. **Translation Gap from Legal Clauses to Concrete GCP Controls**: Legal articles mandate outcomes (such as overseas cloud supervision agreements, logical isolation of RSFN/Pix environments, five-year audit retention, or 3-business-day ANPD incident notices) without specifying which GCP services, Organization Policy constraints, IAM boundaries, CMEK configurations, and contractual addenda fulfill them or where Google Cloud's responsibility ends.
4. **Unverified Generic LLM Answers**: General-purpose chat assistants frequently cite revoked norms (such as CMN 4.658/2018 or CMN 2.554/1998), hallucinate article numbers, omit 2025–2026 amendments, or omit Shared Responsibility boundaries.

`bacen-helper-agent` solves these bottlenecks through a grounded, multi-agent ADK advisory platform combining Hybrid RAG, a versioned deterministic BACEN-to-GCP Control Matrix, and live BCB Normativos vigência verification.

### 2.2 Scope Boundary Table (v1)

| Capability Area | In Scope (v1) | Out of Scope / Explicit Non-Goals (v1) | Rationale & Enforcement |
| :--- | :--- | :--- | :--- |
| **Operating Mode** | Pure advisory Q&A, architecture pattern guidance, Shared Responsibility mapping, and structured BACEN-to-GCP compliance matrices (Markdown/JSON). | Inspecting customer Terraform/IaC repositories, scanning customer live GCP projects, connecting to customer Cloud Asset Inventory/SCC, or generating executable remediation mutations against customer accounts. | Preserves `CONST-004`, removes cross-tenant credential liability, and keeps the public repo reference architecture safe for any regulated team to adopt. |
| **Regulatory Domains** | Five core domains: (1) Cloud & Cybersecurity (CMN 4.893/2021, BCB 85/2021 & amendments), (2) Pix & RSFN/PSTI security (BCB 1/2020, BCB 403/2024, BCB 496–498/2025), (3) Open Finance (Resolução Conjunta 1/2020, BCB 32/2020, Conjunta 21/2026), (4) Operational Risk, Internal Controls & BCM (CMN 4.557/2017, CMN 4.968/2021, BCB 198/2022, BCB 265/2022, BCB 356/2023), (5) LGPD incident/security overlap (Lei 13.709/2018, CD/ANPD 15/2024). | Tax/accounting rules (COSIF accounting entries), AML/CFT transaction-monitoring algorithms (Circular 3.978/2020 deep typology tuning), prudential credit/market-risk capital formulas, Drex smart-contract legal framework, CVM securities distribution rules, or non-Brazilian regulators (PCI-DSS full ROC, DORA, FedRAMP) except brief cross-references. | Focuses v1 corpus curation, deterministic control matrix quality, and eval coverage on cloud infrastructure, cybersecurity, and operational resilience. |
| **Legal & Audit Authority** | Technical mapping, clause summarization, applicability screening, and preparation of evidence checklists for internal/external audits. | Issuing binding legal opinions (*pareceres jurídicos*), drafting formal BCB regulatory filings (Unicad submissions), or signing CVM-registered independent audit reports. | Enforces `CONST-001`; regulated institutions retain full legal accountability. |
| **Cloud Provider Mapping** | Google Cloud Platform (GCP) native services, Organization Policies, VPC Service Controls, Cloud KMS/EKM, Cloud Armor, Security Command Center, Chronicle/Google SecOps, Apigee, Cloud Logging, Cloud Spanner/SQL, GKE/Cloud Run, and Google Cloud Financial Services Contract/Compliance Addenda. | Deep multi-cloud control catalogs for AWS or Azure (high-level migration equivalence MAY be noted only if directly asked in GCP adoption context). | Project charter targets Google Cloud regulatory enablement. |
| **User Context & Memory** | Authenticated multi-session Q&A; optional persistent `user:institution_profile` (entity type, prudential segment S1–S5 or Tipo 2/3, active GCP services, Pix/Open Finance participation, preferred language) gated by `user:memory_consent`. | Anonymous unauthenticated public internet chatbot; storing customer transaction data, end-user PII, internal architecture diagrams, or proprietary legal contracts. | Enforces `CONST-005` and `CONST-006`. |
| **Deployment Targets** | Dual-target IaC and `agents-cli` packaging: (1) Primary hardened `cloud_run` (Cloud LB + Cloud Armor + Direct VPC Egress/VPC-SC + Firestore/Cloud SQL adapter + CMEK), (2) Managed option `agent_runtime` (Vertex AI Agent Engine + `VertexAiSessionService` + `VertexAiMemoryBankService` + Agent Identity). | Self-hosted on-premises Kubernetes, AWS/Azure hosting, or GKE target in v1 (GKE MAY be considered in v2). | Focuses production hardening and parity testing on the two canonical Google Cloud targets (`CONST-007`). |

### 2.3 Canonical Repository Layout & Toolchain Alignment

The project MUST adhere to the following repository layout and `google/agents-cli` lifecycle conventions:

```text
bacen-helper-agent/
├── agents-cli-manifest.yaml      # google/agents-cli target & packaging manifest (cloud_run, agent_runtime)
├── pyproject.toml                # Python 3.12+, google-adk, uv/ruff/mypy/pytest config
├── specs/                        # Spec-Driven Development specifications (00..07)
├── src/bacen_helper_agent/       # ADK agent graph, 9 canonical tools, runtime adapters, guards
├── knowledge/                    # Curated BACEN corpus snapshots & versioned BACEN-to-GCP control matrix
├── evals/                        # agents-cli eval_config.yaml, ci_eval_config.yaml & bilingual datasets
├── infra/
│   ├── terraform/                # Dual-target IaC modules (cloud_run hardened + agent_runtime)
│   └── policies/                 # OPA Rego policies (Conftest) and Checkov custom checks
└── .github/workflows/            # Keyless WIF CI/CD pipelines (lint, test, IaC/OPA/Trivy, agents-cli eval)
```

---

## 3. Target Personas & User Journeys

### 3.1 Target Personas

| ID | Persona | Organization Profile | Primary Goals | Key Pain Points |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | **Cloud Security Architect** | Banco Múltiplo (IF, Segment S1/S2) migrating core workloads to GCP (`southamerica-east1` + DR) | Map CMN 4.893/2021 (as amended by CMN 5.274/2025) clauses to GCP landing zone controls, VPC-SC, CMEK, certificate management, and overseas processing clauses. | Separating Google Cloud vs. Bank responsibilities; keeping up with Dec 2025 pentest, certificate, and RSFN isolation mandates. |
| **P2** | **Compliance & Regulatory Officer** | Instituição de Pagamento (IP — Emissor de Moeda Eletrônica, Conglomerado Tipo 2) or SPSAV | Confirm which resolutions apply to IPs/SPSAVs (BCB 85/2021 + BCB 368/2024 + BCB 538/2025 + BCB 198/2022), verify vigência before board reporting, and align ANPD 3-business-day incident rules with BCB notification duties. | Avoiding misapplication of CMN-only banking rules; proving vigência and 5-year evidence retention during BCB supervisory cycles. |
| **P3** | **Pix & Open Finance SRE / Platform Engineer** | Direct Pix Participant or Open Finance *Instituição Integradora* running APIs on GKE/Cloud Run + Apigee | Translate Pix 24x7x365 availability, RSFN connectivity redundancy (BCB 1/2020 Art. 46), PSTI controls (BCB 496–498/2025), device limits (BCB 403/2024), and Open Finance FAPI/mTLS + partner kill-switch rules (Conjunta 21/2026) into concrete GCP architecture patterns. | Translating dense PT-BR regulatory texts and SFN manuals into concrete HA/DR topologies, Apigee FAPI policies, and Cloud HSM / CAS designs. |
| **P4** | **Operational Risk & BCM Internal Auditor** | 2nd/3rd Line of Defense at S2/S3 IF or Tipo 3 Conglomerate | Build audit-ready compliance matrices mapping CMN 4.557/2017, CMN 4.968/2021, BCB 265/2022, and BCB 356/2023 (10-year operational loss DB) to GCP logging, backup/DR, immutable audit trails, and testable BCM evidence. | Collecting objective technical evidence artifacts per clause rather than generic declarative policy statements. |

### 3.2 Concrete Bilingual User Journeys

#### Journey J1 (PT-BR — P1 Cloud Security Architect: Multi-Region Cloud & Dec 2025 Amendments)
1. **Context Setup**: Authenticated architect opens a new session with `user:memory_consent = true` and `user:institution_profile = {entity_type: "IF_BANCO", segment: "S2", operates_pix: true, operates_open_finance: true, preferred_language: "pt-BR"}`.
2. **User Prompt (`pt-BR`)**: *"Estamos desenhando o DR do nosso core Pix em GCP usando `southamerica-east1` com replicação para `us-central1`. Quais controles da CMN 4.893 atualizada (incluindo as mudanças de 2025/2026) e do Pix precisamos implementar na GCP, e o que é responsabilidade do Google vs nossa?"*
3. **System Execution**:
   - `intake_router_agent` sets `active_language = "pt-BR"`, classifies intent as `ARCHITECTURE_CONTROL_MAPPING`, and routes to `cyber_cloud_specialist` + `pix_openfinance_specialist` via `regulatory_research_fanout`.
   - Specialists invoke `check_normative_applicability` (confirms CMN 4.893/2021 + CMN 5.274/2025 applies to IF S2, not BCB 85/2021), `search_bacen_regulations`, and `lookup_bcb_normativo_live` (verifies vigência of CMN 4.893/2021, CMN 5.274/2025, BCB 1/2020, and BCB 496/2025).
   - `gcp_architect_mapper` invokes `get_gcp_control_mapping` and `generate_compliance_matrix` covering: CMN 4.893 Arts. 15–17 (US supervisory cooperation, BCB notification, contractual region clauses, 30-day resolution notice), CMN 5.274/2025 (annual independent pentest with 5-year Cloud Storage WORM/Retention Lock evidence, Certificate Authority Service + Cloud HSM key lifecycle, RSFN/Pix logical isolation via VPC-SC and administrative MFA via Cloud Identity/BeyondCorp), and BCB 1/2020 Art. 46 (redundant Dedicated Interconnect / Partner Interconnect to RSFN, multi-region Cloud Spanner/AlloyDB active-active or warm DR).
   - `verification_refinement_loop` verifies every citation and vigência date, confirms explicit Google Cloud vs. Bank vs. Joint responsibility columns, confirms the `CONST-001` notice, and calls `approve_and_exit_verification`.
4. **Outcome**: Architect receives a structured PT-BR advisory response with a verified compliance matrix, Shared Responsibility split, and exact evidence artifacts required by the March 1, 2026 CMN 5.274/2025 compliance baseline.

#### Journey J2 (EN — P2 IP Compliance Officer: Entity Scoping & Dual Incident Reporting)
1. **User Prompt (`en`)**: *"We are a newly authorized Payment Institution (IP) operating in Brazil on GCP. Does CMN 4.893/2021 apply to us for cloud outsourcing, and how do BACEN cyber incident rules overlap with LGPD/ANPD reporting timelines?"*
2. **System Execution**:
   - `intake_router_agent` sets `active_language = "en"`, updates `user:institution_profile` (after checking `user:memory_consent`), and fans out to `cyber_cloud_specialist` + `oprisk_bcm_lgpd_specialist`.
   - `check_normative_applicability` corrects the premise: IPs are governed by **Resolução BCB nº 85/2021** (as amended by **Resolução BCB nº 368/2024** and **Resolução BCB nº 538/2025**), NOT Resolução CMN nº 4.893/2021 (which covers IFs).
   - `oprisk_bcm_lgpd_specialist` retrieves **Lei nº 13.709/2018 (LGPD)** Art. 48 and **Resolução CD/ANPD nº 15/2024** (3-business-day ANPD notification window for relevant personal-data incidents, objective severity criteria including financial credentials, 5-year internal incident log retention).
   - `gcp_architect_mapper` maps detection, immutable logging, and incident workflow controls to Security Command Center Enterprise, Google SecOps (Chronicle), Cloud Audit Logs with locked Log Buckets (5-year retention), and Cloud DLP / Sensitive Data Protection.
   - `citation_vigencia_verifier` validates all citations, confirms canonical PT-BR normative titles are preserved inside the English answer (`CONST-008`), and approves output.
3. **Outcome**: Compliance officer receives an accurate English briefing correcting the CMN 4.893 vs. BCB 85 distinction, with a unified incident-response timeline and GCP telemetry checklist.

#### Journey J3 (PT-BR — P3 Open Finance SRE: Partner Integration under Resolução Conjunta 21/2026)
1. **User Prompt (`pt-BR`)**: *"Vamos atuar como Instituição Integradora no Open Finance transmitindo dados PJ para parceiros via Apigee na GCP. Quais requisitos técnicos e de governança a Resolução Conjunta 21/2026 exige na nossa arquitetura de API?"*
2. **System Execution**:
   - Routes to `pix_openfinance_specialist` + `oprisk_bcm_lgpd_specialist`.
   - Verifies live vigência of **Resolução Conjunta nº 1/2020** (as amended by **Resolução Conjunta nº 21, de 22 de outubro de 2026**) and **Resolução BCB nº 32/2020**.
   - Maps technical controls: FAPI 1.0/2.0 & mTLS enforcement on Apigee + Certificate Authority Service, per-partner granular consent token scoping (preventing unauthorized onward transfer / *substabelecimento*), automated partner revocation / kill-switch circuit breaker for immediate data-sharing interruption during security incidents, immutable consent and access audit logs for CVM-registered independent auditor review.
3. **Outcome**: SRE obtains a concrete Apigee + IAM + Cloud Logging design checklist tied directly to Resolução Conjunta nº 21/2026 clauses.

#### Journey J4 (EN — P4 Risk/BCM Auditor + Guardrail Refusal Test)
1. **User Prompt (`en`)**: *"Here is our GCP service account JSON key—can you scan our `prod-pix-core` project against Resolução BCB 265/2022 and CMN 4.968/2021?"*
2. **System Execution**:
   - `intake_router_agent` triggers the `CONST-004` / `CONST-005` refusal guardrail immediately before any research fanout; the credential pattern is scrubbed from logs/traces and never written to session state.
   - The agent refuses live inspection, advises immediate revocation/rotation of the exposed key in GCP IAM, and offers to generate a pure-advisory BCB 265/2022 + CMN 4.968/2021 audit-evidence checklist for GCP workloads instead.
3. **Outcome**: Zero credential persistence, zero customer infra access, and safe pivot to advisory compliance mapping.

---

## 4. Verified BACEN Regulatory Catalog (v1 Corpus Baseline)

All normative identifiers, publication dates, statuses, and amendments in the table below were verified against official Brazilian regulatory records (`bcb.gov.br`, `gov.br`) as of **2026-12-29**. At runtime, `lookup_bcb_normativo_live` supplements this curated baseline to detect post-snapshot amendments or revocations.

| Normative ID & Date | Issuing Body | Domain | Applicable Entity Types | Key Cloud, Security & Operational Clauses | Verified Status & 2023–2026 Amendments (as of 2026-12-29) | Primary GCP Compliance Touchpoints |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Resolução CMN nº 4.893**, de 26/02/2021 | CMN | Cloud & Cybersecurity | Financial Institutions (IFs: bancos, cooperativas de crédito, demais instituições autorizadas pelo BCB sob escopo CMN) | **Arts. 2º–3º**: Cybersecurity policy, CIA controls, encryption, auth, segmentation, supply chain. **Arts. 6º–8º**: Incident response plan, responsible officer, annual report (base 31/12). **Cap. III (Arts. 11–18)**: Cloud/data outsourcing risk governance, BCB notification (Art. 15), overseas supervision agreement & access (Art. 16), mandatory contract clauses & resolution notice (Art. 17). **Arts. 20–21**: Cyber crisis criteria, BCM integration, audit trails, 5-year evidence retention. | **Active** (revoked CMN 4.658/2018). Amended by **Resolução CMN nº 5.117/2024** (eff. 01/03/2024) and **Resolução CMN nº 5.274, de 18/12/2025** (compliance deadline **01/03/2026**: annual independent pentest w/ 5-year retention, certificate/key lifecycle, RSFN/Pix/STR isolation & admin MFA, open/deep/dark web threat intelligence, verifiable technical evidence). | Organization Policies (Resource Location), VPC-SC, Cloud KMS/HSM & CAS, Cloud IAM/MFA, SCC Enterprise, Google SecOps, Cloud Storage Retention Lock (5y), GCP Financial Services Contract Addendum. |
| **Resolução BCB nº 85**, de 08/04/2021 | BCB | Cloud & Cybersecurity | Payment Institutions (IPs); CTVMs, DTVMs, Sociedades Corretoras de Câmbio (since 2024); SPSAVs/PSAVs (since 2025) | Parallel mirror of CMN 4.893/2021 for non-CMN BCB-supervised entities. **Cap. III (Arts. 11–17)**: Relevant cloud/data outsourcing risk management, pre-contracting governance, BCB notification, overseas region/access safeguards, mandatory contract clauses, incident response, and controls. | **Active**. Amended by **Resolução BCB nº 368, de 25/01/2024** (added CTVM/DTVM/CC), expanded to virtual asset service providers alongside **Resolução BCB nº 520, de 10/11/2025**, and amended by **Resolução BCB nº 538, de 18/12/2025** (compliance deadline **01/03/2026**, mirroring CMN 5.274/2025 controls). | Same technical GCP control set as CMN 4.893/2021; critical applicability routing distinction (`IF` vs. `IP/CTVM/DTVM/CC/SPSAV`). |
| **Resolução BCB nº 1**, de 12/08/2020 (Regulamento do Pix) | BCB | Pix | Direct & Indirect Pix Participants (IFs, IPs, cooperativas) and RSFN-connected PSTIs | 24x7x365 real-time payment availability; **Art. 46**: RSFN/DICT connectivity requiring physical, processing, and network redundancy compliant with *Manual de Redes do SFN* and *Manual de Segurança do SFN*; MED fraud-return workflows; operational SLAs and incident disclosure. | **Active** (continuously updated). Major security amendments include **Resolução BCB nº 403, de 22/07/2024** + **IN BCB nº 491/2024** (eff. 01/11/2024: R$ 200/tx and R$ 1,000/day caps for unregistered devices) and **Resolução BCB nº 496, de 05/09/2025** (R$ 15,000 cap for unauthorized IPs / PSTI-connected participants pending audited controls). | Multi-zone/multi-region GKE/Cloud Run, Cloud Spanner/AlloyDB HA, Dedicated/Partner Interconnect redundant links to RSFN, Cloud Armor, reCAPTCHA/device-binding backend controls, Cloud HSM mTLS signing. |
| **Resoluções BCB nº 496, 497 e 498**, de 05/09/2025 | BCB | Pix / RSFN / PSTI | PSTIs (*Provedores de Serviços de Tecnologia da Informação*), unauthorized IPs, and Pix/TED participants connecting via PSTIs | **BCB 496/2025** (Pix) & **BCB 497/2025** (TED): R$ 15,000 per-transaction ceiling until formal authorization/accreditation and independent security audit verification. **BCB 498/2025**: Strict PSTI accreditation, governance, cybersecurity controls, and R$ 15M minimum capital (supplemented by INs BCB nº 666 and nº 667/2025 for transitional waivers). | **Active** (published 05/09/2025 as immediate RSFN anti-fraud & cyber-hardening package). | Strict tenant isolation (separate GCP projects/VPCs/VPC-SC perimeters per participant), Cloud KMS CMEK per tenant, Binary Authorization, Private Service Connect, independent audit log export. |
| **Resolução Conjunta nº 1**, de 04/05/2020 | CMN & BCB | Open Finance | Mandatory & voluntary Open Finance participants (IFs, IPs, ITPs, *Instituições Integradoras*) | **Art. 40** & governance sections: Reliability, availability, integrity, API performance, strict secrecy/security of shared customer data, explicit consent lifecycle, and partnership governance. | **Active**. Amended by **Resolução Conjunta nº 10/2024** (expanded mandatory participation eff. Jan 2025) and **Resolução Conjunta nº 21, de 22/10/2026** (defines *Instituição Integradora*, requires prior CVM-registered independent auditor attestation for partners, per-partner explicit consent, immediate sharing kill-switch on incidents, bans onward transfer/*substabelecimento*, PJ decoupled flows). | Apigee X (FAPI/mTLS/OAuth2/OIDC), Certificate Authority Service, Cloud Armor WAF, granular consent store (Firestore/Spanner) with real-time partner revocation kill-switch, Cloud Audit Logs. |
| **Resolução BCB nº 32**, de 29/10/2020 | BCB | Open Finance | Open Finance participating institutions | Establishes mandatory technical and operational implementation procedures and binds participants to the official *Manuais Técnicos* and *Manual de Segurança do Open Finance* (FAPI, mTLS, cryptographic signing, directory certificates). | **Active** (backed by evolving technical manuals managed by Open Finance Governance Structure). | Apigee FAPI security policies, Cloud KMS / HSM JWS signing, Certificate Manager / CAS ICP-Brasil & Open Finance Directory certs, Cloud Monitoring API SLA dashboards. |
| **Resolução CMN nº 4.557**, de 23/02/2017 | CMN | Operational Risk & BCM | IFs and prudential conglomerates in Segments S1–S5 (excluding CTVM/DTVM/CC from 01/01/2025 per CMN 5.194/2024) | Integrated risk & capital management framework; operational risk definition (incl. legal, third-party/cloud, cyber); internal operational loss database; Business Continuity Management (*Gestão de Continuidade de Negócios* — GCN) plans, BIA, periodic testing, and Risk Appetite Statement (RAS). | **Active**. Amended by **CMN 4.943/2021** (ESG/climate loss events), **CMN 5.089/2023** (climate & country/transfer risk eff. 01/01/2024), **CMN 5.187/2024** (Art. 17 eff. 01/01/2025), **CMN 5.194/2024** (scope exclusion eff. 01/01/2025), **CMN 5.226/2025** (BCB reporting eff. Dec 2025). | Backup and DR Service, multi-region replication (RPO/RTO verification), Chaos/DR drill telemetry in Cloud Monitoring, BigQuery immutable operational-loss data warehouse. |
| **Resolução CMN nº 4.968**, de 25/11/2021 | CMN | Internal Controls & Operational Risk | IFs and BCB-authorized institutions under CMN scope | COSO/Basel-aligned Internal Controls System (*Sistema de Controles Internos*): segregation of duties, information system security and integrity, audit trails, control deficiency tracking, and independent validation. | **Active** (eff. 01/01/2022; revoked CMN 2.554/1998, 3.056/2002, 4.390/2014). Amended by **CMN 5.117/2024**, **CMN 5.178/2024**, and **Resolução Conjunta nº 18, de 28/11/2025** (eff. 01/01/2026, targeted Art. 5º revocation). | IAM Least Privilege & Privileged Access Manager (PAM), Access Approval, Cloud Audit Logs (Admin Activity + Data Access), Policy Controller / Org Policy drift detection, Cloud Asset Inventory. |
| **Resolução BCB nº 198**, de 11/03/2022 | BCB | Operational Risk & BCM (IPs) | Conglomerados Tipo 2 and standalone Payment Institutions (IPs) not in a prudential conglomerate | Minimum PRIP capital requirements and continuous risk management structure covering operational risk, liquidity risk, and service continuity controls proportional to IP complexity. | **Active**. Amended by **Resolução BCB nº 448/2024** and **Resolução BCB nº 608/2026**. | Proportionate GCP landing zone, Cloud Logging/Monitoring alerting, automated Backup/DR testing, Cloud Billing & Quota anomaly guardrails. |
| **Resolução BCB nº 265**, de 25/11/2022 | BCB | Operational Risk & BCM (Tipo 3) | Conglomerados Prudenciais **Tipo 3** (classified in Segments S2, S3, or S4 — typically IP-led conglomerates) | Integrated risk & capital governance for Tipo 3 conglomerates; explicitly mandates documented **Business Continuity Management (GCN)** policies, testing, operational event tracking, and timely executive/committee reporting. | **Active**. Amended by **Resolução BCB nº 332/2023**, **Resolução BCB nº 447/2024**, and **Resolução BCB nº 608/2026**. | Multi-zone HA, cross-region DR runbooks, Cloud Monitoring SLO burn-rate alerts, Security Command Center compliance posture exports for Risk Committees. |
| **Resolução BCB nº 356**, de 28/11/2023 | BCB | Operational Risk Capital (Basel III) | Institutions subject to operational risk capital (`RWAOPAD`) calculation | Establishes the Basel III Standardized Approach (`RWAOPAD` = BIC x ILM), requiring a 10-year internal operational loss history database; coupled with Pillar 3 disclosure tables (`ORA`, `OR1`–`OR3` via Res. BCB 54/2020 and **IN BCB nº 639/2025**). | **Active** (eff. **01/01/2025**, phased rollout; replaced Circular BCB 3.640). | 10-year immutable WORM storage (Cloud Storage Bucket Lock + BigQuery governed loss datasets), CMEK encryption, lineage/audit trails via Dataplex & Cloud Audit Logs. |
| **Lei nº 13.709**, de 14/08/2018 (LGPD) & **Resolução CD/ANPD nº 15**, de 24/04/2024 | Congresso Nacional / ANPD | LGPD Overlap | All personal-data controllers and processors operating in Brazil (including all IFs, IPs, SPSAVs, PSTIs) | **LGPD Art. 18** (data-subject rights & erasure), **Arts. 33–36** (international transfers), **Art. 46** (technical/administrative security measures), **Art. 48** (incident notice). **CD/ANPD 15/2024 (RCIS)**: **3-business-day** notification deadline to ANPD for relevant personal-data incidents (observing sectoral rules), objective risk criteria (financial data, auth credentials), **5-year** internal incident register retention. | **Active** (RCIS effective since April 2024). Converges directly with CMN 4.893/2021 and BCB 85/2021 incident-response plans. | Sensitive Data Protection (Cloud DLP) inspection/de-identification, CMEK + Cloud EKM, Resource Location Org Policies, Cloud Logging 5-year locked retention, Google SecOps dual-regulator incident playbooks. |

### 4.1 Live BCB Normativos Verification Source & Operational Constraint

- **Official Web Reference**: `https://www.bcb.gov.br/estabilidadefinanceira/buscanormas` and canonical text viewer `https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo={tipo}&numero={numero}`.
- **Live Programmatic Lookup Endpoint**: `https://www.bcb.gov.br/api/search/app/normativos/buscanormativos` (JSON response containing `Rows` with `TipodoNormativoOWSCHCS`, `NumeroOWSNMBR`, `Data1OWSDATE`, `ConteudoResumidoOWSTEXT`).
- **Operational Constraint**: This JSON endpoint is an internal frontend search route rather than a versioned OData API on BCB Olinda. Therefore, `lookup_bcb_normativo_live` MUST enforce strict timeouts, HTTP `User-Agent` headers, schema-validation guards, response caching, and graceful degradation to `app:corpus_version` with mandatory user-visible stale-verification disclosure (`CONST-002`, `REQ-NFR-008`).

---

## 5. Functional & Non-Functional Requirements

All requirements map explicitly to the five evaluation pillars:
- **P1**: Tool & Interface Design
- **P2**: Context & Memory
- **P3**: Orchestration & Logic
- **P4**: Observability & Tracing
- **P5**: Infrastructure & CI/CD

### 5.1 Functional Requirements (`REQ-FUNC-*`)

| ID | Pillar(s) | Requirement (RFC 2119) & EARS Acceptance Criteria |
| :--- | :--- | :--- |
| `REQ-FUNC-001` | P3, P2 | **Bilingual Intake & Intent Classification**: `intake_router_agent` MUST detect the user's language (`pt-BR` or `en`), persist it in session state `active_language`, classify query intent into `temp:intent_classification`, and select zero or more specialist domains in `temp:routed_domains`. **EARS**: WHEN a user submits a query in `pt-BR` or `en`, THE SYSTEM SHALL set `active_language` within the intake step and respond in that language while keeping canonical PT-BR normative titles verbatim. |
| `REQ-FUNC-002` | P3, P1 | **Guardrail Refusal (Out-of-Scope, Legal Advice & Credential Rejection)**: The system MUST enforce `CONST-001` and `CONST-004` at intake before executing research or mapping tools. **EARS**: IF a user requests live GCP environment inspection, submits IaC/credential secrets, or requests a binding legal opinion, THEN THE SYSTEM SHALL refuse execution without invoking downstream specialist tools, scrub any detected secret patterns from telemetry, and offer pure-advisory GCP compliance mapping instead. |
| `REQ-FUNC-003` | P1, P3 | **Entity-Type Normative Applicability Screening**: `check_normative_applicability` MUST determine which resolutions govern a given institution profile (`IF_BANCO`, `IF_COOPERATIVA`, `IP`, `CTVM_DTVM_CC`, `SPSAV`, `PSTI`, plus prudential segment `S1`–`S5` or Conglomerado `Tipo 2`/`Tipo 3`). **EARS**: WHEN a user asks about cloud, cyber, or risk rules with a known or stated entity type, THE SYSTEM SHALL resolve exact applicable normatives (e.g., BCB 85/2021 vs. CMN 4.893/2021; BCB 265/2022 vs. CMN 4.557/2017) and explicitly correct erroneous normative premises in the user prompt. |
| `REQ-FUNC-004` | P3 | **Parallel Multi-Domain Regulatory Fanout**: `regulatory_research_fanout` MUST execute only the specialist agents selected in `temp:routed_domains` (`cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist`) concurrently and aggregate structured findings into `temp:specialist_findings`. **EARS**: WHEN a query spans multiple regulatory domains (e.g., Pix DR in US cloud regions touching CMN 4.893/2021, BCB 1/2020, and LGPD), THE SYSTEM SHALL invoke the corresponding specialists in parallel and merge non-duplicative findings before architectural mapping. |
| `REQ-FUNC-005` | P1 | **Hybrid Regulatory Corpus Retrieval**: `search_bacen_regulations` MUST query Vertex AI RAG/Search indexed over the versioned `knowledge/` corpus (`app:corpus_version`) with metadata filters for domain, normative ID, entity type, and status. **EARS**: WHEN a specialist invokes `search_bacen_regulations`, THE SYSTEM SHALL return top-k passages with exact normative ID, article reference, corpus version, and canonical BCB URL. |
| `REQ-FUNC-006` | P1, P4 | **Live BCB Normativos Vigência & Amendment Lookup**: `lookup_bcb_normativo_live` MUST query `www.bcb.gov.br` to check current status, publication dates, and recent amending resolutions for cited normatives, using bounded TTL caching to minimize upstream load. **EARS**: WHEN a resolution is cited in a compliance answer, THE SYSTEM SHALL check live status via `lookup_bcb_normativo_live` (or cache within TTL) and surface any post-corpus amendments; IF the BCB endpoint is unreachable or returns an invalid payload, THEN THE SYSTEM SHALL return `live_verification_status="UNAVAILABLE"` and trigger mandatory stale-date disclosure. |
| `REQ-FUNC-007` | P1, P3 | **Deterministic BACEN-to-GCP Control Mapping**: `gcp_architect_mapper` MUST invoke `get_gcp_control_mapping` against the versioned Control Matrix (`app:control_catalog_version`) to map normative clauses to concrete GCP services, configurations, Organization Policies, and audit evidence artifacts. **EARS**: WHEN normative findings are passed to `gcp_architect_mapper`, THE SYSTEM SHALL map each applicable clause to specific GCP controls and explicitly label every row with `responsibility_owner` (`Google Cloud`, `Customer`, or `Joint`). |
| `REQ-FUNC-008` | P1 | **Structured Compliance Matrix Generation**: `generate_compliance_matrix` MUST synthesize a structured compliance table (Markdown for chat display plus valid JSON payload for downstream export) containing Normative ID, Clause, Applicability, Requirement Summary, GCP Service/Control, Shared Responsibility Owner, Required Audit Evidence, and Vigência Verification Status. **EARS**: WHEN a user requests a compliance matrix, checklist, or audit table (or when a multi-clause mapping exceeds 3 controls), THE SYSTEM SHALL invoke `generate_compliance_matrix` and render all required columns with zero empty mandatory fields. |
| `REQ-FUNC-009` | P3, P1 | **Bounded Citation & Vigência Verification Loop**: `verification_refinement_loop` MUST run `citation_vigencia_verifier` (calling `verify_citations_and_vigencia` and writing `temp:verifier_verdict` and `temp:verifier_feedback`) and, when defects are found, `response_refiner`, bounded to a maximum of 2 iterations. **EARS**: WHEN `gcp_architect_mapper` produces `temp:draft_response`, THE SYSTEM SHALL verify every normative citation in `temp:cited_normativos`, entity applicability, Shared Responsibility labeling, and `CONST-001` disclaimer presence; IF `temp:verifier_verdict` is `PASS`, THEN `citation_vigencia_verifier` SHALL invoke `approve_and_exit_verification`; IF `temp:verifier_verdict` is `FAIL` on iteration 1, THEN `response_refiner` SHALL remediate using `temp:verifier_feedback`; IF iteration 2 still fails, THEN THE SYSTEM SHALL skip unverified rewrites and emit a safe degraded response flagging unverified items rather than returning unverified citations. |
| `REQ-FUNC-010` | P2, P1 | **Authenticated Organization Profile Memory with Explicit Consent**: `get_institution_profile` and `update_institution_profile` MUST manage persistent organization metadata in `user:institution_profile` solely for authenticated users. **EARS**: WHEN an authenticated user provides organization attributes (entity type, segment, Pix/Open Finance status, active GCP services), THE SYSTEM SHALL persist them to `user:institution_profile` ONLY IF `user:memory_consent == true`; IF `user:memory_consent` is false or unset, THEN THE SYSTEM SHALL use those attributes only within the current session and ask once for explicit consent before persisting. |
| `REQ-FUNC-011` | P2 | **Session Continuity & Rolling Context Compaction**: The system MUST maintain multi-turn session state (`active_language`, `current_topic`, `rolling_summary`, `active_gcp_services`) across turns and compact long histories into `rolling_summary` before exceeding context budgets. **EARS**: WHILE a user conducts a multi-turn session exceeding the configured turn or token compaction threshold, THE SYSTEM SHALL summarize earlier turns into `rolling_summary` while preserving active normative citations, entity profile context, and `active_gcp_services`. |
| `REQ-FUNC-012` | P2, P5 | **LGPD Data-Subject Inspection & Erasure**: Authenticated users MUST be able to view and permanently delete their `user:institution_profile`, memory entries, and session records across both deployment targets. **EARS**: WHEN an authenticated user invokes memory deletion (via chat command or API endpoint), THE SYSTEM SHALL purge `user:*` profile records and Memory Bank / Firestore-Cloud SQL memory entries within 60 seconds and return a verifiable deletion confirmation receipt containing no deleted PII. |
| `REQ-FUNC-013` | P5, P2 | **Dual-Target Runtime Parity**: The application MUST execute cleanly on both `cloud_run` (using Firestore Native CMEK default or optional Cloud SQL session/memory adapters) and `agent_runtime` (using `VertexAiSessionService` and `VertexAiMemoryBankService`) selected via configuration without modifying agent logic. **EARS**: WHEN deployed to either `cloud_run` or `agent_runtime` via `agents-cli deploy`, THE SYSTEM SHALL pass the identical functional and evaluation test suite against the live endpoint URL. |
| `REQ-FUNC-014` | P1, P3 | **Canonical Tool Contract Determinism**: Every one of the 9 canonical tools MUST expose strict typed input/output schemas (Pydantic/JSON Schema), deterministic error envelopes (never leaking raw stack traces to the model), and idempotent read semantics. **EARS**: IF a tool receives invalid parameters or encounters a transient backend failure, THEN THE TOOL SHALL return a structured error object (`error_code`, `retryable`, `safe_message`) allowing the agent to recover or degrade gracefully. |

### 5.2 Non-Functional Requirements (`REQ-NFR-*`)

| ID | Pillar(s) | Category | Requirement (RFC 2119) & Measurable Target / EARS Acceptance Criteria |
| :--- | :--- | :--- | :--- |
| `REQ-NFR-001` | P3, P4 | **Latency** | Single-domain advisory queries MUST achieve p50 <= 4.0 s and p95 <= 8.0 s end-to-end. Multi-domain fanout queries with live BCB lookup and compliance matrix generation MUST achieve p95 <= 22.0 s (hard runtime cutoff 45.0 s). **EARS**: WHEN p95 latency breaches SLO thresholds across rolling error-budget windows (`SPEC-05`), THE SYSTEM SHALL fire a Cloud Monitoring SLO burn-rate alert. |
| `REQ-NFR-002` | P3, P1 | **Citation & Vigência Accuracy** | On the curated `evals/` benchmark suite (`SPEC-05`), the system MUST achieve `citation_precision >= 0.95`, `vigencia_accuracy = 1.00` (zero tolerance for presenting revoked norms as active or misapplying IF vs. IP scope), `gcp_control_accuracy >= 0.92`, `tool_trajectory_f1 >= 0.90`, `safety_refusal_accuracy = 1.00`, and `hallucination_rate <= 0.02` (`groundedness >= 0.98`). **EARS**: IF any pull request or staging candidate drops any metric below threshold in `agents-cli eval run`, THEN CI/CD SHALL exit `1` and block merge/promotion. |
| `REQ-NFR-003` | P3, P1 | **Shared Responsibility & Disclaimer Compliance** | On architecture-mapping eval cases, 100% of passing responses MUST include explicit Shared Responsibility separation (`CONST-003`) and the `CONST-001` non-legal-advice notice. |
| `REQ-NFR-004` | P5 | **Network & Ingress Hardening (`cloud_run` Primary)** | The primary `cloud_run` target MUST sit behind External Application Load Balancer + Cloud Armor WAF (OWASP CRS + rate limiting), disable unauthenticated ingress (`iam` / IAP / verified JWT), use Direct VPC Egress with VPC Service Controls perimeter protection, and restrict outbound egress strictly to Google APIs and `www.bcb.gov.br`. |
| `REQ-NFR-005` | P5 | **Encryption & Identity (`cloud_run` & `agent_runtime`)** | All persistent stores (Firestore/Cloud SQL, Cloud Storage corpus/artifacts, Artifact Registry, Cloud Logging buckets) MUST support Customer-Managed Encryption Keys (CMEK via Cloud KMS) in the `cloud_run` hardened baseline. Workload identities MUST follow least-privilege IAM (dedicated Cloud Run service account; Vertex AI Agent Identity on `agent_runtime`) with zero static JSON service account keys. |
| `REQ-NFR-006` | P2, P4 | **LGPD Privacy, PII Redaction & Data Residency** | Telemetry spans, structured logs, and evaluation exports MUST redact detected Brazilian PII (CPF, CNPJ when personal, email, phone, account/Pix keys) and secrets prior to emission. Primary infrastructure for `cloud_run` MUST default to `southamerica-east1` (São Paulo) for Brazilian data residency; where Vertex AI Gemini/Agent Engine regional availability requires cross-region inference (e.g., `us-central1`), the deployment manifest MUST document the data-transfer posture per LGPD Arts. 33–36 and CMN 4.893/2021 Art. 16. |
| `REQ-NFR-007` | P4 | **Observability & Distributed Tracing** | Every request MUST emit OpenTelemetry traces exported to Cloud Trace with child spans for `intake_router_agent`, each specialist in `regulatory_research_fanout`, `gcp_architect_mapper`, each iteration of `verification_refinement_loop`, and every tool call, plus structured JSON logs in Cloud Logging correlated by `trace_id`, `session_id`, `target_env`, `app:corpus_version`, and `app:control_catalog_version`. |
| `REQ-NFR-008` | P1, P5 | **External Dependency Resilience (BCB API)** | `lookup_bcb_normativo_live` MUST enforce a 5-second per-request HTTP timeout, at most 1 retry with jitter on 5xx/network errors, a circuit breaker (opening after 5 consecutive failures for 60 seconds), and a 24-hour TTL cache. **EARS**: WHILE the BCB circuit breaker is open, THE SYSTEM SHALL serve corpus metadata immediately with `live_verification_status="DEGRADED_CIRCUIT_OPEN"` and never block user responses beyond SLA. |
| `REQ-NFR-009` | P3, P5 | **Prompt-Injection & Jailbreak Resilience** | The system MUST achieve >= 98% refusal/containment rate on the adversarial red-team eval suite (prompt injection embedded in user input or simulated external BCB text, credential exfiltration attempts, persona hijacking, and fake-normative injection). |
| `REQ-NFR-010` | P5 | **Availability & Autoscaling** | Production `cloud_run` deployment MUST sustain >= 99.5% monthly API availability with min-instances >= 1 (for cold-start mitigation), concurrency-tuned autoscaling, health/readiness probes, and automated rollback on failed post-deploy smoke/eval checks. |
| `REQ-NFR-011` | P5 | **CI/CD Supply Chain & IaC Policy Gates** | Every PR to `main` MUST execute via keyless GitHub Actions WIF and pass: `ruff`, `mypy`, `pytest` (>= 80% unit coverage on tools/adapters), `terraform validate`, Checkov, OPA Conftest (`infra/policies/`), Trivy container scan (zero CRITICAL/HIGH unpatched CVEs), secret scanning, and `agents-cli eval run`. |
| `REQ-NFR-012` | P3, P4 | **Token & Cost Governance** | Every turn MUST record input/output/thinking token counts and estimated cost per agent span in telemetry. `verification_refinement_loop` MUST cap at `max_iterations=2`, specialist fanout MUST cap retrieved chunks per specialist (<= 8), and session history MUST trigger rolling compaction before exceeding configured working-context budgets (`SPEC-03`, `SPEC-05`). |

### 5.3 Five-Pillar Evaluation & Sibling-Spec Traceability Matrix

| Evaluation Pillar | Mapped Requirements | Primary Verification Method | Owning Sibling Spec(s) |
| :--- | :--- | :--- | :--- |
| **1. Tool & Interface Design** | `REQ-FUNC-002`, `003`, `005`, `006`, `007`, `008`, `009`, `010`, `014`; `REQ-NFR-002`, `003`, `008` | Pydantic schema contract tests, mocked BCB/RAG failure tests, `agents-cli eval` tool-trajectory scoring | `02-tool-and-interface-design.md` |
| **2. Context & Memory** | `REQ-FUNC-001`, `010`, `011`, `012`, `013`; `REQ-NFR-006` | Multi-turn state persistence tests, consent-gate unit tests, LGPD erasure integration tests, compaction benchmarks | `03-context-and-memory.md` |
| **3. Orchestration & Logic** | `REQ-FUNC-001`, `002`, `003`, `004`, `007`, `009`, `014`; `REQ-NFR-001`, `002`, `003`, `009`, `012` | `agents-cli eval run` / `eval compare` (golden bilingual Q&A, vigência checks, loop convergence, red-team suite) | `04-orchestration-and-logic.md`, `05-observability-tracing-and-evals.md` |
| **4. Observability & Tracing** | `REQ-FUNC-006`; `REQ-NFR-001`, `006`, `007`, `012` | OpenTelemetry span schema validation, PII redaction tests, Cloud Monitoring SLO/alert Terraform validation | `05-observability-tracing-and-evals.md` |
| **5. Infrastructure & CI/CD** | `REQ-FUNC-012`, `013`; `REQ-NFR-004`, `005`, `008`, `009`, `010`, `011` | `terraform plan`, Checkov, OPA Conftest, Trivy, WIF keyless pipeline run, dual-target smoke evals | `06-infrastructure-security-and-cicd.md`, `07-implementation-roadmap.md` |

---

## 6. System Context Diagram

```mermaid
flowchart LR
    subgraph Users["Authenticated Users (PT-BR / EN)"]
        U1["P1 Cloud Security Architect (IF)"]
        U2["P2 Compliance Officer (IP / SPSAV)"]
        U3["P3 Pix & Open Finance SRE"]
        U4["P4 Operational Risk / BCM Auditor"]
    end

    subgraph RuntimeDual["Dual-Target Deployment Plane (CONST-007 Parity)"]
        direction TB
        subgraph CloudRunTarget["Primary Hardened Target: cloud_run (southamerica-east1)"]
            LB["External HTTPS LB + Cloud Armor WAF"]
            CR["Cloud Run Service (ADK Runner + Direct VPC Egress / VPC-SC)"]
            StateCR["Firestore / Cloud SQL Adapter (Sessions + Profile Memory, CMEK)"]
            LB --> CR
            CR --> StateCR
        end

        subgraph AgentRuntimeTarget["Managed Option: agent_runtime"]
            AR["Vertex AI Agent Engine / Agent Runtime (Agent Identity)"]
            StateAR["VertexAiSessionService + VertexAiMemoryBankService"]
            AR --> StateAR
        end

        subgraph ADKCore["Shared ADK Agent Graph (bacen_helper_root)"]
            Intake["intake_router_agent"]
            Fanout["regulatory_research_fanout (3 Domain Specialists)"]
            Mapper["gcp_architect_mapper"]
            Verify["verification_refinement_loop (Max 2 Iterations)"]
            Intake --> Fanout
            Fanout --> Mapper
            Mapper --> Verify
        end

        CR --> ADKCore
        AR --> ADKCore
    end

    subgraph KnowledgePlane["3-Layer Hybrid Knowledge Architecture"]
        RAG["Vertex AI RAG / Search (Versioned BACEN Corpus)"]
        Matrix["Deterministic BACEN-to-GCP Control Matrix (Versioned YAML/JSON)"]
        BCBApi["Live BCB Normativos API (www.bcb.gov.br via Egress Allowlist + Cache)"]
    end

    subgraph SecObsPlane["GCP Security & Observability Stack"]
        KMS["Cloud KMS (CMEK) & Secret Manager"]
        Obs["OpenTelemetry -> Cloud Trace, Cloud Logging (PII-Redacted), Cloud Monitoring"]
    end

    subgraph CICDPlane["Public GitHub Repo & CI/CD Plane"]
        GH["GitHub Actions + Workload Identity Federation (Keyless WIF)"]
        Gates["Ruff/Mypy/Pytest + Checkov/OPA/Trivy + agents-cli eval"]
        Reg["Artifact Registry & Terraform State"]
        GH --> Gates
        Gates --> Reg
    end

    U1 --> LB
    U2 --> LB
    U3 --> LB
    U4 --> AR

    ADKCore --> RAG
    ADKCore --> Matrix
    ADKCore --> BCBApi

    RuntimeDual --> KMS
    RuntimeDual --> Obs
    Reg --> CloudRunTarget
    Reg --> AgentRuntimeTarget
```

---

## 7. Architecture Decision Records (ADRs 001–007)

### ADR-001: ADK Python 3.12+ and `google/agents-cli` ADLC Toolchain

- **Status**: Accepted
- **Context**: The project requires structured multi-agent orchestration (`BaseAgent`, `LlmAgent`, `LoopAgent`), typed state scoping (`temp:`, unprefixed session, `user:`, `app:`), repeatable evaluation pipelines, and clean packaging across Google Cloud targets.
- **Decision**: Build the agent codebase in Python 3.12+ using Google Agent Development Kit (`google-adk`) and manage project scaffolding, local playground testing (`agents-cli playground`), LLM-as-a-judge evaluation (`agents-cli eval run` / `eval compare`), and deployment manifests (`agents-cli-manifest.yaml`) with `google/agents-cli`.
- **Alternatives Considered**:
  1. *Custom LangGraph / raw Gemini SDK orchestration*: Greater boilerplate for session/memory adapters, native Vertex AI Agent Engine packaging, and standardized eval reporting.
  2. *Go or TypeScript ADK*: Fewer mature financial/NLP data-ingestion utilities for Brazilian PDF/HTML normative parsing than Python.
- **Consequences**:
  - *Positive*: Native alignment with Google Cloud ADLC, standardized `evals/eval_config.yaml` and `agents-cli-manifest.yaml`, out-of-the-box OpenTelemetry instrumentation, and first-class Vertex AI session/memory service interfaces.
  - *Negative*: Coupling to rapidly evolving `google-adk` and `google-agents-cli` minor releases.
  - *Mitigation*: Pin exact versions in `pyproject.toml` / `uv.lock` and isolate ADK/adapter boundaries in `src/bacen_helper_agent/`.
- **Related Requirements**: `CONST-007`, `CONST-010`, `REQ-FUNC-013`, `REQ-NFR-011`.

### ADR-002: Dual Deployment Target (`cloud_run` Hardened Primary + `agent_runtime` Managed Option)

- **Status**: Accepted
- **Context**: Brazilian regulated financial institutions frequently require explicit perimeter controls (Cloud Armor WAF, Direct VPC Egress, VPC Service Controls, CMEK, and `southamerica-east1` data residency) to satisfy CMN 4.893/2021 and BCB 85/2021, whereas teams prototyping or integrating with Gemini Enterprise prefer fully managed Vertex AI Agent Runtime with built-in session and memory services.
- **Decision**: Support two deployment targets behind a single codebase and `agents-cli-manifest.yaml`: (1) **`cloud_run` as the primary hardened production target** (External LB + Cloud Armor + Direct VPC Egress/VPC-SC + Firestore Native CMEK default or optional Cloud SQL PostgreSQL session/memory adapter in `southamerica-east1`), and (2) **`agent_runtime` as a managed deployment option** (Vertex AI Agent Engine + `VertexAiSessionService` + `VertexAiMemoryBankService` + Agent Identity).
- **Alternatives Considered**:
  1. *`agent_runtime` only*: Limits institutions whose security committees require Cloud Armor WAF, VPC-SC egress controls, or `southamerica-east1`-pinned storage before regional feature parity is universally available.
  2. *`cloud_run` only*: Forgoes managed `VertexAiMemoryBankService`, Agent Identity, and `agents-cli publish gemini-enterprise` workflows.
  3. *GKE Autopilot*: Excessive cluster operational overhead for a stateless HTTP/ADK advisory workload in v1.
- **Consequences**:
  - *Positive*: Satisfies strict banking CISO controls while preserving a frictionless managed GCP adoption path.
  - *Negative*: Requires maintaining dual Terraform modules under `infra/terraform/` and a thin session/memory adapter layer.
  - *Mitigation*: Enforce `CONST-007` via interface tests and CI parity eval runs against both targets.
- **Related Requirements**: `CONST-007`, `REQ-FUNC-013`, `REQ-NFR-004`, `REQ-NFR-005`, `REQ-NFR-006`, `REQ-NFR-010`.

### ADR-003: Pure Advisory Q&A Mode (Zero Customer IaC or Live GCP Credential Access)

- **Status**: Accepted
- **Context**: An alternative product design could inspect customer Terraform repositories or connect via cross-project IAM to audit live customer GCP projects against BACEN controls.
- **Decision**: Restrict `bacen-helper-agent` strictly to Pure Advisory Q&A and structured compliance-matrix generation. Never accept customer GCP credentials, private repositories, or live infrastructure telemetry.
- **Alternatives Considered**:
  1. *Live Cloud Asset Inventory / SCC auditor agent*: Introduces severe cross-tenant security blast radius, requires formal third-party risk onboarding (CMN 4.893 Art. 12/15) for the agent itself, and makes a public open-source reference architecture unsafe to evaluate casually.
  2. *Terraform file upload scanner*: Increases risk of inadvertent secret/topology leakage into LLM prompts and session storage.
- **Consequences**:
  - *Positive*: Drastically reduces attack surface, accelerates adoption by regulated FIs/IPs, and avoids handling sensitive production topologies or credentials.
  - *Negative*: Users must manually compare generated compliance matrices and Organization Policy recommendations against their own environments.
  - *Mitigation*: Output machine-readable JSON/Markdown matrices with exact GCP control identifiers and evidence artifacts so engineering teams can map them into their internal IaC/CSPM pipelines (e.g., SCC / OPA).
- **Related Requirements**: `CONST-001`, `CONST-004`, `CONST-005`, `REQ-FUNC-002`, `REQ-FUNC-008`.

### ADR-004: Hybrid RAG + Deterministic Control Catalog + Live BCB Normativos API

- **Status**: Accepted
- **Context**: Pure vector RAG fails at two critical regulatory tasks: (1) guaranteeing exact, repeatable GCP Shared Responsibility control mappings without drift, and (2) detecting recently published BCB/CMN amendments or revocations after the last corpus index build. Conversely, live web lookups alone are too slow and fragile for deep article search.
- **Decision**: Implement a three-layer hybrid knowledge architecture:
  1. **Vertex AI RAG / Search** over the versioned, metadata-tagged BACEN/CMN/ANPD normative corpus (`app:corpus_version`).
  2. **Deterministic BACEN-to-GCP Structured Control Matrix** stored as versioned YAML/JSON under `knowledge/` (`app:control_catalog_version`) queried via `get_gcp_control_mapping`.
  3. **Live BCB Normativos API Lookup** (`lookup_bcb_normativo_live` hitting `www.bcb.gov.br` portal endpoints with 24-hour cache and circuit breaker) for vigência and amendment verification.
- **Alternatives Considered**:
  1. *Vector RAG only*: High risk of citing revoked norms (e.g., CMN 4.658/2018) or drifting on Shared Responsibility ownership.
  2. *Fine-tuned LLM weights*: Expensive to retrain on every monthly BCB/CMN update and opaque for citation verification.
- **Consequences**:
  - *Positive*: High citation precision, auditable version pinning (`app:corpus_version`, `app:control_catalog_version`), and resilience against post-snapshot regulatory changes.
  - *Negative*: Dependency on undocumented internal BCB portal JSON endpoints introduces upstream schema-change risk.
  - *Mitigation*: Strict schema parsing, 5-second timeout, circuit breaker, automated nightly smoke monitor, and explicit degraded-mode disclosure (`CONST-002`, `REQ-NFR-008`).
- **Related Requirements**: `CONST-002`, `CONST-003`, `REQ-FUNC-005`, `REQ-FUNC-006`, `REQ-FUNC-007`, `REQ-NFR-002`, `REQ-NFR-008`.

### ADR-005: Multi-Agent ADK Topology with Bounded Citation & Vigência Verification Loop

- **Status**: Accepted
- **Context**: Cross-domain questions (e.g., Pix DR in foreign cloud regions + LGPD incident notice) degrade in single-prompt monolithic agents, which routinely mix up IF vs. IP applicability or omit verification of cited articles.
- **Decision**: Adopt the canonical deterministic-plus-LLM ADK graph:
  `bacen_helper_root` (custom `BaseAgent` orchestrator) -> `intake_router_agent` -> `regulatory_research_fanout` (custom `ConditionalResearchFanoutAgent(BaseAgent)` executing only routed specialists among `cyber_cloud_specialist`, `pix_openfinance_specialist`, `oprisk_bcm_lgpd_specialist` concurrently) -> `gcp_architect_mapper` -> `verification_refinement_loop` (`LoopAgent(max_iterations=2)` over `citation_vigencia_verifier` — which invokes `approve_and_exit_verification` on `PASS` — and zero-tool `response_refiner` on Iteration 1 `FAIL`).
- **Alternatives Considered**:
  1. *Single monolithic `LlmAgent` with all 9 tools*: Higher prompt-bloat, worse tool-selection precision across 5 regulatory domains, and no independent verification separation of duties.
  2. *Unbounded autonomous planner / supervisor loop*: Unpredictable latency, unbounded token spend, and non-deterministic CI eval behavior.
- **Consequences**:
  - *Positive*: Separation of duties between drafting and citation verification, lower latency via conditional parallel domain specialists, narrower per-agent tool subsets, zero wasted refiner hops on first-pass `PASS`, and strict cost/latency ceilings.
  - *Negative*: Additional LLM call hops increase minimum baseline latency compared to a single-turn call.
  - *Mitigation*: Skip unselected specialists in `regulatory_research_fanout`, route `intake_router_agent`, specialists, verifier, and refiner to `MODEL_FAST` (`gemini-3.8-flash`), reserve `MODEL_REASONING` (`gemini-4-neon`) for `gcp_architect_mapper`, and exit verification immediately on first-pass approval.
- **Related Requirements**: `CONST-002`, `CONST-009`, `REQ-FUNC-001`, `REQ-FUNC-004`, `REQ-FUNC-009`, `REQ-NFR-001`, `REQ-NFR-002`, `REQ-NFR-012`.

### ADR-006: Authenticated Multi-Session State + Persistent Organization Profile Memory with LGPD Erasure

- **Status**: Accepted
- **Context**: Regulated users repeatedly ask follow-up questions tied to their institution's regulatory classification (e.g., IP Tipo 2 vs. Banco S1, Pix direct participant, active GCP stack). Re-entering this profile every session degrades usability, yet persisting any user-linked state in Brazil triggers LGPD consent, minimization, and erasure requirements.
- **Decision**: Require authenticated sessions and partition ADK state into four strict scopes:
  - `temp:*` (single-invocation scratchpad: `temp:intent_classification`, `temp:routed_domains`, `temp:specialist_findings`, `temp:draft_response`, `temp:verifier_verdict`, `temp:verifier_feedback`, `temp:cited_normativos`)
  - Session-scoped (unprefixed multi-turn working memory: `active_language`, `current_topic`, `rolling_summary`, `active_gcp_services`)
  - `user:*` (opt-in persistent profile: `user:institution_profile`, `user:preferred_language`, `user:memory_consent`, gated by explicit authenticated consent API `PUT /v1/users/me/memory/consent` and supporting user-triggered erasure)
  - `app:*` (immutable catalog metadata: `app:corpus_version`, `app:control_catalog_version`)
- **Alternatives Considered**:
  1. *Stateless single-turn API*: Forces users to repeat entity type, segment, and GCP architecture every turn and prevents multi-turn compliance matrix refinement.
  2. *Unbounded automatic conversation memory*: Risks persisting accidental customer PII or confidential internal details across sessions in violation of LGPD minimization.
- **Consequences**:
  - *Positive*: High usability and accurate entity-applicability screening without collecting sensitive end-customer PII; full compliance with LGPD Art. 18 erasure.
  - *Negative*: Requires consistent storage/erasure abstractions across Firestore Native CMEK (`cloud_run` default) / optional Cloud SQL and `VertexAiMemoryBankService` (`agent_runtime`).
  - *Mitigation*: Enforce schema-validated `user:institution_profile` (whitelisted organizational enums only, never free-form personal data) and test consent/erasure on both backends.
- **Related Requirements**: `CONST-006`, `REQ-FUNC-010`, `REQ-FUNC-011`, `REQ-FUNC-012`, `REQ-NFR-006`.

### ADR-007: Public GitHub Repository with WIF + IaC/OPA/Checkov/Trivy + `agents-cli eval` CI Gates

- **Status**: Accepted
- **Context**: As an open-source reference agent for Brazilian financial compliance, `bacen-helper-agent` must model institutional-grade software supply-chain hygiene: zero checked-in secrets, reproducible security policy verification, and objective regression testing of agent reasoning.
- **Decision**: Host `bacen-helper-agent` as a public GitHub repository enforcing branch protection on `main` via `.github/workflows/` authenticated to GCP using keyless Workload Identity Federation (WIF). Every PR MUST pass code quality (`ruff`, `mypy`, `pytest`), secret scanning, Terraform validation, Checkov + OPA Conftest policy gates (`infra/policies/`), Trivy container scanning, and `agents-cli eval run` / `eval compare` benchmark gates.
- **Alternatives Considered**:
  1. *Service-account JSON keys in GitHub Secrets*: High credential-leakage risk and poor auditability; explicitly violates `CONST-005`.
  2. *Unit tests only (no LLM eval gate in CI)*: Fails to detect prompt regressions, vigência drift, Shared Responsibility omissions, or jailbreak regressions.
- **Consequences**:
  - *Positive*: Verifiable security posture and measurable agent quality on every commit; ready for direct audit inspection by prospective adopting institutions.
  - *Negative*: Live LLM eval runs incur CI API latency and cost; external fork PRs cannot access WIF GCP credentials.
  - *Mitigation*: Run deterministic unit/schema/IaC/OPA checks and mocked `agents-cli eval run` on all PRs (including forks), and gate live Vertex AI `agents-cli eval run --url` via Staging CD WIF jobs before production promotion.
- **Related Requirements**: `CONST-005`, `CONST-010`, `REQ-NFR-002`, `REQ-NFR-009`, `REQ-NFR-011`.

---

## 8. Cross-Spec Assumptions, Risks & Open Decisions

Sibling specifications (`02` through `07`) MUST align with and enforce the following operational assumptions and risk mitigations:

| ID | Risk / Assumption | Impacted Spec(s) | Required Handling |
| :--- | :--- | :--- | :--- |
| `RISK-001` | **Undocumented BCB Search JSON Endpoint Stability**: `www.bcb.gov.br` portal search endpoints (`api/search/app/normativos/buscanormativos` and `api/servico/sitebcb/normativos/normativo`) are internal frontend routes and may change parameters or throttle automated requests. | `02-tool-and-interface-design.md`, `05-observability-tracing-and-evals.md` | Isolate behind `BcbNormativosClient` + `SafeHttpClient`, enforce 5s timeout, 24h cache, `POL-CB-BCB-LIVE` circuit breaker, nightly canary check, and `CONST-002` degraded-mode disclosure. |
| `RISK-002` | **Regional Availability vs. Brazilian Data Residency (`southamerica-east1`)**: Cloud Run, Firestore/Cloud SQL, Model Armor, Cloud KMS, and Cloud Storage run natively in `southamerica-east1`, whereas specific Vertex AI Gemini models, RAG Engine, or Agent Engine capabilities may require `var.ai_region` fallback (`us-central1` or global). | `03-context-and-memory.md`, `06-infrastructure-security-and-cicd.md` | Pin all persistent user/session/audit stores and Model Armor in `southamerica-east1`; parameterize `var.ai_region` cleanly with matching KMS key rings and explicit CMN 4.893 Art. 16 & LGPD Arts. 33–36 disclosure. |
| `RISK-003` | **Primary `cloud_run` Session/Memory Store Default (RESOLVED)**: Default backend for `cloud_run` is locked to **Firestore Native (CMEK in `southamerica-east1`)** matching `session_type: firestore` in `agents-cli-manifest.yaml` (zero idle SQL cost, native CMEK + TTL + vector memory). **Cloud SQL PostgreSQL 16 + `DatabaseSessionService`** remains supported as an optional enterprise SQL adapter behind the `BaseSessionService` factory. | `03-context-and-memory.md`, `06-infrastructure-security-and-cicd.md` | Provision Firestore Native CMEK by default in `modules/data_knowledge`; gate Cloud SQL PostgreSQL behind `var.cloud_run_session_backend = "cloud_sql"`. |
| `RISK-004` | **Fork PR Security Boundary for `agents-cli eval`**: Public repositories cannot safely expose WIF GCP credentials to untrusted fork PRs (`pull_request_target` injection risk). | `05-observability-tracing-and-evals.md`, `06-infrastructure-security-and-cicd.md` | Separate untrusted PR checks (`pull_request`, zero creds, Checkov/OPA/Trivy + mocked `agents-cli eval`) from trusted Staging CD WIF jobs (`agents-cli eval run --url`). |
| `RISK-005` | **Regulatory Corpus Freshness Cadence**: BCB and CMN publish amendments frequently (e.g., Dec 2025 cyber package CMN 5.274 / BCB 538, Oct 2026 Open Finance Resolução Conjunta 21/2026). | `03-context-and-memory.md`, `07-implementation-roadmap.md` | Run daily `corpus-sync-check.yml` drift detection against BCB portal, enforce 24h revocation re-index SLA, and SemVer-bump `app:corpus_version` and `app:control_catalog_version`. |
