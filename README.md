# BACEN Helper Agent (`bacen-helper-agent`)

Pure-advisory, bilingual (`pt-BR` / `en-US`) multi-agent system built with **Google Agent Development Kit (`google-adk`)** and **`google/agents-cli`** to map Brazilian Central Bank (**BACEN / BCB**), **CMN**, and **ANPD (LGPD)** regulatory obligations onto **Google Cloud Platform** services, reference architectures, and Shared Responsibility controls.

> **Pure Advisory Scope**: This agent never accepts customer GCP credentials, never inspects live customer GCP environments, and never issues formal legal opinions (*parecer jurídico*).

## Architecture Overview

```mermaid
flowchart LR
    User["Authenticated User (pt-BR / en-US)"] --> Edge["Cloud LB + Cloud Armor WAF + IAP"]
    Edge --> Root["bacen_helper_root (BaseAgent + Model Armor Plugin)"]
    Root --> Intake["intake_router_agent (MODEL_FAST)"]
    Intake --> Fanout["regulatory_research_fanout (Conditional Parallel BaseAgent)"]
    Fanout --> Cyber["cyber_cloud_specialist"]
    Fanout --> Pix["pix_openfinance_specialist"]
    Fanout --> OpRisk["oprisk_bcm_lgpd_specialist"]
    Cyber --> Mapper["gcp_architect_mapper (MODEL_REASONING)"]
    Pix --> Mapper
    OpRisk --> Mapper
    Mapper --> Loop["verification_refinement_loop (LoopAgent max_iterations=2)"]
    Loop --> Verifier["citation_vigencia_verifier + verify_citations_and_vigencia"]
    Verifier -->|"FAIL iter 1"| Refiner["response_refiner (Zero-Tool)"]
    Refiner --> Verifier
    Verifier -->|"PASS"| Out["Verified Bilingual Advisory Output"]
```

## Five Evaluation Pillars & Specification Suite

This project follows **Spec-Driven Development (SDD)**. See [specs/00-spec-index.md](specs/00-spec-index.md) for the complete reconciled contract (`6,088` lines across 8 specifications):

| Pillar | Specification | Core Implementation |
| :--- | :--- | :--- |
| **Foundation & Regulatory Catalog** | [SPEC-01](specs/01-constitution-and-prd.md) | `CONST-001..010`, verified BACEN catalog through Dec 2026 (`CMN 4.893/2021` + `5.274/2025`, `BCB 85/2021` + `368/2024` + `520/2025` + `538/2025`, `BCB 1/2020` + `403/2024` + `496–498/2025`, `Res. Conjunta 1/2020` + `21/2026`, `CMN 4.557/2017`, `4.968/2021`, `BCB 198/2022`, `265/2022`, `356/2023`, `LGPD` + `CD/ANPD 15/2024`) |
| **1. Tool & Interface Design** | [SPEC-02](specs/02-tool-and-interface-design.md) | 9 Pydantic v2 tools across 4 ADK `BaseToolset` classes, `AGENT_TOOL_ACL`, DNS-pinned `SafeHttpClient` (`www.bcb.gov.br` only), REST+SSE `/v1/chat`, A2A v1.0 `/.well-known/agent-card.json` |
| **2. Context & Memory** | [SPEC-03](specs/03-context-and-memory.md) | Dual-target session/memory adapters (Firestore Native CMEK default / optional Cloud SQL on `cloud_run`; `VertexAiSessionService` + `VertexAiMemoryBankService` on `agent_runtime`), LGPD Art. 18 erasure, legal-aware hybrid RAG, citation-preserving compaction, Gemini 4 implicit-only caching |
| **3. Orchestration & Logic** | [SPEC-04](specs/04-orchestration-and-logic.md) | Custom `BaseAgent` conditional fan-out, late-2026 GA model tiers (`gemini-3.8-flash`, `gemini-4-neon`, `gemini-embedding-001`), `BuiltInPlanner(ThinkingConfig(thinking_level=...))`, `LoopAgent(max_iterations=2)`, Model Armor `southamerica-east1` fail-closed guardrails |
| **4. Observability & Tracing** | [SPEC-05](specs/05-observability-tracing-and-evals.md) | OTel GenAI v1.37+ (`gen_ai.provider.name="gcp.vertex_ai"`) + 13 `bacen.*` attributes, Mod-11 CPF/CNPJ & secret redaction, prod prompt-log fail-closed boot guard (`exit 78`), BigQuery analytics & drift SQL, `agents-cli eval` 4 golden suites |
| **5. Infrastructure & CI/CD** | [SPEC-06](specs/06-infrastructure-security-and-cicd.md) | Dual-target `agents-cli` (`cloud_run` + `agent_runtime`), 7 modular Terraform security stack modules (Cloud Armor, IAP, Direct VPC Egress, Secure Web Proxy, VPC-SC, 90d CMEK, Binary Authorization, Agent Identity), Rego v1 Conftest + Checkov + Trivy + keyless WIF CD |

## Quickstart

```bash
# Install dependencies (Python 3.12+)
uv sync --all-extras --dev

# Run local code quality, security & unit tests
uv run ruff check src tests evals scripts
uv run mypy --strict src/bacen_helper_agent
uv run pytest tests/unit --cov=src/bacen_helper_agent --cov-fail-under=85
uv run bandit -r src/bacen_helper_agent -ll -ii

# Run offline deterministic evaluation suite (mirrors CI Gate 5)
AGENT_TEST_MODE=deterministic_mock uv run python -m evals.runner --mode ci

# Validate GCP security stack Terraform & OPA Rego v1 policies
conftest verify --policy infra/policies
conftest test infra/terraform --parser hcl2 --policy infra/policies/terraform_hcl
conftest test Dockerfile --policy infra/policies/docker
```

## Public Repository Security Guarantees

- **Zero hardcoded secrets, project IDs, or static service account keys**: All cloud deployments authenticate via keyless GitHub OIDC -> GCP Workload Identity Federation (WIF) locked to repository and protected environment claims.
- **Fork-safe PR CI**: `.github/workflows/ci-security-and-quality.yml` runs on `pull_request` and `push` to `main` with `permissions: {}` (per-job `contents: read`), zero cloud credentials, pinned 40-char Action commit SHAs, `gitleaks`, `zizmor`, `ruff`, `mypy`, `pytest`, `bandit`, `pip-audit`, `terraform validate`, `tflint`, Checkov (with strict waiver denylist), Trivy Config/Image, OPA/Conftest Rego v1, and the 115-case deterministic agent eval suite (`evals/runner.py`).
- **Opt-in CD**: `.github/workflows/cd-deploy-and-verify.yml` triggers on `v*.*.*` tags, `workflow_dispatch`, or pushes to `main` once repository variable `CD_ENABLED=true` and protected `staging` / `production` GitHub Environment WIF variables/secrets are configured.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
