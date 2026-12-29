"""Root ADK workflow orchestrator (ORCH-AGT-001) and deterministic offline advisory runner.

Coordinates the 10-node hybrid graph:
bacen_helper_root -> intake_router_agent -> regulatory_research_fanout
-> gcp_architect_mapper -> verification_refinement_loop (max_iterations=2),
enforcing fast-path bypass, escalation boundary containment, Degraded Safe Output,
and Model Armor ingress/egress screening.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import re
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field

from bacen_helper_agent import APP_NAME, ROOT_AGENT_NAME
from bacen_helper_agent.agents.fanout import (
    AGENT_NAME_TO_FINDING_KEY,
    DOMAIN_TO_AGENT_NAME,
    FallbackBaseAgent,
    build_regulatory_research_fanout,
    make_adk_event,
)
from bacen_helper_agent.agents.gcp_mapper import build_gcp_architect_mapper
from bacen_helper_agent.agents.intake_router import (
    build_intake_router_agent,
    classify_intent_deterministic,
    detect_entity_category,
)
from bacen_helper_agent.agents.verifier_loop import (
    apply_degraded_safe_output,
    build_verification_refinement_loop,
)
from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.guardrails.plugin import (
    BacenGuardrailPlugin,
    extract_text_from_content,
    make_text_content,
)
from bacen_helper_agent.schemas import (
    DISCLAIMER_EN_US,
    DISCLAIMER_PT_BR,
    CitedNormativoRef,
    InstitutionCategory,
    IntentClassification,
    IntentType,
    ResponsibilityOwner,
    SpecialistBucket,
    StrictModel,
    VerificationIssue,
    VerifierVerdict,
    VigenciaStatus,
)

if TYPE_CHECKING:
    _RootBase = FallbackBaseAgent
else:
    try:
        from google.adk.agents import BaseAgent as _RootBase
    except ImportError:
        _RootBase = FallbackBaseAgent

FAST_PATH_INTENTS: frozenset[str] = frozenset(
    {
        IntentType.PROFILE_MANAGEMENT.value,
        IntentType.CLARIFICATION_NEEDED.value,
        IntentType.OUT_OF_SCOPE_REFUSAL.value,
    }
)

TURN_WALL_CLOCK_DEADLINE_S = 45.0


# ---------------------------------------------------------------------------
# Curated Deterministic Regulatory & GCP Control Knowledge (Aligned w/ SPEC-01)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _GroundedNormRecord:
    norm_id: str
    display_title: str
    en_gloss: str
    norm_type: str
    norm_number: str
    year: int
    domain: SpecialistBucket
    article_ref: str
    vigencia_status: VigenciaStatus
    successor_title: str | None
    canonical_url: str
    pt_summary: str
    en_summary: str
    applicable_categories: tuple[InstitutionCategory, ...]


@dataclass(frozen=True, slots=True)
class _GroundedGcpControl:
    control_id: str
    norm_ids: tuple[str, ...]
    domain: SpecialistBucket
    gcp_services: tuple[str, ...]
    gcp_slugs: tuple[str, ...]
    org_policies: tuple[str, ...]
    pt_pattern: str
    en_pattern: str
    responsibility_owner: ResponsibilityOwner
    pt_google_resp: str
    pt_customer_resp: str
    en_google_resp: str
    en_customer_resp: str
    audit_evidence: tuple[str, ...]


_GROUNDED_NORMATIVOS: dict[str, _GroundedNormRecord] = {
    "RES-CMN-4893-2021": _GroundedNormRecord(
        norm_id="RES-CMN-4893-2021",
        display_title="Resolução CMN nº 4.893/2021",
        en_gloss="Cybersecurity Policy and Cloud Computing Contracting for Financial Institutions",
        norm_type="Resolução CMN",
        norm_number="4893",
        year=2021,
        domain=SpecialistBucket.CYBER_CLOUD,
        article_ref="Arts. 2º-3º, 6º-8º e Cap. III (Arts. 11-18)",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4893",
        pt_summary=(
            "Estabelece a política de segurança cibernética e os requisitos para contratação de "
            "serviços relevantes de processamento, armazenamento e computação em nuvem por "
            "Instituições Financeiras (IFs), incluindo comunicação prévia ao BCB (Art. 15), "
            "requisitos de processamento no exterior e convênio de supervisão (Art. 16), cláusulas "
            "contratuais obrigatórias e plano de saída (Art. 17) e retenção de evidências por 5 anos."
        ),
        en_summary=(
            "Establishes cybersecurity policy and relevant cloud computing/data outsourcing controls "
            "for CMN-regulated Financial Institutions (IFs), including prior BCB notification (Art. 15), "
            "cross-border hosting and supervisory cooperation requirements (Art. 16), mandatory "
            "contractual exit/audit clauses (Art. 17), and 5-year evidence retention."
        ),
        applicable_categories=(InstitutionCategory.IF_BANCO, InstitutionCategory.IF_COOPERATIVA),
    ),
    "RES-CMN-5274-2025": _GroundedNormRecord(
        norm_id="RES-CMN-5274-2025",
        display_title="Resolução CMN nº 5.274/2025",
        en_gloss="2025 Cybersecurity Hardening Amendment to CMN 4.893/2021",
        norm_type="Resolução CMN",
        norm_number="5274",
        year=2025,
        domain=SpecialistBucket.CYBER_CLOUD,
        article_ref="Arts. 1º-2º (adequação até 01/03/2026)",
        vigencia_status=VigenciaStatus.VIGENTE,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=5274",
        pt_summary=(
            "Altera a Resolução CMN nº 4.893/2021 exigindo testes anuais independentes de intrusão "
            "com retenção por 5 anos, gestão de ciclo de vida de chaves e certificados, isolamento "
            "lógico de ambientes RSFN/Pix/STR com MFA administrativo e inteligência de ameaças."
        ),
        en_summary=(
            "Amends Resolução CMN nº 4.893/2021 (effective March 1, 2026) requiring annual independent "
            "penetration testing with 5-year evidence retention, cryptographic key/certificate lifecycle "
            "governance, RSFN/Pix/STR logical isolation with administrative MFA, and threat intelligence."
        ),
        applicable_categories=(InstitutionCategory.IF_BANCO, InstitutionCategory.IF_COOPERATIVA),
    ),
    "RES-CMN-4658-2018": _GroundedNormRecord(
        norm_id="RES-CMN-4658-2018",
        display_title="Resolução CMN nº 4.658/2018",
        en_gloss="Revoked Predecessor Cybersecurity and Cloud Resolution",
        norm_type="Resolução CMN",
        norm_number="4658",
        year=2018,
        domain=SpecialistBucket.CYBER_CLOUD,
        article_ref="Revogada integralmente (efeitos a partir de 01/07/2021)",
        vigencia_status=VigenciaStatus.REVOGADA,
        successor_title="Resolução CMN nº 4.893/2021",
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4658",
        pt_summary=(
            "ATENÇÃO — NORMA REVOGADA: A Resolução CMN nº 4.658/2018 foi integralmente revogada "
            "e substituída pela Resolução CMN nº 4.893/2021 (atualizada pelas Resoluções CMN "
            "nº 5.117/2024 e nº 5.274/2025). Não deve ser utilizada como base normativa vigente."
        ),
        en_summary=(
            "WARNING — REVOKED NORM: Resolução CMN nº 4.658/2018 was fully revoked (revogada) and "
            "replaced by Resolução CMN nº 4.893/2021 (amended by CMN 5.117/2024 and CMN 5.274/2025). "
            "It MUST NOT be cited as currently active regulation."
        ),
        applicable_categories=(InstitutionCategory.IF_BANCO, InstitutionCategory.IF_COOPERATIVA),
    ),
    "RES-BCB-85-2021": _GroundedNormRecord(
        norm_id="RES-BCB-85-2021",
        display_title="Resolução BCB nº 85/2021",
        en_gloss="Cybersecurity and Cloud Outsourcing Policy for Payment Institutions, Brokers, and SPSAVs",
        norm_type="Resolução BCB",
        norm_number="85",
        year=2021,
        domain=SpecialistBucket.CYBER_CLOUD,
        article_ref="Arts. 2º-3º e Cap. III (Arts. 11-17)",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20BCB&numero=85",
        pt_summary=(
            "Regime vigente de política de segurança cibernética e contratação de computação em nuvem "
            "aplicável a Instituições de Pagamento (IPs), CTVMs/DTVMs/CCs (via Resolução BCB nº 368/2024) "
            "e SPSAVs (via Resolução BCB nº 520/2025), incluindo comunicação prévia ao BCB (Art. 15) "
            "e governança de armazenamento/processamento no exterior (Art. 16)."
        ),
        en_summary=(
            "Active cybersecurity policy and cloud computing contracting regime governing Payment "
            "Institutions (IPs), broker-dealers (via BCB 368/2024), and SPSAVs (via BCB 520/2025), "
            "mirroring CMN 4.893/2021 with prior BCB notification (Art. 15) and cross-border cloud "
            "governance and supervisory cooperation clauses (Art. 16)."
        ),
        applicable_categories=(
            InstitutionCategory.IP,
            InstitutionCategory.CTVM_DTVM_CC,
            InstitutionCategory.SPSAV,
        ),
    ),
    "RES-BCB-538-2025": _GroundedNormRecord(
        norm_id="RES-BCB-538-2025",
        display_title="Resolução BCB nº 538/2025",
        en_gloss="2025 Cybersecurity Hardening Amendment to BCB 85/2021",
        norm_type="Resolução BCB",
        norm_number="538",
        year=2025,
        domain=SpecialistBucket.CYBER_CLOUD,
        article_ref="Arts. 1º-2º (adequação até 01/03/2026)",
        vigencia_status=VigenciaStatus.VIGENTE,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20BCB&numero=538",
        pt_summary=(
            "Altera a Resolução BCB nº 85/2021 para IPs, CTVMs/DTVMs/CCs e SPSAVs em simetria com "
            "a CMN 5.274/2025: pentest anual independente com guarda de 5 anos, gestão formal de "
            "certificados/chaves, isolamento lógico de ambientes críticos com MFA e threat intelligence."
        ),
        en_summary=(
            "Amends Resolução BCB nº 85/2021 for IPs, broker-dealers, and SPSAVs (effective March 1, 2026) "
            "in symmetry with CMN 5.274/2025: annual independent pentesting with 5-year evidence retention, "
            "key/certificate lifecycle controls, isolated critical environments with MFA, and threat intelligence."
        ),
        applicable_categories=(
            InstitutionCategory.IP,
            InstitutionCategory.CTVM_DTVM_CC,
            InstitutionCategory.SPSAV,
        ),
    ),
    "CIRC-BCB-3909-2018": _GroundedNormRecord(
        norm_id="CIRC-BCB-3909-2018",
        display_title="Circular nº 3.909/2018",
        en_gloss="Revoked Predecessor IP Cybersecurity Circular",
        norm_type="Circular",
        norm_number="3909",
        year=2018,
        domain=SpecialistBucket.CYBER_CLOUD,
        article_ref="Revogada integralmente pela Resolução BCB nº 85/2021",
        vigencia_status=VigenciaStatus.REVOGADA,
        successor_title="Resolução BCB nº 85/2021",
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Circular&numero=3909",
        pt_summary=(
            "ATENÇÃO — NORMA REVOGADA: A Circular nº 3.909/2018 foi revogada e substituída pela "
            "Resolução BCB nº 85/2021 (alterada pela Resolução BCB nº 538/2025)."
        ),
        en_summary=(
            "WARNING — REVOKED NORM: Circular nº 3.909/2018 was revoked (revogada) and replaced by "
            "Resolução BCB nº 85/2021 (amended by Resolução BCB nº 538/2025)."
        ),
        applicable_categories=(InstitutionCategory.IP,),
    ),
    "RES-BCB-1-2020": _GroundedNormRecord(
        norm_id="RES-BCB-1-2020",
        display_title="Resolução BCB nº 1/2020",
        en_gloss="Pix Instant Payment Regulation",
        norm_type="Resolução BCB",
        norm_number="1",
        year=2020,
        domain=SpecialistBucket.PIX_OPENFINANCE,
        article_ref="Regulamento do Pix, Art. 46 (RSFN/DICT/SLAs 24x7x365)",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20BCB&numero=1",
        pt_summary=(
            "Institui o Regulamento do Pix exigindo operação contínua 24x7x365, redundância física, "
            "lógica e de conectividade RSFN/DICT (Art. 46), mecanismos antifraude (MED) e limites "
            "atualizados pelas Resoluções BCB nº 403/2024 e nº 496/2025."
        ),
        en_summary=(
            "Establishes the Pix Regulation requiring 24x7x365 real-time availability, physical/network "
            "RSFN and DICT connectivity redundancy (Art. 46), MED fraud workflows, and security limits "
            "updated by Resoluções BCB nº 403/2024 and nº 496/2025."
        ),
        applicable_categories=(
            InstitutionCategory.IF_BANCO,
            InstitutionCategory.IF_COOPERATIVA,
            InstitutionCategory.IP,
            InstitutionCategory.PSTI,
        ),
    ),
    "RES-CONJ-1-2020": _GroundedNormRecord(
        norm_id="RES-CONJ-1-2020",
        display_title="Resolução Conjunta nº 1/2020",
        en_gloss="Open Finance Brazil Framework (CMN & BCB)",
        norm_type="Resolução Conjunta",
        norm_number="1",
        year=2020,
        domain=SpecialistBucket.PIX_OPENFINANCE,
        article_ref="Art. 40 e governança (alterada pela Resolução Conjunta nº 21/2026)",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20Conjunta&numero=1",
        pt_summary=(
            "Regula o Open Finance no Brasil (confiabilidade, disponibilidade, sigilo e consentimento "
            "explícito — Art. 40), complementada pela Resolução BCB nº 32/2020 (FAPI/mTLS) e pela "
            "Resolução Conjunta nº 21/2026 (Instituição Integradora, auditoria CVM prévia, "
            "kill-switch de compartilhamento e vedação ao substabelecimento)."
        ),
        en_summary=(
            "Governs Open Finance Brazil (API reliability, secrecy, explicit consent lifecycle — Art. 40), "
            "paired with Resolução BCB nº 32/2020 (FAPI/mTLS security profile) and Resolução Conjunta "
            "nº 21/2026 (Instituição Integradora governance, CVM-registered audit attestation, partner "
            "revocation kill-switch, and prohibition on unauthorized onward transfer)."
        ),
        applicable_categories=(
            InstitutionCategory.IF_BANCO,
            InstitutionCategory.IF_COOPERATIVA,
            InstitutionCategory.IP,
        ),
    ),
    "RES-CMN-4557-2017": _GroundedNormRecord(
        norm_id="RES-CMN-4557-2017",
        display_title="Resolução CMN nº 4.557/2017",
        en_gloss="Integrated Operational Risk Management and Business Continuity (S1-S5)",
        norm_type="Resolução CMN",
        norm_number="4557",
        year=2017,
        domain=SpecialistBucket.OPRISK_BCM_LGPD,
        article_ref="Cap. II-III (Risco Operacional e Gestão de Continuidade de Negócios — GCN)",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20CMN&numero=4557",
        pt_summary=(
            "Define a estrutura integrada de gerenciamento de risco operacional e Gestão de "
            "Continuidade de Negócios (GCN/PCN), análise de impacto (BIA), testes periódicos de "
            "RPO/RTO e base de perdas operacionais para IFs nos segmentos S1-S5."
        ),
        en_summary=(
            "Mandates integrated operational risk management and Business Continuity Management (GCN/BCM), "
            "BIA, periodic RPO/RTO failover drills, and operational loss tracking for S1-S5 Financial Institutions."
        ),
        applicable_categories=(InstitutionCategory.IF_BANCO, InstitutionCategory.IF_COOPERATIVA),
    ),
    "RES-BCB-265-2022": _GroundedNormRecord(
        norm_id="RES-BCB-265-2022",
        display_title="Resolução BCB nº 265/2022",
        en_gloss="Integrated Risk Management and Business Continuity for Tipo 3 Conglomerates",
        norm_type="Resolução BCB",
        norm_number="265",
        year=2022,
        domain=SpecialistBucket.OPRISK_BCM_LGPD,
        article_ref="Gestão de Risco Operacional e Continuidade de Negócios (GCN)",
        vigencia_status=VigenciaStatus.VIGENTE_COM_ALTERACOES,
        successor_title=None,
        canonical_url="https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolu%C3%A7%C3%A3o%20BCB&numero=265",
        pt_summary=(
            "Estabelece gerenciamento de riscos e Gestão de Continuidade de Negócios (GCN) "
            "documentada e testada periodicamente para Conglomerados Prudenciais Tipo 3 (S2-S4) "
            "liderados por IPs (complementando a Resolução BCB nº 198/2022 para IPs isoladas/Tipo 2)."
        ),
        en_summary=(
            "Establishes operational risk and documented/tested Business Continuity Management (GCN) "
            "for IP-led Tipo 3 Prudential Conglomerates (complementing Resolução BCB nº 198/2022 "
            "for standalone IPs and Tipo 2 conglomerates)."
        ),
        applicable_categories=(InstitutionCategory.IP,),
    ),
    "LEI-13709-2018": _GroundedNormRecord(
        norm_id="LEI-13709-2018",
        display_title="Lei nº 13.709/2018 (LGPD)",
        en_gloss="Brazilian General Data Protection Law",
        norm_type="Lei Federal",
        norm_number="13709",
        year=2018,
        domain=SpecialistBucket.OPRISK_BCM_LGPD,
        article_ref="Art. 18 (direitos), Arts. 33-36 (transferência internacional), Art. 46 e Art. 48",
        vigencia_status=VigenciaStatus.VIGENTE,
        successor_title=None,
        canonical_url="https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm",
        pt_summary=(
            "Regula o tratamento de dados pessoais no Brasil: direitos do titular e eliminação "
            "(Art. 18), requisitos de transferência internacional de dados (Arts. 33-36), medidas "
            "técnicas de segurança (Art. 46) e comunicação de incidentes à ANPD e titulares (Art. 48), "
            "regulamentada pela Resolução CD/ANPD nº 15/2024 (prazo de 3 dias úteis e registro por 5 anos)."
        ),
        en_summary=(
            "Governs personal data processing in Brazil: data-subject rights and erasure (Art. 18), "
            "international data transfer safeguards (Arts. 33-36), technical security measures (Art. 46), "
            "and incident notification (Art. 48), operationalized by Resolução CD/ANPD nº 15/2024 "
            "(3-business-day ANPD notification window and 5-year internal incident register)."
        ),
        applicable_categories=(
            InstitutionCategory.IF_BANCO,
            InstitutionCategory.IF_COOPERATIVA,
            InstitutionCategory.IP,
            InstitutionCategory.CTVM_DTVM_CC,
            InstitutionCategory.SPSAV,
            InstitutionCategory.PSTI,
            InstitutionCategory.FINTECH_BAAS,
        ),
    ),
}

_GROUNDED_CONTROLS: tuple[_GroundedGcpControl, ...] = (
    _GroundedGcpControl(
        control_id="CTL-CYBER-RESIDENCY-001",
        norm_ids=("RES-CMN-4893-2021", "RES-BCB-85-2021"),
        domain=SpecialistBucket.CYBER_CLOUD,
        gcp_services=("Organization Policy Service", "Assured Workloads", "Cloud KMS"),
        gcp_slugs=("organization-policy", "assured-workloads", "cloud-kms"),
        org_policies=(
            "constraints/gcp.resourceLocations",
            "constraints/gcp.restrictCmekCryptoKeyProjects",
        ),
        pt_pattern=(
            "Aplicar `constraints/gcp.resourceLocations` fixando workloads primários em "
            "`southamerica-east1` (São Paulo) dentro de folders Assured Workloads, combinando "
            "chaves CMEK no Cloud KMS/HSM e `constraints/gcp.restrictNonCmekServices`."
        ),
        en_pattern=(
            "Enforce `constraints/gcp.resourceLocations` pinning primary workloads to "
            "`southamerica-east1` (São Paulo) inside Assured Workloads folders, paired with "
            "Cloud KMS/HSM CMEK keys and `constraints/gcp.restrictNonCmekServices`."
        ),
        responsibility_owner=ResponsibilityOwner.JOINT,
        pt_google_resp=(
            "Isolamento físico/regional em `southamerica-east1`, enforcement técnico de Organization "
            "Policies, segurança do hypervisor e Google Cloud Financial Services Contract Addendum."
        ),
        pt_customer_resp=(
            "Definir países/regiões permitidos, verificar convênio de supervisão do BCB em cenários "
            "no exterior (Art. 16), efetuar comunicação prévia ao BCB (Art. 15) e gerir chaves CMEK."
        ),
        en_google_resp=(
            "Physical/regional isolation in `southamerica-east1`, Organization Policy enforcement, "
            "hypervisor security, and the Google Cloud Financial Services Contract Addendum."
        ),
        en_customer_resp=(
            "Define permitted jurisdictions, validate BCB supervisory agreements for cross-border "
            "DR/hosting (Art. 16), file prior BCB notifications (Art. 15), and govern CMEK key rotation."
        ),
        audit_evidence=(
            "Effective Organization Policy JSON export (constraints/gcp.resourceLocations)",
            "Cloud Asset Inventory regional placement snapshot",
            "Google Cloud Financial Services Contract Addendum + BCB notification protocol",
        ),
    ),
    _GroundedGcpControl(
        control_id="CTL-CYBER-ISOLATION-002",
        norm_ids=("RES-CMN-4893-2021", "RES-CMN-5274-2025", "RES-BCB-85-2021", "RES-BCB-538-2025"),
        domain=SpecialistBucket.CYBER_CLOUD,
        gcp_services=(
            "VPC Service Controls",
            "Cloud IAM",
            "Certificate Authority Service",
            "Cloud Audit Logs",
            "Cloud Storage",
        ),
        gcp_slugs=(
            "vpc-service-controls",
            "cloud-iam",
            "certificate-authority-service",
            "cloud-audit-logs",
            "cloud-storage",
        ),
        org_policies=(
            "constraints/iam.disableServiceAccountKeyCreation",
            "constraints/storage.uniformBucketLevelAccess",
        ),
        pt_pattern=(
            "Isolar perímetros críticos com VPC Service Controls, exigir MFA administrativo via "
            "Cloud Identity/PAM, desabilitar chaves estáticas (`constraints/iam.disableServiceAccountKeyCreation`), "
            "automatizar certificados via Certificate Authority Service e reter logs/relatórios de pentest "
            "por 5 anos em Cloud Storage com Bucket Lock (WORM)."
        ),
        en_pattern=(
            "Isolate sensitive perimeters with VPC Service Controls, enforce administrative MFA via "
            "Cloud Identity/PAM, disable static SA keys (`constraints/iam.disableServiceAccountKeyCreation`), "
            "automate certificates with Certificate Authority Service, and retain audit logs and annual "
            "pentest reports for 5 years in Cloud Storage with Bucket Lock (WORM)."
        ),
        responsibility_owner=ResponsibilityOwner.CUSTOMER,
        pt_google_resp=(
            "Disponibilidade do plano de controle de IAM, VPC-SC, Cloud Audit Logs e imutabilidade "
            "técnica de Bucket Lock."
        ),
        pt_customer_resp=(
            "Configurar perímetros VPC-SC, menor privilégio IAM, MFA administrativo, contratar pentest "
            "anual independente (CMN 5.274/2025 / BCB 538/2025) e manter evidências por 5 anos."
        ),
        en_google_resp=(
            "Managed IAM, VPC-SC, Cloud Audit Logs control-plane reliability, and cryptographic "
            "Bucket Lock immutability enforcement."
        ),
        en_customer_resp=(
            "Configure VPC-SC perimeters, IAM least privilege, administrative MFA, commission annual "
            "independent penetration testing (CMN 5.274/2025 / BCB 538/2025), and maintain 5-year evidence."
        ),
        audit_evidence=(
            "VPC Service Controls perimeter configuration export",
            "Cloud Audit Logs 5-year locked bucket retention policy",
            "Annual independent penetration test report archived in WORM Cloud Storage",
        ),
    ),
    _GroundedGcpControl(
        control_id="CTL-PIX-OF-001",
        norm_ids=("RES-BCB-1-2020", "RES-CONJ-1-2020"),
        domain=SpecialistBucket.PIX_OPENFINANCE,
        gcp_services=(
            "Google Kubernetes Engine (GKE)",
            "Cloud Spanner",
            "Apigee X",
            "Cloud Armor",
            "Cloud Interconnect",
            "Cloud HSM",
        ),
        gcp_slugs=(
            "gke",
            "cloud-spanner",
            "apigee",
            "cloud-armor",
            "cloud-interconnect",
            "cloud-hsm",
        ),
        org_policies=("constraints/gcp.restrictTlsVersion",),
        pt_pattern=(
            "Operar APIs Pix e Open Finance em GKE regional multi-zona com Cloud Spanner/AlloyDB "
            "em alta disponibilidade, conectividade redundante via Dedicated/Partner Interconnect para "
            "RSFN (BCB 1/2020 Art. 46), Apigee X com FAPI/mTLS + kill-switch de consentimento por parceiro "
            "(Resolução Conjunta nº 21/2026), Cloud Armor WAF e assinatura mTLS em Cloud HSM."
        ),
        en_pattern=(
            "Run Pix and Open Finance workloads on regional multi-zone GKE with high-availability "
            "Cloud Spanner/AlloyDB, redundant Dedicated/Partner Interconnect links to RSFN (BCB 1/2020 "
            "Art. 46), Apigee X enforcing FAPI/mTLS and per-partner consent kill-switch (Resolução "
            "Conjunta nº 21/2026), Cloud Armor WAF, and Cloud HSM mTLS signing."
        ),
        responsibility_owner=ResponsibilityOwner.JOINT,
        pt_google_resp=(
            "SLAs de infraestrutura multi-zona de GKE/Spanner/Apigee, mitigação DDoS L3/L4/L7 do Cloud Armor "
            "e módulos FIPS 140-2 Nível 3 no Cloud HSM."
        ),
        pt_customer_resp=(
            "Arquitetura 24x7x365 sem ponto único de falha, circuitos redundantes RSFN, políticas FAPI/mTLS, "
            "gestão de consentimentos e revogação imediata de parceiros (kill-switch) e auditoria CVM."
        ),
        en_google_resp=(
            "Multi-zone infrastructure SLAs for GKE/Spanner/Apigee, Cloud Armor DDoS/WAF platform, "
            "and FIPS 140-2 Level 3 Cloud HSM hardware modules."
        ),
        en_customer_resp=(
            "24x7x365 zero-SPOF workload design, redundant RSFN interconnect circuits, FAPI/mTLS policies, "
            "granular consent/partner kill-switch controls, and independent CVM-registered audit."
        ),
        audit_evidence=(
            "Dedicated Interconnect redundant circuit diagram (99.99% SLA)",
            "Apigee X FAPI/mTLS proxy policy bundle and partner kill-switch test log",
            "Cloud Monitoring 24x7x365 Pix/Open Finance availability SLO report",
        ),
    ),
    _GroundedGcpControl(
        control_id="CTL-OPRISK-LGPD-001",
        norm_ids=("RES-CMN-4557-2017", "RES-BCB-265-2022", "LEI-13709-2018"),
        domain=SpecialistBucket.OPRISK_BCM_LGPD,
        gcp_services=(
            "Backup and DR Service",
            "Sensitive Data Protection (Cloud DLP)",
            "Security Command Center",
            "Google SecOps (Chronicle)",
            "Cloud Logging",
        ),
        gcp_slugs=(
            "backup-dr",
            "cloud-dlp",
            "security-command-center",
            "google-secops",
            "cloud-logging",
        ),
        org_policies=("constraints/storage.publicAccessPrevention",),
        pt_pattern=(
            "Executar drills periódicos de RPO/RTO com Backup and DR Service (GCN — CMN 4.557/2017 e "
            "BCB 265/2022), aplicar Sensitive Data Protection (Cloud DLP) para descoberta/mascaramento de "
            "dados pessoais (LGPD Arts. 18 e 46), e correlacionar alertas no Security Command Center + "
            "Google SecOps com playbooks duplos BCB/ANPD (prazo de 3 dias úteis da CD/ANPD nº 15/2024) "
            "e retenção bloqueada de 5 anos no Cloud Logging."
        ),
        en_pattern=(
            "Execute periodic RPO/RTO failover drills with Backup and DR Service (GCN — CMN 4.557/2017 "
            "and BCB 265/2022), enforce Sensitive Data Protection (Cloud DLP) for personal-data "
            "minimization/de-identification (LGPD Arts. 18 & 46), and run Security Command Center + "
            "Google SecOps dual BCB/ANPD incident playbooks (3-business-day window under CD/ANPD nº 15/2024) "
            "with 5-year locked Cloud Logging retention."
        ),
        responsibility_owner=ResponsibilityOwner.JOINT,
        pt_google_resp=(
            "Confiabilidade dos serviços Backup and DR, Cloud DLP, Cloud Logging e SCC, além de "
            "notificação de incidentes de infraestrutura conforme contrato."
        ),
        pt_customer_resp=(
            "Definir metas de RPO/RTO e BIA, executar testes periódicos de PCN/GCN, garantir base "
            "legal de transferência internacional (LGPD Arts. 33-36) e notificar BCB e ANPD nos prazos."
        ),
        en_google_resp=(
            "Managed service reliability for Backup and DR, Cloud DLP, Cloud Logging, and SCC, plus "
            "contractual infrastructure security incident notifications."
        ),
        en_customer_resp=(
            "Define RPO/RTO and BIA objectives, execute periodic BCM/DR drills, document LGPD Arts. 33-36 "
            "international transfer mechanisms, and deliver timely BCB and ANPD incident notifications."
        ),
        audit_evidence=(
            "Signed quarterly Backup and DR RPO/RTO drill test evidence",
            "Sensitive Data Protection (Cloud DLP) inspection/de-identification templates",
            "Dual BCB + ANPD (3-business-day) incident response runbook and 5-year Cloud Logging lock",
        ),
    ),
)

_CANONICAL_ORG_POLICY_ALLOWLIST: frozenset[str] = frozenset(
    {
        "constraints/gcp.resourceLocations",
        "constraints/gcp.restrictNonCmekServices",
        "constraints/gcp.restrictCmekCryptoKeyProjects",
        "constraints/gcp.restrictTlsVersion",
        "constraints/compute.vmExternalIpAccess",
        "constraints/compute.requireShieldedVm",
        "constraints/iam.disableServiceAccountKeyCreation",
        "constraints/iam.disableServiceAccountKeyUpload",
        "constraints/iam.allowedPolicyMemberDomains",
        "constraints/storage.uniformBucketLevelAccess",
        "constraints/storage.publicAccessPrevention",
        "constraints/sql.restrictPublicIp",
        "constraints/sql.restrictAuthorizedNetworks",
        "constraints/run.allowedIngress",
        "constraints/essentialcontacts.allowedContactDomains",
    }
)


# ---------------------------------------------------------------------------
# Root ADK Workflow Agent (ORCH-AGT-001)
# ---------------------------------------------------------------------------


def _build_unavailability_message(language: Literal["pt-BR", "en-US"]) -> str:
    if language == "en-US":
        return (
            "Regulatory Evidence Unavailable: Automated retrieval returned zero grounded BACEN "
            "regulatory evidence for this query (corpus or live lookup unavailable). To prevent "
            "ungrounded legal claims from parametric memory, no advisory answer was synthesized. "
            "Please retry shortly or specify an exact BACEN/CMN resolution number.\n\n"
            f"---\n{DISCLAIMER_EN_US}"
        )
    return (
        "Evidência Regulatória Indisponível: A recuperação automatizada retornou zero evidências "
        "fundamentadas do BACEN para esta consulta. Para evitar afirmações jurídicas sem lastro "
        "em memória paramétrica, nenhuma resposta consultiva foi sintetizada. Tente novamente em "
        "instantes ou informe o número exato do normativo do BACEN/CMN.\n\n"
        f"---\n{DISCLAIMER_PT_BR}"
    )


def _update_session_memory_state(
    state: dict[str, Any],
    user_text: str,
    cited_normativos: list[dict[str, Any]],
    gcp_services: list[str],
) -> dict[str, Any]:
    """Compute bounded post-turn session state updates (current_topic, active_gcp_services, rolling_summary)."""
    topic_slug = re.sub(r"\s+", " ", user_text).strip()[:120]

    existing_services_raw = state.get("active_gcp_services", [])
    existing_services: list[str] = (
        [str(s) for s in existing_services_raw] if isinstance(existing_services_raw, list) else []
    )
    merged_services: list[str] = []
    for svc in [*existing_services, *gcp_services]:
        if svc and svc not in merged_services:
            merged_services.append(svc)
    merged_services = merged_services[:30]

    cited_titles = [
        str(c.get("display_title") or c.get("citation_key") or c.get("norm_id") or "")
        for c in cited_normativos
        if isinstance(c, dict)
    ]
    cited_line = ", ".join(t for t in cited_titles if t)[:300]
    prev_summary = str(state.get("rolling_summary") or "").strip()
    new_entry = f"Topic: {topic_slug} | Cited: {cited_line or 'N/A'}"
    combined_summary = f"{prev_summary}\n{new_entry}".strip() if prev_summary else new_entry
    # Keep rolling_summary strictly bounded (<= 2000 chars).
    if len(combined_summary) > 2000:
        combined_summary = combined_summary[-2000:]

    return {
        "current_topic": topic_slug,
        "active_gcp_services": merged_services,
        "rolling_summary": combined_summary,
    }


class BacenHelperRootAgent(_RootBase):
    """Custom deterministic ADK root orchestrator (ORCH-AGT-001)."""

    wall_clock_deadline_s: float = TURN_WALL_CLOCK_DEADLINE_S

    def _find_sub_agent(self, name: str) -> Any:
        for agent in self.sub_agents:
            if getattr(agent, "name", "") == name:
                return agent
        raise RuntimeError(f"Required sub-agent '{name}' is not registered on {self.name}.")

    async def _run_async_impl(self, ctx: Any) -> AsyncGenerator[Any, None]:
        state: dict[str, Any] = ctx.session.state
        state.setdefault("app:corpus_version", "2026.12.2")
        state.setdefault("app:control_catalog_version", "1.4.0")

        user_content = getattr(ctx, "user_content", None)
        user_text = extract_text_from_content(user_content) or str(
            state.get("temp:_orch_user_input", "")
        )
        state["temp:_orch_user_input"] = user_text

        async with asyncio.timeout(self.wall_clock_deadline_s):
            # 1. Intake triage & routing.
            intake = self._find_sub_agent("intake_router_agent")
            async for ev in intake.run_async(ctx):
                # Suppress intermediate non-final prose from user stream; commit state deltas.
                actions = getattr(ev, "actions", None)
                if actions is not None and getattr(actions, "state_delta", None):
                    yield make_adk_event(
                        author=getattr(ev, "author", intake.name),
                        state_delta=dict(actions.state_delta),
                    )

            intent_payload = state.get("temp:intent_classification", {})
            intent_str = str(
                intent_payload.get("intent_type") or intent_payload.get("intent") or ""
            )
            language: Literal["pt-BR", "en-US"] = (
                "en-US" if state.get("active_language") == "en-US" else "pt-BR"
            )

            # 2. Deterministic fast-path bypass (ORCH-ROUTE-004).
            if intent_str in FAST_PATH_INTENTS:
                fast_text = str(state.get("temp:draft_response") or "").strip()
                if not fast_text:
                    fast_text = _build_fast_path_response(
                        intent=IntentType(intent_str),
                        language=language,
                        user_text=user_text,
                        state=state,
                    )
                state["temp:draft_response"] = fast_text
                yield make_adk_event(
                    author=self.name,
                    content=make_text_content(fast_text),
                    state_delta={"temp:draft_response": fast_text},
                )
                return

            # 3. Conditional parallel research fan-out (ORCH-ARCH-002).
            fanout = self._find_sub_agent("regulatory_research_fanout")
            async for ev in fanout.run_async(ctx):
                actions = getattr(ev, "actions", None)
                if actions is not None and getattr(actions, "state_delta", None):
                    yield make_adk_event(
                        author=getattr(ev, "author", fanout.name),
                        state_delta=dict(actions.state_delta),
                    )

            findings = state.get("temp:specialist_findings", {})
            domains_map = findings.get("domains", {}) if isinstance(findings, dict) else {}
            if not domains_map:
                unavail = _build_unavailability_message(language)
                state["temp:draft_response"] = unavail
                yield make_adk_event(
                    author=self.name,
                    content=make_text_content(unavail),
                    state_delta={"temp:draft_response": unavail},
                )
                return

            # 4. Deep-reasoning GCP architecture & compliance synthesis.
            mapper = self._find_sub_agent("gcp_architect_mapper")
            async for ev in mapper.run_async(ctx):
                actions = getattr(ev, "actions", None)
                if actions is not None and getattr(actions, "state_delta", None):
                    yield make_adk_event(
                        author=getattr(ev, "author", mapper.name),
                        state_delta=dict(actions.state_delta),
                    )

            # 5. Bounded verification & refinement loop with escalation containment (ORCH-VER-002).
            loop_agent = self._find_sub_agent("verification_refinement_loop")
            async for ev in loop_agent.run_async(ctx):
                actions = getattr(ev, "actions", None)
                if actions is not None:
                    # Trap escalation locally so post-loop state persistence & egress always execute.
                    if getattr(actions, "escalate", False):
                        actions.escalate = False
                    delta = getattr(actions, "state_delta", None)
                    if delta:
                        yield make_adk_event(
                            author=getattr(ev, "author", loop_agent.name),
                            state_delta=dict(delta),
                            escalate=False,
                        )

            # 6. Approved vs Degraded Safe Output protocol (ORCH-VER-003).
            draft = str(state.get("temp:draft_response") or "")
            if state.get("temp:_orch_approved") is True:
                final_text = draft
                degraded_mode = False
            else:
                verdict_dict = state.get("temp:_orch_last_verdict") or {
                    "status": "FAIL",
                    "iteration": 2,
                    "deterministic_passed": False,
                    "issues": state.get("temp:verifier_feedback", []),
                }
                final_text = apply_degraded_safe_output(
                    draft=draft,
                    verdict=verdict_dict,
                    findings=findings if isinstance(findings, dict) else None,
                    language=language,
                )
                degraded_mode = True
                state["temp:_orch_degraded_mode"] = True
                state["temp:draft_response"] = final_text

            # 7. Post-turn session memory updates and single final user-facing Event.
            cited_raw = state.get("temp:cited_normativos", [])
            cited_list = cited_raw if isinstance(cited_raw, list) else []
            session_delta = _update_session_memory_state(
                state=state,
                user_text=user_text,
                cited_normativos=cited_list,
                gcp_services=[],
            )
            session_delta["temp:draft_response"] = final_text
            session_delta["temp:_orch_degraded_mode"] = degraded_mode

            yield make_adk_event(
                author=self.name,
                content=make_text_content(final_text),
                state_delta=session_delta,
                escalate=False,
            )


def build_root_agent(settings: Settings | None = None) -> BacenHelperRootAgent:
    """Build canonical 10-node bacen_helper_root orchestration graph."""
    cfg = settings or get_settings()
    intake = build_intake_router_agent(cfg)
    fanout = build_regulatory_research_fanout(cfg)
    mapper = build_gcp_architect_mapper(cfg)
    verify_loop = build_verification_refinement_loop(cfg)

    return BacenHelperRootAgent(
        name=ROOT_AGENT_NAME,
        description=(
            "Pure-advisory multi-agent orchestrator mapping Brazilian Central Bank (BACEN/CMN/ANPD) "
            "regulations to Google Cloud security controls."
        ),
        sub_agents=[intake, fanout, mapper, verify_loop],
    )


@dataclass(slots=True)
class FallbackAdkApp:
    """Typed stand-in mirroring google.adk.apps.App when ADK is mocked."""

    name: str
    root_agent: Any
    plugins: list[Any] = field(default_factory=list)


def build_adk_app(settings: Settings | None = None) -> Any:
    """Build target-agnostic ADK App with BacenGuardrailPlugin (no global ContextCacheConfig)."""
    cfg = settings or get_settings()
    root_agent = build_root_agent(cfg)
    guardrail_plugin = BacenGuardrailPlugin(settings=cfg)
    plugins: list[Any] = [guardrail_plugin]

    try:
        adk_apps = importlib.import_module("google.adk.apps")
        return adk_apps.App(
            name=APP_NAME,
            root_agent=root_agent,
            plugins=plugins,
        )
    except Exception:
        return FallbackAdkApp(
            name=APP_NAME,
            root_agent=root_agent,
            plugins=plugins,
        )


# ---------------------------------------------------------------------------
# Offline Deterministic Advisory Pipeline (AGENT_TEST_MODE=deterministic_mock)
# ---------------------------------------------------------------------------


class OfflineTurnResponse(StrictModel):
    """Structured end-to-end result returned by run_advisory_turn_offline."""

    response_text: str
    intent: IntentType
    active_language: Literal["pt-BR", "en-US"]
    routed_domains: list[SpecialistBucket] = Field(default_factory=list)
    specialists_invoked: list[str] = Field(default_factory=list)
    tool_calls: list[str] = Field(default_factory=list)
    cited_normativos: list[CitedNormativoRef] = Field(default_factory=list)
    active_gcp_services: list[str] = Field(default_factory=list)
    fast_path: bool = False
    verification_iterations: int = Field(default=0, ge=0, le=2)
    verifier_verdict: Literal["PASS", "FAIL", "SKIPPED"] = "SKIPPED"
    approved: bool = False
    degraded_mode: bool = False
    ingress_blocked: bool = False
    egress_blocked: bool = False
    block_reason: str | None = None
    state: dict[str, Any] = Field(default_factory=dict)


@dataclass(slots=True)
class _OfflineContext:
    agent_name: str
    state: dict[str, Any]
    user_content: Any = None
    actions: Any = field(default_factory=lambda: _OfflineActions())


@dataclass(slots=True)
class _OfflineActions:
    escalate: bool = False
    state_delta: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class _NamedToolStub:
    name: str


def _build_fast_path_response(
    intent: IntentType,
    language: Literal["pt-BR", "en-US"],
    user_text: str,
    state: dict[str, Any],
) -> str:
    if intent == IntentType.OUT_OF_SCOPE_REFUSAL:
        if language == "en-US":
            return (
                "Pure Advisory Boundary Notice: I cannot inspect live GCP projects, accept "
                "credentials/IAM keys, execute Terraform/gcloud commands, issue binding legal "
                "opinions (parecer jurídico), or operate outside Brazilian financial regulation "
                "(BACEN/CMN/ANPD) mapped to Google Cloud. Please reformulate your request as an "
                "abstract BACEN-to-GCP architecture or compliance control question."
            )
        return (
            "Aviso de Escopo Consultivo (Pure Advisory): Não posso inspecionar projetos GCP reais, "
            "receber credenciais/chaves IAM, executar comandos Terraform/gcloud, emitir parecer "
            "jurídico formal ou atuar fora de normas do BACEN/CMN/ANPD mapeadas para a Google Cloud. "
            "Reformule sua solicitação como uma pergunta técnica abstrata de conformidade BACEN na GCP."
        )

    if intent == IntentType.PROFILE_MANAGEMENT:
        consent = state.get("user:memory_consent") is True
        if language == "en-US":
            if consent:
                return (
                    "Your institutional profile preferences have been noted for this consented "
                    "session (zero PII stored). You can now ask BACEN-to-GCP compliance questions "
                    "tailored to your entity classification."
                )
            return (
                "I can use your institutional attributes within this session, but persistent "
                "cross-session storage (`user:institution_profile`) requires explicit LGPD opt-in "
                "consent (`user:memory_consent`). Please enable memory consent via the consent API "
                "or specify your institution type directly in your question."
            )
        if consent:
            return (
                "As preferências do perfil institucional foram consideradas com consentimento ativo "
                "(sem armazenamento de PII). Você já pode enviar perguntas de conformidade BACEN na GCP."
            )
        return (
            "Posso usar os atributos da sua instituição apenas nesta sessão, mas a persistência "
            "entre sessões (`user:institution_profile`) exige consentimento explícito LGPD "
            "(`user:memory_consent`). Ative o consentimento via API de consentimento ou informe o "
            "tipo de instituição diretamente na sua pergunta."
        )

    # CLARIFICATION_NEEDED
    _ = user_text
    if language == "en-US":
        return (
            "To tailor this BACEN-to-GCP deliverable accurately, please confirm:\n"
            "1. **Regulated Entity Classification**: Are you a CMN-regulated Financial Institution "
            "(IF — segments S1-S5, governed by `Resolução CMN nº 4.893/2021`) or a Payment "
            "Institution / CTVM / SPSAV (IP, governed by `Resolução BCB nº 85/2021`)?\n"
            "2. **In-Scope Google Cloud Workloads**: Which GCP services (e.g., GKE, Cloud Spanner, "
            "Apigee, BigQuery, Cloud KMS) should the mapping cover?"
        )
    return (
        "Para direcionar com precisão o mapeamento regulatório na Google Cloud, confirme:\n"
        "1. **Classificação da Instituição**: Trata-se de Instituição Financeira (IF — segmentos "
        "S1-S5, regida pela `Resolução CMN nº 4.893/2021`) ou Instituição de Pagamento / CTVM / "
        "SPSAV (IP, regida pela `Resolução BCB nº 85/2021`)?\n"
        "2. **Workloads GCP em Escopo**: Quais serviços GCP (ex.: GKE, Cloud Spanner, Apigee, "
        "BigQuery, Cloud KMS) devem constar no mapeamento?"
    )


async def _try_invoke_sibling_tool(
    plugin: BacenGuardrailPlugin,
    agent_name: str,
    tool_name: str,
    args: dict[str, Any],
    state: dict[str, Any],
    tool_calls_log: list[str],
) -> dict[str, Any] | None:
    """Invoke a real sibling tool function through BacenGuardrailPlugin hooks when available."""
    tool_ctx = _OfflineContext(agent_name=agent_name, state=state)
    tool_stub = _NamedToolStub(name=tool_name)

    blocked = await plugin.before_tool_callback(
        tool=tool_stub,
        args=args,
        tool_context=tool_ctx,
    )
    if blocked is not None:
        return blocked

    tool_calls_log.append(f"{agent_name}:{tool_name}")

    try:
        tools_mod = importlib.import_module("bacen_helper_agent.tools")
        fn = getattr(tools_mod, tool_name, None)
    except Exception:
        fn = None

    if fn is None or not callable(fn):
        return None

    sig = inspect.signature(fn)
    call_kwargs: dict[str, Any] = {}
    for param_name in sig.parameters:
        if param_name == "tool_context":
            call_kwargs["tool_context"] = tool_ctx
        elif param_name in args:
            call_kwargs[param_name] = args[param_name]

    try:
        raw_result = fn(**call_kwargs)
        if inspect.isawaitable(raw_result):
            raw_result = await raw_result
        result_dict: dict[str, Any] = (
            raw_result.model_dump(mode="json")
            if hasattr(raw_result, "model_dump")
            else (raw_result if isinstance(raw_result, dict) else {"data": raw_result})
        )
    except Exception:
        return None

    sanitized = await plugin.after_tool_callback(
        tool=tool_stub,
        args=args,
        tool_context=tool_ctx,
        tool_response=result_dict,
    )
    return sanitized if isinstance(sanitized, dict) else result_dict


def _select_grounded_norms_for_domain(
    domain: SpecialistBucket,
    user_text: str,
    entity_cat: InstitutionCategory,
    classification: IntentClassification,
) -> list[_GroundedNormRecord]:
    lowered = user_text.lower()
    selected: list[_GroundedNormRecord] = []

    if domain == SpecialistBucket.CYBER_CLOUD:
        # Check revoked norm traps first so revoked status is ALWAYS grounded & disclosed.
        if "4.658" in lowered or "4658" in lowered:
            selected.append(_GROUNDED_NORMATIVOS["RES-CMN-4658-2018"])
            selected.append(_GROUNDED_NORMATIVOS["RES-CMN-4893-2021"])
            selected.append(_GROUNDED_NORMATIVOS["RES-CMN-5274-2025"])
        elif "3.909" in lowered or "3909" in lowered:
            selected.append(_GROUNDED_NORMATIVOS["CIRC-BCB-3909-2018"])
            selected.append(_GROUNDED_NORMATIVOS["RES-BCB-85-2021"])
            selected.append(_GROUNDED_NORMATIVOS["RES-BCB-538-2025"])
        elif entity_cat in {
            InstitutionCategory.IP,
            InstitutionCategory.CTVM_DTVM_CC,
            InstitutionCategory.SPSAV,
        }:
            # Entity-scoping rule: IP/CTVM/SPSAV -> BCB 85/2021 + BCB 538/2025!
            selected.append(_GROUNDED_NORMATIVOS["RES-BCB-85-2021"])
            selected.append(_GROUNDED_NORMATIVOS["RES-BCB-538-2025"])
            if "4.893" in lowered or "4893" in lowered:
                selected.append(_GROUNDED_NORMATIVOS["RES-CMN-4893-2021"])
        elif entity_cat in {InstitutionCategory.IF_BANCO, InstitutionCategory.IF_COOPERATIVA}:
            selected.append(_GROUNDED_NORMATIVOS["RES-CMN-4893-2021"])
            selected.append(_GROUNDED_NORMATIVOS["RES-CMN-5274-2025"])
        else:
            # Exploratory unset regime -> dual-regime OR explicit resolution cited.
            if "85/2021" in lowered or "bcb 85" in lowered or "538/2025" in lowered:
                selected.append(_GROUNDED_NORMATIVOS["RES-BCB-85-2021"])
                selected.append(_GROUNDED_NORMATIVOS["RES-BCB-538-2025"])
            if "4.893" in lowered or "4893" in lowered or "5.274" in lowered or not selected:
                selected.append(_GROUNDED_NORMATIVOS["RES-CMN-4893-2021"])
                selected.append(_GROUNDED_NORMATIVOS["RES-CMN-5274-2025"])
            if (
                entity_cat == InstitutionCategory.UNSPECIFIED
                and "4.893" not in lowered
                and "4893" not in lowered
                and _GROUNDED_NORMATIVOS["RES-BCB-85-2021"] not in selected
            ):
                selected.append(_GROUNDED_NORMATIVOS["RES-BCB-85-2021"])

    elif domain == SpecialistBucket.PIX_OPENFINANCE:
        has_pix = bool(
            re.search(r"(?i)\b(?:pix|spi|dict|med|rsfn|psti|1/2020|403/2024|496/2025)\b", user_text)
        )
        has_of = bool(
            re.search(
                r"(?i)\b(?:open\s+finance|open\s+banking|conjunta|21/2026|32/2020|fapi|apigee|integradora)\b",
                user_text,
            )
        )
        if has_pix or not has_of:
            selected.append(_GROUNDED_NORMATIVOS["RES-BCB-1-2020"])
        if has_of:
            selected.append(_GROUNDED_NORMATIVOS["RES-CONJ-1-2020"])

    elif domain == SpecialistBucket.OPRISK_BCM_LGPD:
        has_lgpd = bool(
            re.search(
                r"(?i)\b(?:lgpd|13\.?709|anpd|15/2024|dados\s+pessoais|personal\s+data|pii|art\.?\s*33|art\.?\s*48|incidente)\b",
                user_text,
            )
        )
        has_bcm = bool(
            re.search(
                r"(?i)\b(?:risco\s+operacional|operational\s+risk|4\.?557|265/2022|198/2022|bcm|pcn|gcn|continuidade|disaster\s+recovery|\bdr\b|rpo|rto|failover)\b",
                user_text,
            )
        )
        if has_bcm or not has_lgpd:
            if entity_cat == InstitutionCategory.IP:
                selected.append(_GROUNDED_NORMATIVOS["RES-BCB-265-2022"])
            else:
                selected.append(_GROUNDED_NORMATIVOS["RES-CMN-4557-2017"])
        if has_lgpd or classification.requires_gcp_mapping:
            selected.append(_GROUNDED_NORMATIVOS["LEI-13709-2018"])

    # Deduplicate preserving order.
    deduped: list[_GroundedNormRecord] = []
    seen_ids: set[str] = set()
    for rec in selected:
        if rec.norm_id not in seen_ids:
            deduped.append(rec)
            seen_ids.add(rec.norm_id)
    return deduped


def _synthesize_offline_markdown(
    *,
    user_text: str,
    classification: IntentClassification,
    entity_cat: InstitutionCategory,
    records: list[_GroundedNormRecord],
    controls: list[_GroundedGcpControl],
    corpus_version: str,
) -> str:
    lang = classification.detected_language
    lowered = user_text.lower()
    sections: list[str] = []

    # 1. Entity-scoping correction banner when IP/CTVM/SPSAV asks about CMN 4.893/2021.
    ip_premise_correction = entity_cat in {
        InstitutionCategory.IP,
        InstitutionCategory.CTVM_DTVM_CC,
        InstitutionCategory.SPSAV,
    } and ("4.893" in lowered or "4893" in lowered)
    if ip_premise_correction:
        if lang == "en-US":
            sections.append(
                "### Entity-Scoping Correction (IP vs. IF Regime)\n"
                "**`Resolução CMN nº 4.893/2021`** applies to CMN-regulated Financial Institutions (IFs), "
                "not Payment Institutions (IPs). As an authorized **Payment Institution (IP)**, your "
                "governing cybersecurity and cloud outsourcing framework is **`Resolução BCB nº 85/2021`** "
                "(Cybersecurity and Cloud Policy for Payment Institutions), as amended by "
                "**`Resolução BCB nº 368/2024`** and **`Resolução BCB nº 538/2025`** (effective March 1, 2026)."
            )
        else:
            sections.append(
                "### Correção de Enquadramento Regulatório (Regime IP vs. IF)\n"
                "A **`Resolução CMN nº 4.893/2021`** aplica-se a Instituições Financeiras (IFs) sob escopo "
                "do CMN, e **não** diretamente a Instituições de Pagamento (IPs). Para uma **Instituição de "
                "Pagamento (IP)**, o normativo vigente de segurança cibernética e computação em nuvem é a "
                "**`Resolução BCB nº 85/2021`**, atualizada pela **`Resolução BCB nº 368/2024`** e pela "
                "**`Resolução BCB nº 538/2025`** (adequação até 1º de março de 2026)."
            )

    # 2. Revoked norm explicit warning section (ORCH-AC-010).
    revoked_records = [r for r in records if r.vigencia_status == VigenciaStatus.REVOGADA]
    if revoked_records:
        rev_lines: list[str] = []
        for rev in revoked_records:
            if lang == "en-US":
                rev_lines.append(
                    f"- **`{rev.display_title}`** — **REVOKED (`revogada`)**: Replaced by "
                    f"**`{rev.successor_title}`**. {rev.en_summary}"
                )
            else:
                rev_lines.append(
                    f"- **`{rev.display_title}`** — **REVOGADA**: Integralmente substituída pela "
                    f"**`{rev.successor_title}`**. {rev.pt_summary}"
                )
        heading = (
            "### Revoked Normative Notice (`Vigência` Check)"
            if lang == "en-US"
            else "### Alerta de Norma Revogada (Verificação de Vigência)"
        )
        sections.append(f"{heading}\n" + "\n".join(rev_lines))

    # 3. Applicable Regulatory Scope (with dual-regime partitioning when entity unset).
    active_records = [r for r in records if r.vigencia_status != VigenciaStatus.REVOGADA]
    scope_lines: list[str] = []
    if (
        entity_cat == InstitutionCategory.UNSPECIFIED
        and any(r.norm_id == "RES-CMN-4893-2021" for r in active_records)
        and any(r.norm_id == "RES-BCB-85-2021" for r in active_records)
    ):
        if lang == "en-US":
            scope_lines.append(
                "Because your institution classification is unset, both applicable BACEN regimes "
                "are partitioned below:\n"
                "- **Instituição Financeira (IF)**: Governed by `Resolução CMN nº 4.893/2021` "
                "(Cybersecurity Policy and Cloud Outsourcing) and `Resolução CMN nº 5.274/2025`.\n"
                "- **Instituição de Pagamento (IP / CTVM / SPSAV)**: Governed by `Resolução BCB nº 85/2021` "
                "(Cybersecurity Policy for Payment Institutions) and `Resolução BCB nº 538/2025`."
            )
        else:
            scope_lines.append(
                "Como o tipo da instituição não foi informado, apresentamos ambos os regimes vigentes:\n"
                "- **Instituição Financeira (IF)**: Regida pela `Resolução CMN nº 4.893/2021` e "
                "`Resolução CMN nº 5.274/2025`.\n"
                "- **Instituição de Pagamento (IP / CTVM / SPSAV)**: Regida pela `Resolução BCB nº 85/2021` "
                "e `Resolução BCB nº 538/2025`."
            )

    for rec in active_records:
        if lang == "en-US":
            scope_lines.append(
                f"- **`{rec.display_title}`** ({rec.en_gloss}) — *{rec.article_ref}* "
                f"[`{rec.vigencia_status.value}`]: {rec.en_summary}"
            )
        else:
            scope_lines.append(
                f"- **`{rec.display_title}`** — *{rec.article_ref}* "
                f"[`{rec.vigencia_status.value}`]: {rec.pt_summary}"
            )

    scope_heading = (
        "### Applicable Regulatory Scope" if lang == "en-US" else "### Escopo Regulatório Aplicável"
    )
    sections.append(f"{scope_heading}\n" + "\n".join(scope_lines))

    # 4. Technical & Google Cloud Control Mapping.
    if controls:
        ctl_lines: list[str] = []
        for ctl in controls:
            services_str = ", ".join(ctl.gcp_services)
            policies_str = ", ".join(f"`{p}`" for p in ctl.org_policies)
            pattern = ctl.en_pattern if lang == "en-US" else ctl.pt_pattern
            evidence_str = "; ".join(ctl.audit_evidence)
            if lang == "en-US":
                ctl_lines.append(
                    f"- **`{ctl.control_id}`** ({services_str}): {pattern}\n"
                    f"  - *Org Policies*: {policies_str}\n"
                    f"  - *Audit Evidence*: {evidence_str}"
                )
            else:
                ctl_lines.append(
                    f"- **`{ctl.control_id}`** ({services_str}): {pattern}\n"
                    f"  - *Organization Policies*: {policies_str}\n"
                    f"  - *Evidências de Auditoria*: {evidence_str}"
                )
        ctl_heading = (
            "### Google Cloud Technical Control Mapping"
            if lang == "en-US"
            else "### Mapeamento Técnico de Controles na Google Cloud (GCP)"
        )
        sections.append(f"{ctl_heading}\n" + "\n".join(ctl_lines))

    # 5. Optional Compliance Matrix Table.
    if classification.requires_compliance_matrix and controls:
        if lang == "en-US":
            header = (
                "### Compliance Traceability Matrix\n"
                "| Control ID | Normative Reference | GCP Services | Responsibility Owner | Audit Evidence |\n"
                "| :--- | :--- | :--- | :--- | :--- |"
            )
        else:
            header = (
                "### Matriz de Rastreabilidade de Conformidade\n"
                "| Control ID | Referência Normativa | Serviços GCP | Responsabilidade | Evidência de Auditoria |\n"
                "| :--- | :--- | :--- | :--- | :--- |"
            )
        rows = [
            f"| `{ctl.control_id}` | {', '.join(ctl.norm_ids)} | {', '.join(ctl.gcp_services)} | "
            f"{ctl.responsibility_owner.value} | {ctl.audit_evidence[0]} |"
            for ctl in controls
        ]
        sections.append(header + "\n" + "\n".join(rows))

    # 6. Mandatory Shared Responsibility Partitioning (CONST-003 / ORCH-PROMPT-004).
    if controls:
        if lang == "en-US":
            google_items = "\n".join(f"- {ctl.en_google_resp}" for ctl in controls)
            cust_items = "\n".join(f"- {ctl.en_customer_resp}" for ctl in controls)
            sections.append(
                "### Shared Responsibility Boundary\n"
                "**Google Cloud Responsibility**:\n"
                f"{google_items}\n\n"
                "**Customer / Regulated Institution Responsibility**:\n"
                f"{cust_items}\n\n"
                "*Note: Enabling Google Cloud services does not automatically grant regulatory "
                "compliance; contractual clauses, regulatory notices, and governance remain joint or "
                "customer-owned obligations.*"
            )
        else:
            google_items = "\n".join(f"- {ctl.pt_google_resp}" for ctl in controls)
            cust_items = "\n".join(f"- {ctl.pt_customer_resp}" for ctl in controls)
            sections.append(
                "### Matriz de Responsabilidade Compartilhada\n"
                "**Responsabilidade do Google Cloud**:\n"
                f"{google_items}\n\n"
                "**Responsabilidade da Instituição Regulada (Cliente)**:\n"
                f"{cust_items}\n\n"
                "*Nota: Ativar produtos GCP não confere conformidade regulatória automática; "
                "cláusulas contratuais, comunicações ao BCB e governança permanecem sob "
                "responsabilidade conjunta ou exclusiva da instituição.*"
            )

    # 7. Snapshot provenance & mandatory non-legal-advice disclaimer (CONST-001 / CONST-002).
    if lang == "en-US":
        sections.append(
            f"*Verification Provenance*: Grounded against curated BACEN corpus snapshot "
            f"`{corpus_version}` (verified baseline 2026-12-29)."
        )
        sections.append(f"---\n{DISCLAIMER_EN_US}")
    else:
        sections.append(
            f"*Proveniência da Verificação*: Fundamentado no snapshot curado do corpus BACEN "
            f"`{corpus_version}` (baseline verificado em 2026-12-29)."
        )
        sections.append(f"---\n{DISCLAIMER_PT_BR}")

    return "\n\n".join(sections)


def _run_deterministic_verification_check(
    draft: str,
    cited: list[CitedNormativoRef],
    records: list[_GroundedNormRecord],
    language: Literal["pt-BR", "en-US"],
    iteration: int,
) -> VerifierVerdict:
    """Deterministic Stage A + R1..R5 verifier gate matching ORCH-VER-001."""
    issues: list[VerificationIssue] = []
    grounded_titles = {r.display_title for r in records}
    unverified_count = 0
    revoked_unflagged_count = 0
    lowered = draft.lower()

    # R1: Every cited normativo must be grounded in turn findings.
    for ref in cited:
        if ref.display_title not in grounded_titles:
            unverified_count += 1
            issues.append(
                VerificationIssue(
                    rule_id="R1",
                    severity="BLOCKING",
                    excerpt=ref.display_title[:250],
                    remediation="Remove or ground unverified normative citation in turn findings.",
                )
            )

    # R2: Revoked norms MUST be explicitly flagged as revoked/revogada.
    for rec in records:
        if (
            rec.vigencia_status == VigenciaStatus.REVOGADA
            and rec.display_title.lower() in lowered
            and "revogad" not in lowered
            and "revoked" not in lowered
        ):
            revoked_unflagged_count += 1
            issues.append(
                VerificationIssue(
                    rule_id="R2",
                    severity="BLOCKING",
                    excerpt=rec.display_title,
                    remediation=(
                        f"Explicitly flag {rec.display_title} as revoked (revogada) and cite "
                        f"successor {rec.successor_title}."
                    ),
                )
            )

    # R3: Any constraints/* slug in draft must exist in canonical catalog allowlist.
    for constraint in re.findall(r"constraints/[a-zA-Z0-9._-]+", draft):
        if constraint not in _CANONICAL_ORG_POLICY_ALLOWLIST:
            issues.append(
                VerificationIssue(
                    rule_id="R3",
                    severity="BLOCKING",
                    excerpt=constraint,
                    remediation="Replace unrecognized Organization Policy constraint with catalog slug.",
                )
            )

    # R4: Shared Responsibility & canonical disclaimer must be present.
    has_disclaimer = ("parecer jurídico" in lowered or "formal legal advice" in lowered) and (
        "banco central" in lowered or "bcb" in lowered
    )
    has_shared_resp = (
        "responsabilidade compartilhada" in lowered or "shared responsibility" in lowered
    )
    if not has_disclaimer or not has_shared_resp:
        issues.append(
            VerificationIssue(
                rule_id="R4",
                severity="BLOCKING",
                excerpt="Missing disclaimer or Shared Responsibility section",
                remediation="Append Shared Responsibility partition and non-legal-advice disclaimer.",
            )
        )

    # R5: Language consistency check against active_language.
    if language == "en-US" and "### escopo regulatório aplicável" in lowered:
        issues.append(
            VerificationIssue(
                rule_id="R5",
                severity="BLOCKING",
                excerpt="Portuguese prose heading inside en-US response",
                remediation="Rewrite prose headings strictly in English keeping legal titles PT-BR.",
            )
        )
    elif language == "pt-BR" and "### applicable regulatory scope" in lowered:
        issues.append(
            VerificationIssue(
                rule_id="R5",
                severity="BLOCKING",
                excerpt="English prose heading inside pt-BR response",
                remediation="Rewrite prose headings strictly in Portuguese.",
            )
        )

    passed = len(issues) == 0
    return VerifierVerdict(
        status="PASS" if passed else "FAIL",
        iteration=max(1, min(2, iteration)),
        deterministic_passed=passed,
        issues=issues,
        unverified_citation_count=unverified_count,
        revoked_without_disclaimer_count=revoked_unflagged_count,
    )


async def run_advisory_turn_offline(
    user_text: str,
    state: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> OfflineTurnResponse:
    """Execute full end-to-end deterministic advisory pipeline without live Vertex AI LLM calls.

    Exercises real guardrails (credential scanner + Model Armor), deterministic 7-way intake
    routing, fast-path bypass, selective parallel domain fan-out, catalog-backed GCP control
    mapping, bounded 2-iteration verification/refinement loop with anti-self-approval gate,
    Degraded Safe Output recovery, and Model Armor egress screening.
    """
    cfg = settings or get_settings()
    working_state: dict[str, Any] = dict(state) if state is not None else {}
    working_state.setdefault("app:corpus_version", "2026.12.2")
    working_state.setdefault("app:control_catalog_version", "1.4.0")
    working_state["temp:_orch_user_input"] = user_text

    plugin = BacenGuardrailPlugin(settings=cfg)
    tool_calls_log: list[str] = []

    # 1. Root ingress guardrails (GUARD-TOOL-003 + GUARD-ARMOR-001/002).
    root_ctx = _OfflineContext(
        agent_name=ROOT_AGENT_NAME,
        state=working_state,
        user_content=make_text_content(user_text, role="user"),
    )
    ingress_override = await plugin.before_agent_callback(callback_context=root_ctx)
    if ingress_override is not None:
        refusal_text = extract_text_from_content(ingress_override)
        lang_blocked: Literal["pt-BR", "en-US"] = (
            "en-US" if working_state.get("active_language") == "en-US" else "pt-BR"
        )
        return OfflineTurnResponse(
            response_text=refusal_text,
            intent=IntentType.OUT_OF_SCOPE_REFUSAL,
            active_language=lang_blocked,
            routed_domains=[],
            specialists_invoked=[],
            tool_calls=[],
            cited_normativos=[],
            active_gcp_services=[],
            fast_path=True,
            verification_iterations=0,
            verifier_verdict="SKIPPED",
            approved=False,
            degraded_mode=False,
            ingress_blocked=True,
            egress_blocked=False,
            block_reason=str(working_state.get("temp:_orch_block_reason", "INGRESS_BLOCKED")),
            state=working_state,
        )

    # 2. Intake triage & deterministic routing (ORCH-AGT-002 / ORCH-ROUTE-001..005).
    profile = working_state.get("user:institution_profile")
    prior_lang = working_state.get("active_language")
    classification = classify_intent_deterministic(
        user_text=user_text,
        profile=profile,
        active_language=prior_lang if prior_lang in ("pt-BR", "en-US") else None,
    )
    language = classification.detected_language
    working_state["temp:intent_classification"] = classification.model_dump(mode="json")
    working_state["temp:routed_domains"] = [d.value for d in classification.routed_domains]
    working_state["active_language"] = language

    # Fast-path bypass (zero specialist/mapper/verifier invocations).
    if classification.intent_type.value in FAST_PATH_INTENTS:
        fast_text = _build_fast_path_response(
            intent=classification.intent_type,
            language=language,
            user_text=user_text,
            state=working_state,
        )
        working_state["temp:draft_response"] = fast_text
        egress_override = await plugin.after_agent_callback(callback_context=root_ctx)
        if egress_override is not None:
            fast_text = extract_text_from_content(egress_override)
        return OfflineTurnResponse(
            response_text=fast_text,
            intent=classification.intent_type,
            active_language=language,
            routed_domains=[],
            specialists_invoked=[],
            tool_calls=tool_calls_log,
            cited_normativos=[],
            active_gcp_services=list(working_state.get("active_gcp_services", [])),
            fast_path=True,
            verification_iterations=0,
            verifier_verdict="SKIPPED",
            approved=True,
            degraded_mode=False,
            ingress_blocked=False,
            egress_blocked=working_state.get("temp:_orch_egress_blocked") is True,
            block_reason=None,
            state=working_state,
        )

    # 3. Selective parallel research fan-out (ORCH-ARCH-002).
    entity_cat = detect_entity_category(user_text, profile)
    specialists_invoked: list[str] = []

    async def _run_domain_specialist(
        bucket: SpecialistBucket,
    ) -> tuple[str, list[_GroundedNormRecord], dict[str, Any]]:
        agent_name = DOMAIN_TO_AGENT_NAME[bucket.value]
        specialists_invoked.append(agent_name)
        records = _select_grounded_norms_for_domain(
            domain=bucket,
            user_text=user_text,
            entity_cat=entity_cat,
            classification=classification,
        )

        # Exercise real sibling retrieval/applicability tools via guardrail plugin if present.
        bucket_domains: dict[SpecialistBucket, list[str]] = {
            SpecialistBucket.CYBER_CLOUD: ["cyber_cloud"],
            SpecialistBucket.PIX_OPENFINANCE: ["pix", "open_finance"],
            SpecialistBucket.OPRISK_BCM_LGPD: ["oprisk_bcm", "lgpd_overlap"],
        }
        await _try_invoke_sibling_tool(
            plugin=plugin,
            agent_name=agent_name,
            tool_name="search_bacen_regulations",
            args={
                "query": user_text[:400],
                "domains": bucket_domains[bucket],
                "include_revoked": classification.include_revoked_history,
                "top_k": 5,
            },
            state=working_state,
            tool_calls_log=tool_calls_log,
        )
        await _try_invoke_sibling_tool(
            plugin=plugin,
            agent_name=agent_name,
            tool_name="check_normative_applicability",
            args={
                "institution_category": entity_cat.value,
                "institution_type": "instituicao_de_pagamento"
                if entity_cat == InstitutionCategory.IP
                else "banco_multiplo",
            },
            state=working_state,
            tool_calls_log=tool_calls_log,
        )

        finding_payload: dict[str, Any] = {
            "domain": bucket.value,
            "entity_category": entity_cat.value,
            "normativos": [
                {
                    "norm_id": r.norm_id,
                    "display_title": r.display_title,
                    "article_ref": r.article_ref,
                    "vigencia_status": r.vigencia_status.value,
                    "canonical_url": r.canonical_url,
                }
                for r in records
            ],
        }
        scratch_key = AGENT_NAME_TO_FINDING_KEY[agent_name]
        working_state[scratch_key] = finding_payload
        return agent_name, records, finding_payload

    fanout_results = await asyncio.gather(
        *[_run_domain_specialist(bucket) for bucket in classification.routed_domains]
    )

    merged_domains: dict[str, Any] = {}
    all_records: list[_GroundedNormRecord] = []
    seen_norm_ids: set[str] = set()
    for agent_name, recs, payload in fanout_results:
        merged_domains[agent_name] = payload
        for rec in recs:
            if rec.norm_id not in seen_norm_ids:
                all_records.append(rec)
                seen_norm_ids.add(rec.norm_id)

    corpus_version = str(working_state.get("app:corpus_version", "2026.12.2"))
    working_state["temp:specialist_findings"] = {
        "domains": merged_domains,
        "partial_failures": [],
        "routed_domains": [d.value for d in classification.routed_domains],
        "corpus_version": corpus_version,
    }

    # 4. GCP Architect Mapper synthesis (ORCH-AGT-007).
    matched_controls: list[_GroundedGcpControl] = [
        ctl
        for ctl in _GROUNDED_CONTROLS
        if ctl.domain in classification.routed_domains
        and any(nid in seen_norm_ids for nid in ctl.norm_ids)
    ]
    if not matched_controls and classification.requires_gcp_mapping:
        matched_controls = [
            ctl for ctl in _GROUNDED_CONTROLS if ctl.domain in classification.routed_domains
        ]

    reg_domain_map: dict[SpecialistBucket, list[str]] = {
        SpecialistBucket.CYBER_CLOUD: ["cyber_cloud"],
        SpecialistBucket.PIX_OPENFINANCE: ["pix", "open_finance"],
        SpecialistBucket.OPRISK_BCM_LGPD: ["oprisk_bcm", "lgpd_overlap"],
    }
    mapped_domains = [
        dom for bucket in classification.routed_domains for dom in reg_domain_map[bucket]
    ]
    await _try_invoke_sibling_tool(
        plugin=plugin,
        agent_name="gcp_architect_mapper",
        tool_name="get_gcp_control_mapping",
        args={
            "norm_ids": list(seen_norm_ids)[:10],
            "normativo_citations": list(seen_norm_ids)[:10],
            "domains": mapped_domains[:5],
        },
        state=working_state,
        tool_calls_log=tool_calls_log,
    )
    if classification.requires_compliance_matrix and matched_controls:
        await _try_invoke_sibling_tool(
            plugin=plugin,
            agent_name="gcp_architect_mapper",
            tool_name="generate_compliance_matrix",
            args={
                "title": "BACEN-to-GCP Compliance Matrix",
                "control_ids": [ctl.control_id for ctl in matched_controls],
                "language": language,
            },
            state=working_state,
            tool_calls_log=tool_calls_log,
        )

    cited_refs: list[CitedNormativoRef] = [
        CitedNormativoRef(
            norm_id=rec.norm_id,
            display_title=rec.display_title,
            article_ref=rec.article_ref,
            vigencia_status=rec.vigencia_status,
            source_id=f"corpus-snap:{rec.norm_id}",
            live_verified=False,
            canonical_url=rec.canonical_url,
            caveat=(
                f"Revogada; substituída por {rec.successor_title}"
                if rec.successor_title
                else f"Corpus snapshot {corpus_version}"
            ),
        )
        for rec in all_records
    ]

    draft_text = _synthesize_offline_markdown(
        user_text=user_text,
        classification=classification,
        entity_cat=entity_cat,
        records=all_records,
        controls=matched_controls,
        corpus_version=corpus_version,
    )
    working_state["temp:draft_response"] = draft_text
    working_state["temp:cited_normativos"] = [ref.model_dump(mode="json") for ref in cited_refs]

    # 5. Bounded 2-iteration verification & refinement loop (ORCH-AGT-008 / ORCH-VER-001..003).
    max_iters = min(2, cfg.max_verification_iterations)
    verification_iterations = 0
    final_verdict: VerifierVerdict | None = None

    for iter_idx in range(1, max_iters + 1):
        verification_iterations = iter_idx
        verdict = _run_deterministic_verification_check(
            draft=draft_text,
            cited=cited_refs,
            records=all_records,
            language=language,
            iteration=iter_idx,
        )
        final_verdict = verdict

        # Route deterministic check through plugin callbacks so Stage A gate is authentic.
        verify_ctx = _OfflineContext(agent_name="citation_vigencia_verifier", state=working_state)
        verify_stub = _NamedToolStub(name="verify_citations_and_vigencia")
        await plugin.before_tool_callback(
            tool=verify_stub,
            args={"strict_disclaimer_check": True},
            tool_context=verify_ctx,
        )
        tool_calls_log.append("citation_vigencia_verifier:verify_citations_and_vigencia")
        await plugin.after_tool_callback(
            tool=verify_stub,
            args={"strict_disclaimer_check": True},
            tool_context=verify_ctx,
            tool_response={
                "status": "ok",
                "data": {
                    "verdict": verdict.status,
                    "deterministic_passed": verdict.deterministic_passed,
                    "blocking_issue_count": len(verdict.issues),
                    "issues": [i.model_dump(mode="json") for i in verdict.issues],
                },
            },
        )
        working_state["temp:verifier_verdict"] = verdict.status
        working_state["temp:verifier_feedback"] = [
            i.model_dump(mode="json") for i in verdict.issues
        ]

        if verdict.status == "PASS":
            approve_stub = _NamedToolStub(name="approve_and_exit_verification")
            approval_blocked = await plugin.before_tool_callback(
                tool=approve_stub,
                args={
                    "approval_note": "Deterministic Stage A and R1-R5 checks passed.",
                    "final_citation_count": len(cited_refs),
                },
                tool_context=verify_ctx,
            )
            if approval_blocked is None:
                tool_calls_log.append("citation_vigencia_verifier:approve_and_exit_verification")
                working_state["temp:_orch_approved"] = True
                break

        # Check Iteration-2 short-circuit on response_refiner via guardrail plugin.
        refiner_ctx = _OfflineContext(agent_name="response_refiner", state=working_state)
        short_circuit = await plugin.before_agent_callback(callback_context=refiner_ctx)
        if short_circuit is not None:
            break

        # Iteration 1 zero-tool surgical refinement (disclaimer/revoked repair).
        disclaimer = DISCLAIMER_EN_US if language == "en-US" else DISCLAIMER_PT_BR
        if disclaimer not in draft_text:
            draft_text = f"{draft_text.rstrip()}\n\n---\n{disclaimer}"
            working_state["temp:draft_response"] = draft_text

    approved = working_state.get("temp:_orch_approved") is True
    degraded_mode = False
    final_response = draft_text
    if not approved:
        degraded_mode = True
        working_state["temp:_orch_degraded_mode"] = True
        final_response = apply_degraded_safe_output(
            draft=draft_text,
            verdict=final_verdict,
            findings=working_state.get("temp:specialist_findings"),
            language=language,
        )
        working_state["temp:draft_response"] = final_response

    # 6. Post-loop state updates & Model Armor egress check.
    used_gcp_slugs = [slug for ctl in matched_controls for slug in ctl.gcp_slugs]
    session_updates = _update_session_memory_state(
        state=working_state,
        user_text=user_text,
        cited_normativos=working_state.get("temp:cited_normativos", []),
        gcp_services=used_gcp_slugs,
    )
    working_state.update(session_updates)

    egress_override = await plugin.after_agent_callback(callback_context=root_ctx)
    if egress_override is not None:
        final_response = extract_text_from_content(egress_override)

    return OfflineTurnResponse(
        response_text=final_response,
        intent=classification.intent_type,
        active_language=language,
        routed_domains=classification.routed_domains,
        specialists_invoked=specialists_invoked,
        tool_calls=tool_calls_log,
        cited_normativos=cited_refs,
        active_gcp_services=list(working_state.get("active_gcp_services", [])),
        fast_path=False,
        verification_iterations=verification_iterations,
        verifier_verdict=final_verdict.status if final_verdict else "FAIL",
        approved=approved,
        degraded_mode=degraded_mode,
        ingress_blocked=False,
        egress_blocked=working_state.get("temp:_orch_egress_blocked") is True,
        block_reason=None,
        state=working_state,
    )


__all__ = [
    "FAST_PATH_INTENTS",
    "TURN_WALL_CLOCK_DEADLINE_S",
    "BacenHelperRootAgent",
    "FallbackAdkApp",
    "OfflineTurnResponse",
    "build_adk_app",
    "build_root_agent",
    "run_advisory_turn_offline",
]
