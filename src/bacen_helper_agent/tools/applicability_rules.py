"""Deterministic Brazilian financial regulatory applicability rules engine (SPEC-02 TOOL-003)."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field

from bacen_helper_agent.schemas import (
    InstitutionCategory,
    PrudentialSegment,
    RegulatoryDomain,
    StrictModel,
)

RULES_VERSION: str = "applicability-rules-2026.12.2"

PixRoleLiteral = Literal["NONE", "PARTICIPANTE_DIRETO", "PARTICIPANTE_INDIRETO", "PSTI"]
OpenFinanceRoleLiteral = Literal[
    "NONE",
    "TRANSMISSORA",
    "RECEPTORA",
    "ITP",
    "INSTITUICAO_INTEGRADORA",
]


class ApplicabilityVerdict(StrEnum):
    """Deterministic applicability classification for a normative instrument."""

    APPLICABLE = "applicable"
    CONDITIONALLY_APPLICABLE = "conditionally_applicable"
    NOT_APPLICABLE = "not_applicable"


class NormativeApplicabilityItem(StrictModel):
    """Single deterministic applicability verdict with rule ID and actionable triggers."""

    norm_id: str = Field(max_length=80)
    citation_key: str = Field(max_length=128)
    domain: RegulatoryDomain
    verdict: ApplicabilityVerdict
    rule_id: str = Field(max_length=64)
    rationale: str = Field(max_length=400)
    key_triggers: list[str] = Field(default_factory=list, max_length=8)
    required_actions_summary: list[str] = Field(default_factory=list, max_length=8)


class ApplicabilityEvaluationResult(StrictModel):
    """Complete deterministic output of the regulatory applicability rules engine."""

    rules_version: str = Field(default=RULES_VERSION, max_length=64)
    institution_category: InstitutionCategory
    prudential_segment: PrudentialSegment
    profile_assumptions: list[str] = Field(default_factory=list, max_length=12)
    evaluations: list[NormativeApplicabilityItem] = Field(default_factory=list, max_length=30)


def _cross_border_actions(norm_label: str) -> list[str]:
    return [
        f"Comunicação prévia ao BCB para contratação de serviços relevantes no exterior ({norm_label}, Arts. 15-16)",
        "Verificação de convênio de troca de informações entre o BCB e a autoridade supervisora estrangeira",
        "Definição prévia dos países/regiões permitidos e alternativas de continuidade de negócios",
    ]


def evaluate_applicability(
    *,
    institution_category: InstitutionCategory = InstitutionCategory.UNSPECIFIED,
    prudential_segment: PrudentialSegment = PrudentialSegment.UNSPECIFIED,
    operates_pix: bool = False,
    pix_role: PixRoleLiteral = "NONE",
    operates_open_finance: bool = False,
    open_finance_role: OpenFinanceRoleLiteral = "NONE",
    uses_cross_border_dr: bool = False,
    handles_personal_data: bool = True,
    relevant_cloud_service: bool = True,
    domains: list[RegulatoryDomain] | None = None,
    profile_assumptions: list[str] | None = None,
) -> ApplicabilityEvaluationResult:
    """Evaluate exact BACEN/CMN/ANPD normative applicability deterministically."""
    target_domains = set(domains) if domains else set(RegulatoryDomain)
    assumptions = list(profile_assumptions or [])
    if institution_category == InstitutionCategory.UNSPECIFIED:
        assumptions.append("institution_category=UNSPECIFIED (dual IF vs IP evaluation applied)")
    if prudential_segment == PrudentialSegment.UNSPECIFIED:
        assumptions.append("prudential_segment=UNSPECIFIED")

    items: list[NormativeApplicabilityItem] = []

    # ------------------------------------------------------------------
    # 1. Cyber & Cloud Computing (CMN 4.893 + CMN 5.274 vs BCB 85 + BCB 538)
    # ------------------------------------------------------------------
    if RegulatoryDomain.CYBER_CLOUD in target_domains:
        if institution_category in {
            InstitutionCategory.IF_BANCO,
            InstitutionCategory.IF_COOPERATIVA,
        }:
            triggers = [f"institution_category={institution_category.value}"]
            actions = [
                "Política de segurança cibernética, criptografia, segmentação e guarda de evidências por 5 anos",
                "Cláusulas contratuais obrigatórias de nuvem, auditoria e plano de encerramento (Art. 17)",
            ]
            if uses_cross_border_dr and relevant_cloud_service:
                triggers.append("uses_cross_border_dr=true")
                actions.extend(_cross_border_actions("CMN 4.893/2021"))
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4893-2021",
                    citation_key="Resolução CMN nº 4.893/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-CYBER-IF-CMN4893",
                    rationale=(
                        "Instituições Financeiras (bancos e cooperativas sob escopo do CMN) "
                        "submetem-se à Resolução CMN nº 4.893/2021 para segurança cibernética e computação em nuvem."
                    ),
                    key_triggers=triggers,
                    required_actions_summary=actions[:6],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-5274-2025",
                    citation_key="Resolução CMN nº 5.274/2025",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-CYBER-IF-CMN5274",
                    rationale=(
                        "Altera a Resolução CMN nº 4.893/2021 com prazo de adequação em 01/03/2026 "
                        "para pentest anual independente (5 anos), certificados/chaves, isolamento RSFN/Pix e MFA."
                    ),
                    key_triggers=[f"institution_category={institution_category.value}"],
                    required_actions_summary=[
                        "Pentest anual independente com guarda de evidências técnicas por 5 anos",
                        "Gestão de ciclo de vida de certificados/chaves em HSM/CAS",
                        "Isolamento lógico RSFN/Pix/STR e MFA administrativo resistente a phishing",
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-85-2021",
                    citation_key="Resolução BCB nº 85/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-CYBER-IP-BCB85",
                    rationale=(
                        "Aplica-se a IPs, CTVMs/DTVMs/CCs e SPSAVs; para bancos e cooperativas "
                        "vigora a Resolução CMN nº 4.893/2021."
                    ),
                    key_triggers=[f"institution_category={institution_category.value}"],
                    required_actions_summary=[],
                )
            )

        elif institution_category in {
            InstitutionCategory.IP,
            InstitutionCategory.CTVM_DTVM_CC,
            InstitutionCategory.SPSAV,
        }:
            triggers = [f"institution_category={institution_category.value}"]
            actions = [
                "Política de segurança cibernética e governança de contratação em nuvem sob escopo BCB",
                "Cláusulas contratuais obrigatórias de auditoria, segregação e portabilidade (Art. 17)",
            ]
            if institution_category == InstitutionCategory.CTVM_DTVM_CC:
                triggers.append("scope_extension=RES-BCB-368-2024")
            if institution_category == InstitutionCategory.SPSAV:
                triggers.append("scope_extension=RES-BCB-520-2025")
            if uses_cross_border_dr and relevant_cloud_service:
                triggers.append("uses_cross_border_dr=true")
                actions.extend(_cross_border_actions("BCB 85/2021"))
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-85-2021",
                    citation_key="Resolução BCB nº 85/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-CYBER-IP-BCB85",
                    rationale=(
                        "IPs, CTVMs/DTVMs/corretoras de câmbio (via BCB 368/2024) e SPSAVs "
                        "(via BCB 520/2025) submetem-se à Resolução BCB nº 85/2021, e não à CMN 4.893/2021."
                    ),
                    key_triggers=triggers,
                    required_actions_summary=actions[:6],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-538-2025",
                    citation_key="Resolução BCB nº 538/2025",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-CYBER-IP-BCB538",
                    rationale=(
                        "Altera a Resolução BCB nº 85/2021 em simetria com a CMN 5.274/2025 "
                        "(prazo 01/03/2026: pentest anual independente 5 anos, certificados, RSFN/Pix e MFA)."
                    ),
                    key_triggers=[f"institution_category={institution_category.value}"],
                    required_actions_summary=[
                        "Pentest anual independente com guarda de evidências por 5 anos",
                        "Gestão rigorosa de certificados/chaves e isolamento RSFN/Pix com MFA",
                    ],
                )
            )
            if institution_category == InstitutionCategory.CTVM_DTVM_CC:
                items.append(
                    NormativeApplicabilityItem(
                        norm_id="RES-BCB-368-2024",
                        citation_key="Resolução BCB nº 368/2024",
                        domain=RegulatoryDomain.CYBER_CLOUD,
                        verdict=ApplicabilityVerdict.APPLICABLE,
                        rule_id="RULE-CYBER-CTVM-BCB368",
                        rationale=(
                            "Incluiu expressamente CTVMs, DTVMs e corretoras de câmbio no escopo "
                            "da Resolução BCB nº 85/2021."
                        ),
                        key_triggers=["institution_category=CTVM_DTVM_CC"],
                        required_actions_summary=["Adequação integral à Resolução BCB nº 85/2021"],
                    )
                )
            if institution_category == InstitutionCategory.SPSAV:
                items.append(
                    NormativeApplicabilityItem(
                        norm_id="RES-BCB-520-2025",
                        citation_key="Resolução BCB nº 520/2025",
                        domain=RegulatoryDomain.CYBER_CLOUD,
                        verdict=ApplicabilityVerdict.APPLICABLE,
                        rule_id="RULE-CYBER-SPSAV-BCB520",
                        rationale=(
                            "Disciplina SPSAVs (prestadores de serviços de ativos virtuais) "
                            "vinculando segurança cibernética e nuvem à Resolução BCB nº 85/2021."
                        ),
                        key_triggers=["institution_category=SPSAV"],
                        required_actions_summary=[
                            "Governança de chaves criptográficas e custódia alinhada à BCB 85/2021"
                        ],
                    )
                )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4893-2021",
                    citation_key="Resolução CMN nº 4.893/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-CYBER-IF-CMN4893",
                    rationale=(
                        "Restrita a instituições financeiras sob escopo do CMN; para "
                        f"{institution_category.value} vigora a Resolução BCB nº 85/2021."
                    ),
                    key_triggers=[f"institution_category={institution_category.value}"],
                    required_actions_summary=[],
                )
            )

        elif institution_category == InstitutionCategory.PSTI:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-498-2025",
                    citation_key="Resolução BCB nº 498/2025",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-PSTI-BCB498",
                    rationale=(
                        "PSTIs conectados à RSFN submetem-se diretamente à Resolução BCB nº 498/2025 "
                        "(credenciamento, capital mínimo R$ 15M, segregação de clientes e segurança cibernética)."
                    ),
                    key_triggers=["institution_category=PSTI"],
                    required_actions_summary=[
                        "Isolamento estrito de ambientes e chaves por participante cliente (VPC-SC + CMEK)",
                        "Auditoria independente de controles de segurança e credenciamento junto ao BCB",
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4893-2021",
                    citation_key="Resolução CMN nº 4.893/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.CONDITIONALLY_APPLICABLE,
                    rule_id="RULE-CYBER-PASSTHROUGH-CMN4893",
                    rationale=(
                        "Aplicável contratualmente por repasse (third-party outsourcing) quando o PSTI "
                        "atende instituições financeiras reguladas pelo CMN."
                    ),
                    key_triggers=["institution_category=PSTI", "third_party_passthrough=true"],
                    required_actions_summary=[
                        "Cumprir cláusulas contratuais do Art. 17 repassadas por clientes IF"
                    ],
                )
            )

        elif institution_category == InstitutionCategory.FINTECH_BAAS:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4893-2021",
                    citation_key="Resolução CMN nº 4.893/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.CONDITIONALLY_APPLICABLE,
                    rule_id="RULE-CYBER-BAAS-CMN4893",
                    rationale=(
                        "Fintechs/parceiros BaaS sem autorização direta recebem obrigações contratuais "
                        "repassadas pela instituição patrocinadora (IF sob CMN 4.893 ou IP sob BCB 85)."
                    ),
                    key_triggers=["institution_category=FINTECH_BAAS"],
                    required_actions_summary=[
                        "Atender requisitos técnicos e de auditoria do Art. 17 via contrato com a patrocinadora"
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-85-2021",
                    citation_key="Resolução BCB nº 85/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.CONDITIONALLY_APPLICABLE,
                    rule_id="RULE-CYBER-BAAS-BCB85",
                    rationale=(
                        "Aplicável por repasse contratual quando a instituição patrocinadora BaaS "
                        "for uma Instituição de Pagamento regulada pela Resolução BCB nº 85/2021."
                    ),
                    key_triggers=["institution_category=FINTECH_BAAS"],
                    required_actions_summary=[
                        "Garantir segregação lógica, trilhas de auditoria e plano de resposta alinhado à IP patrocinadora"
                    ],
                )
            )

        else:
            # UNSPECIFIED: dual-regime guidance per SPEC-04 ORCH-ROUTE-005.
            actions_cmn = _cross_border_actions("CMN 4.893/2021") if uses_cross_border_dr else []
            actions_bcb = _cross_border_actions("BCB 85/2021") if uses_cross_border_dr else []
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4893-2021",
                    citation_key="Resolução CMN nº 4.893/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.CONDITIONALLY_APPLICABLE,
                    rule_id="RULE-CYBER-DUAL-CMN4893",
                    rationale=(
                        "Aplicável caso a entidade seja Instituição Financeira (banco ou cooperativa "
                        "sob escopo do CMN), juntamente com a Resolução CMN nº 5.274/2025."
                    ),
                    key_triggers=["institution_category=UNSPECIFIED"],
                    required_actions_summary=actions_cmn,
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-85-2021",
                    citation_key="Resolução BCB nº 85/2021",
                    domain=RegulatoryDomain.CYBER_CLOUD,
                    verdict=ApplicabilityVerdict.CONDITIONALLY_APPLICABLE,
                    rule_id="RULE-CYBER-DUAL-BCB85",
                    rationale=(
                        "Aplicável caso a entidade seja IP, CTVM/DTVM/CC ou SPSAV, juntamente com "
                        "a Resolução BCB nº 538/2025."
                    ),
                    key_triggers=["institution_category=UNSPECIFIED"],
                    required_actions_summary=actions_bcb,
                )
            )

    # ------------------------------------------------------------------
    # 2. Pix & RSFN / PSTI
    # ------------------------------------------------------------------
    if RegulatoryDomain.PIX in target_domains:
        pix_active = (
            operates_pix or pix_role != "NONE" or institution_category == InstitutionCategory.PSTI
        )
        if pix_active:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-1-2020",
                    citation_key="Resolução BCB nº 1/2020",
                    domain=RegulatoryDomain.PIX,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-PIX-BCB1",
                    rationale=(
                        "Regulamento do Pix aplicável a participantes diretos, indiretos e PSTIs "
                        "conectados à RSFN/SPI/DICT, exigindo disponibilidade 24x7x365 e redundância (Art. 46)."
                    ),
                    key_triggers=[f"operates_pix={operates_pix}", f"pix_role={pix_role}"],
                    required_actions_summary=[
                        "Redundância física, lógica e de conectividade RSFN/SPI/DICT (Art. 46)",
                        "Conformidade com Manual de Redes, Manual de Segurança do SFN e fluxos MED",
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-403-2024",
                    citation_key="Resolução BCB nº 403/2024",
                    domain=RegulatoryDomain.PIX,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-PIX-DEVICE-BCB403",
                    rationale=(
                        "Estabelece tetos de R$ 200/transação e R$ 1.000/dia em dispositivos não "
                        "cadastrados e controles antifraude contínuos no Pix."
                    ),
                    key_triggers=["operates_pix=true"],
                    required_actions_summary=[
                        "Aplicar limites de R$ 200/tx e R$ 1.000/dia para dispositivos não cadastrados"
                    ],
                )
            )
            if pix_role in {"PSTI", "PARTICIPANTE_INDIRETO"} or institution_category in {
                InstitutionCategory.PSTI,
                InstitutionCategory.IP,
                InstitutionCategory.FINTECH_BAAS,
            }:
                verdict_496 = (
                    ApplicabilityVerdict.APPLICABLE
                    if institution_category == InstitutionCategory.PSTI or pix_role == "PSTI"
                    else ApplicabilityVerdict.CONDITIONALLY_APPLICABLE
                )
                items.append(
                    NormativeApplicabilityItem(
                        norm_id="RES-BCB-496-2025",
                        citation_key="Resolução BCB nº 496/2025",
                        domain=RegulatoryDomain.PIX,
                        verdict=verdict_496,
                        rule_id="RULE-PIX-CAP-BCB496",
                        rationale=(
                            "Impõe teto de R$ 15.000 por transação Pix para IPs não autorizadas e "
                            "participantes conectados via PSTI até conclusão de auditoria independente."
                        ),
                        key_triggers=[
                            f"pix_role={pix_role}",
                            f"institution_category={institution_category.value}",
                        ],
                        required_actions_summary=[
                            "Aplicar limite de R$ 15.000/tx até autorização/credenciamento e auditoria independente"
                        ],
                    )
                )
            if (institution_category == InstitutionCategory.PSTI or pix_role == "PSTI") and not any(
                i.norm_id == "RES-BCB-498-2025" for i in items
            ):
                items.append(
                    NormativeApplicabilityItem(
                        norm_id="RES-BCB-498-2025",
                        citation_key="Resolução BCB nº 498/2025",
                        domain=RegulatoryDomain.PIX,
                        verdict=ApplicabilityVerdict.APPLICABLE,
                        rule_id="RULE-PIX-PSTI-BCB498",
                        rationale=(
                            "Disciplina credenciamento, capital mínimo de R$ 15M, segregação de "
                            "clientes e segurança cibernética obrigatória para PSTIs na RSFN."
                        ),
                        key_triggers=[f"pix_role={pix_role}"],
                        required_actions_summary=[
                            "Segregação estrita por participante cliente e credenciamento BCB"
                        ],
                    )
                )
        else:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-1-2020",
                    citation_key="Resolução BCB nº 1/2020",
                    domain=RegulatoryDomain.PIX,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-PIX-NOT-PARTICIPANT",
                    rationale="Instituição não declarada como participante do arranjo Pix.",
                    key_triggers=["operates_pix=false", "pix_role=NONE"],
                    required_actions_summary=[],
                )
            )

    # ------------------------------------------------------------------
    # 3. Open Finance Brasil
    # ------------------------------------------------------------------
    if RegulatoryDomain.OPEN_FINANCE in target_domains:
        of_active = operates_open_finance or open_finance_role != "NONE"
        if of_active:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CONJ-1-2020",
                    citation_key="Resolução Conjunta nº 1/2020",
                    domain=RegulatoryDomain.OPEN_FINANCE,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-OF-CONJ1",
                    rationale=(
                        "Regula confiabilidade, disponibilidade, integridade, sigilo e gestão de "
                        "consentimento no Open Finance Brasil (Art. 40 e alterações)."
                    ),
                    key_triggers=[
                        f"operates_open_finance={operates_open_finance}",
                        f"open_finance_role={open_finance_role}",
                    ],
                    required_actions_summary=[
                        "Garantir disponibilidade, integridade e gestão granular de consentimento (Art. 40)"
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-32-2020",
                    citation_key="Resolução BCB nº 32/2020",
                    domain=RegulatoryDomain.OPEN_FINANCE,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-OF-BCB32",
                    rationale=(
                        "Torna obrigatórios os Manuais Técnicos e o Manual de Segurança do Open "
                        "Finance (FAPI, mTLS, certificados ICP-Brasil/Diretório e JWS)."
                    ),
                    key_triggers=[f"open_finance_role={open_finance_role}"],
                    required_actions_summary=[
                        "Implementar FAPI/mTLS com certificados ICP-Brasil e do Diretório em API Gateway"
                    ],
                )
            )
            verdict_21 = (
                ApplicabilityVerdict.APPLICABLE
                if open_finance_role == "INSTITUICAO_INTEGRADORA"
                else ApplicabilityVerdict.CONDITIONALLY_APPLICABLE
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CONJ-21-2026",
                    citation_key="Resolução Conjunta nº 21/2026",
                    domain=RegulatoryDomain.OPEN_FINANCE,
                    verdict=verdict_21,
                    rule_id="RULE-OF-CONJ21-INTEGRADORA",
                    rationale=(
                        "Disciplina a Instituição Integradora no Open Finance: parecer prévio de "
                        "auditor CVM para parceiros, consentimento por parceiro, kill-switch imediato "
                        "e vedação de substabelecimento."
                    ),
                    key_triggers=[f"open_finance_role={open_finance_role}"],
                    required_actions_summary=[
                        "Consentimento explícito por parceiro e vedação técnica de substabelecimento",
                        "Kill-switch de revogação imediata em incidentes e parecer prévio de auditor CVM",
                    ],
                )
            )
        else:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CONJ-1-2020",
                    citation_key="Resolução Conjunta nº 1/2020",
                    domain=RegulatoryDomain.OPEN_FINANCE,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OF-NOT-PARTICIPANT",
                    rationale="Instituição não declarada como participante do Open Finance.",
                    key_triggers=["operates_open_finance=false", "open_finance_role=NONE"],
                    required_actions_summary=[],
                )
            )

    # ------------------------------------------------------------------
    # 4. Operational Risk, Internal Controls & BCM (CMN 4.557 vs BCB 198 vs BCB 265)
    # ------------------------------------------------------------------
    if RegulatoryDomain.OPRISK_BCM in target_domains:
        if prudential_segment == PrudentialSegment.TIPO_2 or (
            institution_category == InstitutionCategory.IP
            and prudential_segment == PrudentialSegment.UNSPECIFIED
        ):
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-198-2022",
                    citation_key="Resolução BCB nº 198/2022",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-OPRISK-TIPO2-BCB198",
                    rationale=(
                        "Conglomerados Tipo 2 e IPs isoladas submetem-se à Resolução BCB nº 198/2022 "
                        "para gerenciamento proporcional de risco operacional, liquidez e continuidade."
                    ),
                    key_triggers=[
                        f"institution_category={institution_category.value}",
                        f"prudential_segment={prudential_segment.value}",
                    ],
                    required_actions_summary=[
                        "Controles proporcionais de risco operacional e testes periódicos de continuidade"
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4557-2017",
                    citation_key="Resolução CMN nº 4.557/2017",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-IF-CMN4557",
                    rationale=(
                        "Restrita a IFs e conglomerados dos segmentos S1-S5; IPs isoladas e "
                        "Conglomerados Tipo 2 seguem a Resolução BCB nº 198/2022."
                    ),
                    key_triggers=[f"prudential_segment={prudential_segment.value}"],
                    required_actions_summary=[],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-265-2022",
                    citation_key="Resolução BCB nº 265/2022",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-TIPO3-BCB265",
                    rationale="Aplicável exclusivamente a Conglomerados Prudenciais Tipo 3 (S2-S4).",
                    key_triggers=[f"prudential_segment={prudential_segment.value}"],
                    required_actions_summary=[],
                )
            )

        elif prudential_segment == PrudentialSegment.TIPO_3:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-265-2022",
                    citation_key="Resolução BCB nº 265/2022",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-OPRISK-TIPO3-BCB265",
                    rationale=(
                        "Conglomerados Prudenciais Tipo 3 submetem-se à Resolução BCB nº 265/2022 "
                        "para gerenciamento integrado de riscos, Gestão de Continuidade de Negócios (GCN) e testes."
                    ),
                    key_triggers=["prudential_segment=TIPO_3"],
                    required_actions_summary=[
                        "Manter política documentada de GCN, testes periódicos de DR e reporte ao comitê de riscos"
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-356-2023",
                    citation_key="Resolução BCB nº 356/2023",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-OPRISK-RWAOPAD-BCB356",
                    rationale=(
                        "Conglomerados Tipo 3 enquadrados em S2-S4 apuram RWAOPAD (Basileia III) "
                        "exigindo base histórica imutável de perdas operacionais de 10 anos."
                    ),
                    key_triggers=["prudential_segment=TIPO_3"],
                    required_actions_summary=[
                        "Manter base interna auditável de perdas operacionais com retenção de 10 anos"
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4557-2017",
                    citation_key="Resolução CMN nº 4.557/2017",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-IF-CMN4557",
                    rationale="Para Conglomerados Tipo 3 vigora a Resolução BCB nº 265/2022.",
                    key_triggers=["prudential_segment=TIPO_3"],
                    required_actions_summary=[],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-198-2022",
                    citation_key="Resolução BCB nº 198/2022",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-TIPO2-BCB198",
                    rationale="Restrita a Conglomerados Tipo 2 e IPs isoladas.",
                    key_triggers=["prudential_segment=TIPO_3"],
                    required_actions_summary=[],
                )
            )

        elif prudential_segment in {
            PrudentialSegment.S1,
            PrudentialSegment.S2,
            PrudentialSegment.S3,
            PrudentialSegment.S4,
            PrudentialSegment.S5,
        } or institution_category in {
            InstitutionCategory.IF_BANCO,
            InstitutionCategory.IF_COOPERATIVA,
        }:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4557-2017",
                    citation_key="Resolução CMN nº 4.557/2017",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-OPRISK-IF-CMN4557",
                    rationale=(
                        "Instituições financeiras e conglomerados nos segmentos S1 a S5 submetem-se "
                        "à Resolução CMN nº 4.557/2017 para gerenciamento integrado de riscos e GCN/PCN."
                    ),
                    key_triggers=[
                        f"institution_category={institution_category.value}",
                        f"prudential_segment={prudential_segment.value}",
                    ],
                    required_actions_summary=[
                        "Estrutura integrada de risco operacional (incluindo terceiros/nuvem e cibernético)",
                        "Planos de Continuidade de Negócios (PCN), BIA e testes periódicos de RPO/RTO",
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4968-2021",
                    citation_key="Resolução CMN nº 4.968/2021",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-CTRL-IF-CMN4968",
                    rationale=(
                        "Exige sistema de controles internos efetivo (segregação de funções, trilhas "
                        "de auditoria e integridade de sistemas), substituindo a revogada CMN 2.554/1998."
                    ),
                    key_triggers=[f"institution_category={institution_category.value}"],
                    required_actions_summary=[
                        "Segregação de funções em IAM, trilhas de auditoria contínuas e controle de drift"
                    ],
                )
            )
            verdict_356 = (
                ApplicabilityVerdict.CONDITIONALLY_APPLICABLE
                if prudential_segment == PrudentialSegment.S5
                else ApplicabilityVerdict.APPLICABLE
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-356-2023",
                    citation_key="Resolução BCB nº 356/2023",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=verdict_356,
                    rule_id="RULE-OPRISK-RWAOPAD-BCB356",
                    rationale=(
                        "Apuração RWAOPAD Basileia III exigindo base imutável de perdas operacionais "
                        "de 10 anos e divulgação de Pilar 3 (ORA, OR1-OR3)."
                    ),
                    key_triggers=[f"prudential_segment={prudential_segment.value}"],
                    required_actions_summary=[
                        "Base de dados histórica de perdas operacionais com retenção imutável de 10 anos"
                    ],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-198-2022",
                    citation_key="Resolução BCB nº 198/2022",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-TIPO2-BCB198",
                    rationale="Aplicável apenas a IPs isoladas e Conglomerados Tipo 2.",
                    key_triggers=[f"prudential_segment={prudential_segment.value}"],
                    required_actions_summary=[],
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-BCB-265-2022",
                    citation_key="Resolução BCB nº 265/2022",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-TIPO3-BCB265",
                    rationale="Aplicável apenas a Conglomerados Prudenciais Tipo 3.",
                    key_triggers=[f"prudential_segment={prudential_segment.value}"],
                    required_actions_summary=[],
                )
            )

        elif institution_category == InstitutionCategory.CTVM_DTVM_CC:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-CMN-4557-2017",
                    citation_key="Resolução CMN nº 4.557/2017",
                    domain=RegulatoryDomain.OPRISK_BCM,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-OPRISK-CTVM-EXCLUSION-CMN5194",
                    rationale=(
                        "CTVMs, DTVMs e corretoras de câmbio foram excluídas do escopo da "
                        "Resolução CMN nº 4.557/2017 a partir de 01/01/2025 (Resolução CMN nº 5.194/2024)."
                    ),
                    key_triggers=["institution_category=CTVM_DTVM_CC"],
                    required_actions_summary=[],
                )
            )

    # ------------------------------------------------------------------
    # 5. LGPD & ANPD Incident Reporting Overlap
    # ------------------------------------------------------------------
    if RegulatoryDomain.LGPD_OVERLAP in target_domains:
        if handles_personal_data:
            lgpd_triggers = ["handles_personal_data=true"]
            lgpd_actions = [
                "Medidas técnicas e administrativas de segurança e proteção contra acessos não autorizados (Art. 46)",
                "Garantir direitos do titular: acesso, portabilidade, revogação de consentimento e eliminação (Art. 18)",
            ]
            if uses_cross_border_dr:
                lgpd_triggers.append("uses_cross_border_dr=true")
                lgpd_actions.append(
                    "Cumprir requisitos de transferência internacional de dados pessoais (Arts. 33-36)"
                )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="LEI-13709-2018",
                    citation_key="Lei nº 13.709/2018 (LGPD)",
                    domain=RegulatoryDomain.LGPD_OVERLAP,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-LGPD-13709",
                    rationale=(
                        "Aplicável a todo controlador ou operador que trate dados pessoais no Brasil, "
                        "em sobreposição às regras setoriais de segurança e nuvem do BCB."
                    ),
                    key_triggers=lgpd_triggers,
                    required_actions_summary=lgpd_actions,
                )
            )
            items.append(
                NormativeApplicabilityItem(
                    norm_id="RES-ANPD-15-2024",
                    citation_key="Resolução CD/ANPD nº 15/2024",
                    domain=RegulatoryDomain.LGPD_OVERLAP,
                    verdict=ApplicabilityVerdict.APPLICABLE,
                    rule_id="RULE-ANPD-15-RCIS",
                    rationale=(
                        "Regulamento de Comunicação de Incidente de Segurança (RCIS): prazo de "
                        "3 dias úteis à ANPD para incidentes relevantes e guarda do registro interno por 5 anos."
                    ),
                    key_triggers=["handles_personal_data=true"],
                    required_actions_summary=[
                        "Notificação à ANPD e aos titulares em até 3 dias úteis (alinhada ao reporte BCB)",
                        "Registro interno auditável de incidentes mantido por no mínimo 5 anos",
                    ],
                )
            )
        else:
            items.append(
                NormativeApplicabilityItem(
                    norm_id="LEI-13709-2018",
                    citation_key="Lei nº 13.709/2018 (LGPD)",
                    domain=RegulatoryDomain.LGPD_OVERLAP,
                    verdict=ApplicabilityVerdict.NOT_APPLICABLE,
                    rule_id="RULE-LGPD-NO-PERSONAL-DATA",
                    rationale="Workload declarado sem tratamento de dados pessoais.",
                    key_triggers=["handles_personal_data=false"],
                    required_actions_summary=[],
                )
            )

    return ApplicabilityEvaluationResult(
        rules_version=RULES_VERSION,
        institution_category=institution_category,
        prudential_segment=prudential_segment,
        profile_assumptions=assumptions[:12],
        evaluations=items[:30],
    )
