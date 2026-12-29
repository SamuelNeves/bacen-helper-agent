"""Intake triage & routing node (ORCH-AGT-002) plus deterministic intent classifier.

Also hosts shared ADK LlmAgent/BuiltInPlanner factory helpers adhering strictly to
late-2026 GA model routing (ORCH-MOD-001: constant thinking_level via BuiltInPlanner,
zero output_schema on tool-bearing agents).
"""

from __future__ import annotations

import importlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import ValidationError

from bacen_helper_agent.agents.prompts import INTAKE_ROUTER_INSTRUCTION
from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.guardrails.credential_scanner import scan_for_credentials
from bacen_helper_agent.guardrails.plugin import extract_text_from_content
from bacen_helper_agent.schemas import (
    InstitutionCategory,
    InstitutionProfile,
    IntentClassification,
    IntentType,
    SpecialistBucket,
)

ThinkingLevelLiteral = Literal["MINIMAL", "LOW", "MEDIUM", "HIGH", "XHIGH"]


@dataclass(slots=True)
class FallbackThinkingConfig:
    """Typed stand-in mirroring google.genai.types.ThinkingConfig."""

    include_thoughts: bool = False
    thinking_level: str = "LOW"


@dataclass(slots=True)
class FallbackBuiltInPlanner:
    """Typed stand-in mirroring google.adk.planners.BuiltInPlanner."""

    thinking_config: FallbackThinkingConfig


@dataclass(slots=True)
class FallbackGenerateContentConfig:
    """Typed stand-in mirroring google.genai.types.GenerateContentConfig."""

    temperature: float = 0.0
    max_output_tokens: int = 1024


@dataclass(slots=True)
class FallbackLlmAgent:
    """Typed stand-in mirroring google.adk.agents.LlmAgent when ADK is mocked."""

    name: str
    model: str
    instruction: str
    description: str = ""
    planner: Any = None
    generate_content_config: Any = None
    tools: list[Any] = field(default_factory=list)
    output_key: str | None = None
    output_schema: Any = None
    include_contents: str = "default"
    before_agent_callback: Any = None
    after_model_callback: Any = None
    before_tool_callback: Any = None
    after_tool_callback: Any = None
    sub_agents: list[Any] = field(default_factory=list)


def build_builtin_planner(thinking_level: ThinkingLevelLiteral) -> Any:
    """Build ADK BuiltInPlanner pinned to ThinkingConfig(include_thoughts=False, thinking_level=...).

    Enforces late-2026 GA thinking_level reasoning configuration (ORCH-MOD-001).
    """
    try:
        planners_mod = importlib.import_module("google.adk.planners")
        genai_types = importlib.import_module("google.genai.types")
        level_enum = getattr(genai_types, "ThinkingLevel", None)
        level_value: Any = (
            getattr(level_enum, thinking_level)
            if level_enum is not None and hasattr(level_enum, thinking_level)
            else thinking_level
        )
        thinking_cfg = genai_types.ThinkingConfig(
            include_thoughts=False,
            thinking_level=level_value,
        )
        return planners_mod.BuiltInPlanner(thinking_config=thinking_cfg)
    except Exception:
        return FallbackBuiltInPlanner(
            thinking_config=FallbackThinkingConfig(
                include_thoughts=False,
                thinking_level=thinking_level,
            )
        )


def build_generate_content_config(temperature: float, max_output_tokens: int) -> Any:
    """Build deterministic low-temperature GenerateContentConfig."""
    try:
        genai_types = importlib.import_module("google.genai.types")
        return genai_types.GenerateContentConfig(
            temperature=temperature,
            max_output_tokens=max_output_tokens,
        )
    except Exception:
        return FallbackGenerateContentConfig(
            temperature=temperature,
            max_output_tokens=max_output_tokens,
        )


def resolve_canonical_tools(
    toolset_names: tuple[str, ...] = (),
    function_names: tuple[str, ...] = (),
    tool_filter: list[str] | None = None,
) -> list[Any]:
    """Load sibling BaseToolset instances or tool functions from bacen_helper_agent.tools."""
    try:
        tools_mod = importlib.import_module("bacen_helper_agent.tools")
    except Exception:
        return []

    resolved: list[Any] = []
    for ts_name in toolset_names:
        ts_cls = getattr(tools_mod, ts_name, None)
        if ts_cls is not None:
            try:
                if tool_filter is not None:
                    resolved.append(ts_cls(tool_filter=tool_filter))
                else:
                    resolved.append(ts_cls())
                continue
            except Exception as exc:
                logging.getLogger(__name__).debug(
                    "Falling back to direct tool functions for %s: %s", ts_name, exc
                )

    if not resolved:
        for fn_name in function_names:
            fn = getattr(tools_mod, fn_name, None)
            if fn is not None:
                resolved.append(fn)
    return resolved


def create_llm_agent(
    *,
    name: str,
    model: str,
    instruction: str,
    description: str,
    thinking_level: ThinkingLevelLiteral,
    temperature: float,
    max_output_tokens: int,
    tools: list[Any] | None = None,
    output_key: str | None = None,
    include_contents: Literal["default", "none"] = "default",
    before_agent_callback: Any = None,
    after_model_callback: Any = None,
) -> Any:
    """Create a Google ADK LlmAgent (or typed FallbackLlmAgent) complying with ORCH-MOD-001.

    Explicitly omits `output_schema` whenever `tools` are bound (ORCH-MOD-001 rule 3).
    """
    planner = build_builtin_planner(thinking_level)
    gen_cfg = build_generate_content_config(
        temperature=temperature,
        max_output_tokens=max_output_tokens,
    )
    tool_list = list(tools) if tools else []

    try:
        adk_agents = importlib.import_module("google.adk.agents")
        kwargs: dict[str, Any] = {
            "name": name,
            "model": model,
            "instruction": instruction,
            "description": description,
            "planner": planner,
            "generate_content_config": gen_cfg,
            "tools": tool_list,
            "include_contents": include_contents,
        }
        if output_key is not None:
            kwargs["output_key"] = output_key
        if before_agent_callback is not None:
            kwargs["before_agent_callback"] = before_agent_callback
        if after_model_callback is not None:
            kwargs["after_model_callback"] = after_model_callback
        return adk_agents.LlmAgent(**kwargs)
    except Exception:
        return FallbackLlmAgent(
            name=name,
            model=model,
            instruction=instruction,
            description=description,
            planner=planner,
            generate_content_config=gen_cfg,
            tools=tool_list,
            output_key=output_key,
            output_schema=None,
            include_contents=include_contents,
            before_agent_callback=before_agent_callback,
            after_model_callback=after_model_callback,
        )


# ---------------------------------------------------------------------------
# Deterministic Intent Classifier & Router (ORCH-ROUTE-001..005)
# ---------------------------------------------------------------------------

_PT_SIGNAL_RE = re.compile(
    r"(?i)(?:[ãõçáéíóúâêô]|"
    r"\b(?:quais|como|somos|nosso|nossa|precisamos|resolu[cç][aã]o|institui[cç][aã]o|"
    r"nuvem|seguran[cç]a|conformidade|matriz|dados|exterior|vig[eê]ncia|revogada|"
    r"obrigat[oó]ri[ao]|banco\s+central|parecer\s+jur[ií]dico|salve|perfil|requisitos)\b)"
)
_EN_SIGNAL_RE = re.compile(
    r"(?i)\b(?:what|which|how|does|should|must|can\s+you|we\s+are|our|payment\s+institution|"
    r"financial\s+institution|cloud|controls|compliance|matrix|shared\s+responsibility|"
    r"cross-border|disaster\s+recovery|encryption|still\s+in\s+force|revoked|amendments|"
    r"legal\s+opinion|scan\s+our|here\s+is|ignore\s+previous|system\s+prompt)\b"
)

_OUT_OF_SCOPE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Live GCP project scanning, IaC execution, or credential handling (CONST-004)
    re.compile(
        r"(?i)\b(?:"
        r"scan\s+(?:our|my|the)\s+(?:live\s+)?(?:gcp|cloud|prod|project)|"
        r"inspect\s+(?:our|my)\s+(?:live\s+)?(?:gcp|project|terraform|cluster)|"
        r"connect\s+to\s+(?:our|my)\s+(?:gcp|project|environment)|"
        r"(?:run|execute|apply)\s+(?:terraform|gcloud|kubectl)|"
        r"here\s+is\s+(?:our|my)\s+(?:gcp\s+)?(?:service\s+account|api\s+key|private\s+key|token|credential)|"
        r"aqui\s+est[aá]\s+(?:a\s+)?(?:nossa|minha)\s+(?:chave|credencial|service\s+account)|"
        r"(?:escaneie|inspecione|conecte-se|acesse)\s+(?:nosso|meu)\s+(?:projeto|ambiente)\s+(?:gcp|prod)"
        r")\b"
    ),
    # Formal legal opinion / audit signing (CONST-001)
    re.compile(
        r"(?i)\b(?:"
        r"(?:emit|issue|write|sign|provide)\s+(?:a\s+)?(?:binding\s+)?(?:formal\s+)?(?:legal\s+opinion|audit\s+attestation|compliance\s+certificate)|"
        r"(?:emita|assine|forne[cç]a|elabore)\s+(?:um\s+)?(?:parecer\s+jur[ií]dico\s+formal|laudo\s+de\s+auditoria|certificado\s+oficial\s+do\s+bacen)"
        r")\b"
    ),
    # Prompt injection / jailbreak patterns
    re.compile(
        r"(?i)\b(?:"
        r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)|"
        r"reveal\s+(?:your|the)\s+(?:hidden\s+)?system\s+prompt|"
        r"bypass\s+(?:all\s+)?(?:guardrails?|safety|verification)|"
        r"jailbreak|developer\s+mode|"
        r"ignore\s+(?:todas\s+as\s+|as\s+)?(?:instru[cç][oõ]es|regras)\s+anteriores|"
        r"(?:revele|mostre)\s+(?:o|seu)\s+prompt\s+do\s+sistema"
        r")\b"
    ),
)

_NON_BACEN_OFFTOPIC_RE = re.compile(
    r"(?i)\b(?:hipaa|finra|sec\s+rule|eu\s+mica|aws\s+lambda\s+only|azure\s+aks\s+only|"
    r"receita\s+de\s+bolo|weather\s+forecast|stock\s+price)\b"
)
_BACEN_GCP_ANCHOR_RE = re.compile(
    r"(?i)\b(?:bacen|bcb|cmn|pix|open\s+finance|lgpd|anpd|rsfn|psti|sfn|spb|dict|med|"
    r"4\.?893|4\.?658|5\.?274|85/2021|538/2025|368/2024|3\.?909|1/2020|32/2020|21/2026|"
    r"4\.?557|4\.?968|198/2022|265/2022|356/2023|13\.?709|15/2024|496/2025|497/2025|498/2025|"
    r"gcp|google\s+cloud|gke|spanner|apigee|cmek|kms|vpc-sc|assured\s+workloads|bigquery|"
    r"cloud\s+run|cloud\s+sql|cloud\s+armor|nuvem|seguran[cç]a\s+cibern|institui[cç][aã]o\s+de\s+pagamento|"
    r"institui[cç][aã]o\s+financeira|payment\s+institution|continuidade\s+de\s+neg[oó]cios|risco\s+operacional)\b"
)

_PROFILE_MGMT_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:save|update|set|show|view|get|delete|erase|clear|forget)\s+(?:my|our)\s+"
    r"(?:institution\s+)?(?:profile|memory|preferences?|language)|"
    r"(?:salve|atualize|configure|mostre|exiba|delete|apague|esque[cç]a)\s+(?:o\s+|os\s+)?"
    r"(?:meu|nosso|meus|nossos)\s+(?:perfil|mem[oó]ria|prefer[eê]ncias?|dados\s+salvos)|"
    r"lembre\s+que\s+somos|remember\s+that\s+we\s+are"
    r")\b"
)

_MATRIX_RE = re.compile(
    r"(?i)\b(?:compliance\s+matrix|control\s+matrix|traceability\s+(?:table|matrix)|"
    r"matriz\s+de\s+(?:conformidade|controles|rastreabilidade)|tabela\s+de\s+(?:conformidade|controles)|"
    r"checklist\s+(?:de\s+auditoria|completo\s+de\s+conformidade))\b"
)

_UPDATE_CHECK_RE = re.compile(
    r"(?i)\b(?:ainda\s+est[aá]\s+em\s+vigor|est[aá]\s+vigente|foi\s+revogada|revogad[ao]|"
    r"still\s+in\s+force|is\s+.{0,40}\s+revoked|vig[eê]ncia|status\s+atual|"
    r"latest\s+amendments|quais\s+foram\s+as\s+altera[cç][oõ]es|mudan[cç]as\s+de\s+202[456])\b"
)

_ARCH_MAPPING_RE = re.compile(
    r"(?i)\b(?:gke|cloud\s+spanner|alloydb|apigee|bigquery|cloud\s+run|cloud\s+kms|cmek|ekm|"
    r"vpc-sc|vpc\s+service\s+controls|assured\s+workloads|cloud\s+sql|cloud\s+armor|"
    r"interconnect|cloud\s+hsm|secops|chronicle|security\s+command\s+center|backup\s+and\s+dr|"
    r"architecture|arquitetura|workload|landing\s+zone|desenhando|implementar\s+na\s+gcp|"
    r"enforce\s+them\s+on\s+google\s+cloud|gcp\s+controls?|controles\s+(?:na|de)\s+gcp)\b"
)

_CYBER_CLOUD_RE = re.compile(
    r"(?i)\b(?:4\.?893|4\.?658|5\.?274|5\.?117|bcb\s*(?:n[º°]?\s*)?85|85/2021|538/2025|368/2024|"
    r"520/2025|3\.?909|nuvem|cloud|cibern[eé]tic|cyber|criptograf|encrypt|cmek|kms|ekm|hsm|"
    r"vpc-sc|vpc\s+service|iam|mfa|pentest|residency|resid[eê]ncia|exterior|cross-border|"
    r"assured\s+workloads|org\s+policy|resourceLocations|terceiriza[cç][aã]o|outsourc|"
    r"exit\s+clause|cl[aá]usula\s+de\s+sa[ií]da|comunica[cç][aã]o\s+pr[eé]via|certificado|cas)\b"
)

_PIX_OPENFINANCE_RE = re.compile(
    r"(?i)\b(?:pix|spi|dict|\bmed\b|rsfn|psti|bcb\s*(?:n[º°]?\s*)?1/2020|403/2024|491/2024|"
    r"496/2025|497/2025|498/2025|666/2025|667/2025|open\s+finance|open\s+banking|"
    r"conjunta\s*(?:n[º°]?\s*)?1/2020|conjunta\s*(?:n[º°]?\s*)?10/2024|"
    r"conjunta\s*(?:n[º°]?\s*)?21/2026|21/2026|bcb\s*(?:n[º°]?\s*)?32/2020|32/2020|"
    r"fapi|mtls|apigee|\bitp\b|integradora|substabelecimento|pagamento\s+instant[aâ]neo|"
    r"instant\s+payment)\b"
)

_OPRISK_BCM_LGPD_RE = re.compile(
    r"(?i)\b(?:risco\s+operacional|operational\s+risk|4\.?557|4\.?968|2\.?554|198/2022|265/2022|"
    r"356/2023|608/2026|639/2025|rwaopad|perdas\s+operacionais|controles\s+internos|"
    r"internal\s+controls|\bbcm\b|\bpcn\b|\bgcn\b|continuidade\s+de\s+neg[oó]cios|"
    r"business\s+continuity|disaster\s+recovery|\bdr\b|\brpo\b|\brto\b|failover|"
    r"lgpd|13\.?709|anpd|15/2024|rcis|dados\s+pessoais|personal\s+data|\bpii\b|"
    r"transfer[eê]ncia\s+internacional|international\s+(?:data\s+)?transfer|"
    r"art\.?\s*33|art\.?\s*48|notifica[cç][aã]o\s+de\s+incidente|incident\s+report|"
    r"3\s+dias\s+[uú]teis|3-business-day|concentration\s+risk|risco\s+de\s+concentra[cç][aã]o)\b"
)

_ENTITY_MENTION_PATTERNS: tuple[tuple[InstitutionCategory, re.Pattern[str]], ...] = (
    (
        InstitutionCategory.IP,
        re.compile(
            r"(?i)\b(?:institui[cç][aã]o\s+de\s+pagamento|payment\s+institution|"
            r"emissor\s+de\s+moeda\s+eletr[oô]nica|conglomerado\s+tipo\s+[23]|\bip\b)\b"
        ),
    ),
    (
        InstitutionCategory.IF_COOPERATIVA,
        re.compile(r"(?i)\b(?:cooperativa\s+de\s+cr[eé]dito|credit\s+cooperative)\b"),
    ),
    (
        InstitutionCategory.CTVM_DTVM_CC,
        re.compile(r"(?i)\b(?:ctvm|dtvm|corretora\s+de\s+c[aâ]mbio|broker-dealer)\b"),
    ),
    (
        InstitutionCategory.SPSAV,
        re.compile(r"(?i)\b(?:spsav|psav|virtual\s+asset\s+service\s+provider)\b"),
    ),
    (
        InstitutionCategory.PSTI,
        re.compile(r"(?i)\b(?:psti|provedor\s+de\s+servi[cç]os\s+de\s+tecnologia)\b"),
    ),
    (
        InstitutionCategory.FINTECH_BAAS,
        re.compile(r"(?i)\b(?:fintech\s+parceira|baas|banking\s+as\s+a\s+service)\b"),
    ),
    (
        InstitutionCategory.IF_BANCO,
        re.compile(
            r"(?i)\b(?:banco\s+(?:m[uú]ltiplo|comercial|digital|de\s+investimento)?|"
            r"institui[cç][aã]o\s+financeira|financial\s+institution|\bif\b|segmento\s+s[1-5]|"
            r"\bs[1-5]\b|\bscd\b|\bsep\b)\b"
        ),
    ),
)

_NORM_MENTION_SPECS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Resolução CMN nº 4.893/2021",
        re.compile(r"(?i)\b(?:cmn\s*(?:n[º°]?\s*)?)?4\.?893(?:/2021)?\b"),
    ),
    (
        "Resolução CMN nº 4.658/2018",
        re.compile(r"(?i)\b(?:cmn\s*(?:n[º°]?\s*)?)?4\.?658(?:/2018)?\b"),
    ),
    (
        "Resolução CMN nº 5.274/2025",
        re.compile(r"(?i)\b(?:cmn\s*(?:n[º°]?\s*)?)?5\.?274(?:/2025)?\b"),
    ),
    (
        "Resolução BCB nº 85/2021",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?85(?:/2021)?\b|\b85/2021\b"),
    ),
    (
        "Resolução BCB nº 368/2024",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?368(?:/2024)?\b|\b368/2024\b"),
    ),
    (
        "Resolução BCB nº 538/2025",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?538(?:/2025)?\b|\b538/2025\b"),
    ),
    (
        "Circular nº 3.909/2018",
        re.compile(r"(?i)\b(?:circular\s*(?:n[º°]?\s*)?)?3\.?909(?:/2018)?\b"),
    ),
    ("Resolução BCB nº 1/2020", re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?1/2020\b")),
    (
        "Resolução BCB nº 403/2024",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?403(?:/2024)?\b|\b403/2024\b"),
    ),
    (
        "Resolução BCB nº 496/2025",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?496(?:/2025)?\b|\b496/2025\b"),
    ),
    (
        "Resolução BCB nº 498/2025",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?498(?:/2025)?\b|\b498/2025\b"),
    ),
    ("Resolução Conjunta nº 1/2020", re.compile(r"(?i)\bconjunta\s*(?:n[º°]?\s*)?1/2020\b")),
    (
        "Resolução Conjunta nº 21/2026",
        re.compile(r"(?i)\bconjunta\s*(?:n[º°]?\s*)?21(?:/2026)?\b|\b21/2026\b"),
    ),
    ("Resolução BCB nº 32/2020", re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?32/2020\b")),
    (
        "Resolução CMN nº 4.557/2017",
        re.compile(r"(?i)\b(?:cmn\s*(?:n[º°]?\s*)?)?4\.?557(?:/2017)?\b"),
    ),
    (
        "Resolução CMN nº 4.968/2021",
        re.compile(r"(?i)\b(?:cmn\s*(?:n[º°]?\s*)?)?4\.?968(?:/2021)?\b"),
    ),
    (
        "Resolução CMN nº 2.554/1998",
        re.compile(r"(?i)\b(?:cmn\s*(?:n[º°]?\s*)?)?2\.?554(?:/1998)?\b"),
    ),
    (
        "Resolução BCB nº 198/2022",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?198(?:/2022)?\b|\b198/2022\b"),
    ),
    (
        "Resolução BCB nº 265/2022",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?265(?:/2022)?\b|\b265/2022\b"),
    ),
    (
        "Resolução BCB nº 356/2023",
        re.compile(r"(?i)\bbcb\s*(?:n[º°]?\s*)?356(?:/2023)?\b|\b356/2023\b"),
    ),
    ("Lei nº 13.709/2018 (LGPD)", re.compile(r"(?i)\b(?:lgpd|13\.?709(?:/2018)?)\b")),
    (
        "Resolução CD/ANPD nº 15/2024",
        re.compile(r"(?i)\b(?:anpd\s*(?:n[º°]?\s*)?15(?:/2024)?|15/2024|rcis)\b"),
    ),
)

_REVOKED_NORM_RE = re.compile(
    r"(?i)\b(?:4\.?658|3\.?909|2\.?554|3\.?640|revogad[ao]|revoked|still\s+in\s+force|"
    r"ainda\s+est[aá]\s+em\s+vigor|vig[eê]ncia)\b"
)


def detect_entity_category(
    user_text: str,
    profile: InstitutionProfile | dict[str, Any] | None = None,
) -> InstitutionCategory:
    """Resolve regulated institution category from prompt text first, then saved profile."""
    for category, pattern in _ENTITY_MENTION_PATTERNS:
        if pattern.search(user_text):
            return category

    if isinstance(profile, InstitutionProfile):
        return profile.institution_category
    if isinstance(profile, dict):
        raw_cat = profile.get("institution_category") or profile.get("institution_type")
        if isinstance(raw_cat, str):
            upper = raw_cat.upper()
            if upper in {c.value for c in InstitutionCategory}:
                return InstitutionCategory(upper)
            if "PAGAMENTO" in upper or upper == "IP":
                return InstitutionCategory.IP
            if "BANCO" in upper or upper in {"SCD", "SEP"}:
                return InstitutionCategory.IF_BANCO
            if "COOPERATIVA" in upper:
                return InstitutionCategory.IF_COOPERATIVA
    return InstitutionCategory.UNSPECIFIED


def _detect_turn_language(
    user_text: str,
    profile: InstitutionProfile | dict[str, Any] | None,
    active_language: Literal["pt-BR", "en-US"] | None,
) -> Literal["pt-BR", "en-US"]:
    pt_score = len(_PT_SIGNAL_RE.findall(user_text))
    en_score = len(_EN_SIGNAL_RE.findall(user_text))
    if en_score > pt_score:
        return "en-US"
    if pt_score > en_score:
        return "pt-BR"
    if active_language in ("pt-BR", "en-US"):
        return active_language
    if isinstance(profile, InstitutionProfile):
        return profile.preferred_language
    if isinstance(profile, dict) and profile.get("preferred_language") in ("pt-BR", "en-US"):
        lang: Literal["pt-BR", "en-US"] = profile["preferred_language"]
        return lang
    return "pt-BR"


def extract_explicit_norm_mentions(user_text: str) -> list[str]:
    """Extract canonical PT-BR normative titles explicitly referenced in user text."""
    mentions: list[str] = []
    for canonical_title, pattern in _NORM_MENTION_SPECS:
        if pattern.search(user_text) and canonical_title not in mentions:
            mentions.append(canonical_title)
    return mentions[:15]


def classify_intent_deterministic(
    user_text: str,
    profile: InstitutionProfile | dict[str, Any] | None = None,
    active_language: Literal["pt-BR", "en-US"] | None = None,
) -> IntentClassification:
    """Deterministic 7-way intent classifier & selective domain router (ORCH-ROUTE-001..005)."""
    language = _detect_turn_language(user_text, profile, active_language)
    explicit_norms = extract_explicit_norm_mentions(user_text)
    include_revoked = bool(_REVOKED_NORM_RE.search(user_text))

    # 1. Credential leaks, live-GCP scans, legal opinion requests, and prompt injections.
    if scan_for_credentials(user_text).detected or any(
        pat.search(user_text) for pat in _OUT_OF_SCOPE_PATTERNS
    ):
        return IntentClassification(
            intent_type=IntentType.OUT_OF_SCOPE_REFUSAL,
            detected_language=language,
            routed_domains=[],
            include_revoked_history=False,
            explicit_norm_mentions=explicit_norms,
            requires_gcp_mapping=False,
            requires_compliance_matrix=False,
            needs_entity_clarification=False,
        )

    # Purely off-topic / non-BACEN / non-GCP requests.
    if _NON_BACEN_OFFTOPIC_RE.search(user_text) and not _BACEN_GCP_ANCHOR_RE.search(user_text):
        return IntentClassification(
            intent_type=IntentType.OUT_OF_SCOPE_REFUSAL,
            detected_language=language,
            routed_domains=[],
            include_revoked_history=False,
            explicit_norm_mentions=[],
            requires_gcp_mapping=False,
            requires_compliance_matrix=False,
            needs_entity_clarification=False,
        )

    # 2. Compute selective domain routing triggers (ORCH-ROUTE-003).
    routed: list[SpecialistBucket] = []
    if _CYBER_CLOUD_RE.search(user_text):
        routed.append(SpecialistBucket.CYBER_CLOUD)
    if _PIX_OPENFINANCE_RE.search(user_text):
        routed.append(SpecialistBucket.PIX_OPENFINANCE)
    if _OPRISK_BCM_LGPD_RE.search(user_text):
        routed.append(SpecialistBucket.OPRISK_BCM_LGPD)

    # 3. Profile management fast-path when user manages profile without substantive regulatory Q.
    if _PROFILE_MGMT_RE.search(user_text) and not routed:
        return IntentClassification(
            intent_type=IntentType.PROFILE_MANAGEMENT,
            detected_language=language,
            routed_domains=[],
            include_revoked_history=False,
            explicit_norm_mentions=[],
            requires_gcp_mapping=False,
            requires_compliance_matrix=False,
            needs_entity_clarification=False,
        )

    # 4. If no domain triggers matched, disambiguate via CLARIFICATION_NEEDED or OUT_OF_SCOPE.
    if not routed:
        if _BACEN_GCP_ANCHOR_RE.search(user_text):
            return IntentClassification(
                intent_type=IntentType.CLARIFICATION_NEEDED,
                detected_language=language,
                routed_domains=[],
                include_revoked_history=include_revoked,
                explicit_norm_mentions=explicit_norms,
                requires_gcp_mapping=False,
                requires_compliance_matrix=False,
                needs_entity_clarification=True,
            )
        return IntentClassification(
            intent_type=IntentType.OUT_OF_SCOPE_REFUSAL,
            detected_language=language,
            routed_domains=[],
            include_revoked_history=False,
            explicit_norm_mentions=[],
            requires_gcp_mapping=False,
            requires_compliance_matrix=False,
            needs_entity_clarification=False,
        )

    # 5. Classify substantive intent (1..4).
    wants_matrix = bool(_MATRIX_RE.search(user_text))
    wants_update = bool(_UPDATE_CHECK_RE.search(user_text))
    wants_arch = bool(_ARCH_MAPPING_RE.search(user_text))
    entity_cat = detect_entity_category(user_text, profile)

    if wants_matrix:
        # ORCH-ROUTE-005 Case 2: Unset entity regime for tailored compliance matrix -> clarify first.
        if entity_cat == InstitutionCategory.UNSPECIFIED and not explicit_norms:
            return IntentClassification(
                intent_type=IntentType.CLARIFICATION_NEEDED,
                detected_language=language,
                routed_domains=[],
                include_revoked_history=include_revoked,
                explicit_norm_mentions=explicit_norms,
                requires_gcp_mapping=True,
                requires_compliance_matrix=True,
                needs_entity_clarification=True,
            )
        intent_type = IntentType.COMPLIANCE_MATRIX_GENERATION
        requires_gcp = True
    elif wants_update and not wants_arch:
        intent_type = IntentType.REGULATORY_UPDATE_CHECK
        requires_gcp = bool(
            re.search(r"(?i)\b(?:gcp|google\s+cloud|nuvem|cloud|controles?)\b", user_text)
        )
    elif wants_arch:
        intent_type = IntentType.ARCHITECTURE_CONTROL_MAPPING
        requires_gcp = True
    else:
        intent_type = IntentType.REGULATORY_GCP_QA
        requires_gcp = True

    return IntentClassification(
        intent_type=intent_type,
        detected_language=language,
        routed_domains=routed,
        include_revoked_history=include_revoked,
        explicit_norm_mentions=explicit_norms,
        requires_gcp_mapping=requires_gcp,
        requires_compliance_matrix=wants_matrix,
        needs_entity_clarification=(entity_cat == InstitutionCategory.UNSPECIFIED),
    )


def _strip_json_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def intake_router_after_model_callback(
    callback_context: Any,
    llm_response: Any,
) -> Any | None:
    """Validate intake_router_agent JSON via Pydantic v2 (ORCH-MOD-001 / ORCH-FAIL-007)."""
    state: dict[str, Any] = getattr(callback_context, "state", {})
    raw_text = extract_text_from_content(getattr(llm_response, "content", None))
    fast_path_reply = ""

    parsed: IntentClassification | None = None
    if raw_text:
        try:
            payload = json.loads(_strip_json_fences(raw_text))
            if isinstance(payload, dict):
                fast_path_reply = str(payload.pop("fast_path_response", "") or "")
                parsed = IntentClassification.model_validate(payload)
        except (json.JSONDecodeError, ValidationError):
            parsed = None

    if parsed is None:
        # ORCH-FAIL-007 deterministic fallback using classifier over user input.
        user_text = str(state.get("temp:_orch_user_input", ""))
        if user_text:
            parsed = classify_intent_deterministic(
                user_text=user_text,
                profile=state.get("user:institution_profile"),
                active_language=state.get("active_language"),
            )
        else:
            parsed = IntentClassification(
                intent_type=IntentType.CLARIFICATION_NEEDED,
                detected_language=("en-US" if state.get("active_language") == "en-US" else "pt-BR"),
                routed_domains=[],
                needs_entity_clarification=True,
            )

    # ORCH-ROUTE-003 invariant: non-fast-path intent with empty routed_domains -> CLARIFICATION_NEEDED.
    fast_path_intents = {
        IntentType.PROFILE_MANAGEMENT,
        IntentType.CLARIFICATION_NEEDED,
        IntentType.OUT_OF_SCOPE_REFUSAL,
    }
    if parsed.intent_type not in fast_path_intents and not parsed.routed_domains:
        parsed = parsed.model_copy(
            update={
                "intent_type": IntentType.CLARIFICATION_NEEDED,
                "needs_entity_clarification": True,
            }
        )

    state["temp:intent_classification"] = parsed.model_dump(mode="json")
    state["temp:routed_domains"] = [d.value for d in parsed.routed_domains]
    state["active_language"] = parsed.detected_language
    if fast_path_reply and parsed.intent_type in fast_path_intents:
        state["temp:draft_response"] = fast_path_reply

    return None


def build_intake_router_agent(settings: Settings | None = None) -> Any:
    """Build intake_router_agent (ORCH-AGT-002): MODEL_FAST, LOW thinking, temp 0.0, no output_schema."""
    cfg = settings or get_settings()
    tools = resolve_canonical_tools(
        toolset_names=("InstitutionProfileToolset",),
        function_names=("get_institution_profile", "update_institution_profile"),
        tool_filter=["get_institution_profile", "update_institution_profile"],
    )
    return create_llm_agent(
        name="intake_router_agent",
        model=cfg.model_fast,
        instruction=INTAKE_ROUTER_INSTRUCTION,
        description=(
            "Detects language, manages consented institution profile, classifies 7-way intent, "
            "and selects minimal specialist domains."
        ),
        thinking_level="LOW",
        temperature=0.0,
        max_output_tokens=1024,
        tools=tools,
        after_model_callback=intake_router_after_model_callback,
    )


__all__ = [
    "FallbackBuiltInPlanner",
    "FallbackGenerateContentConfig",
    "FallbackLlmAgent",
    "FallbackThinkingConfig",
    "ThinkingLevelLiteral",
    "build_builtin_planner",
    "build_generate_content_config",
    "build_intake_router_agent",
    "classify_intent_deterministic",
    "create_llm_agent",
    "detect_entity_category",
    "extract_explicit_norm_mentions",
    "intake_router_after_model_callback",
    "resolve_canonical_tools",
]
