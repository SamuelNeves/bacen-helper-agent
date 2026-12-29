"""Three domain specialist LlmAgents writing disjoint turn-scoped findings (ORCH-AGT-004..006)."""

from __future__ import annotations

from typing import Any

from bacen_helper_agent.agents.intake_router import (
    create_llm_agent,
    resolve_canonical_tools,
)
from bacen_helper_agent.agents.prompts import (
    CYBER_CLOUD_SPECIALIST_INSTRUCTION,
    OPRISK_BCM_LGPD_SPECIALIST_INSTRUCTION,
    PIX_OPENFINANCE_SPECIALIST_INSTRUCTION,
)
from bacen_helper_agent.config import Settings, get_settings

SPECIALIST_TOOL_NAMES: tuple[str, ...] = (
    "search_bacen_regulations",
    "lookup_bcb_normativo_live",
    "check_normative_applicability",
    "get_institution_profile",
)


def _resolve_specialist_tools() -> list[Any]:
    regulatory_tools = resolve_canonical_tools(
        toolset_names=("RegulatoryResearchToolset",),
        function_names=(
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
        ),
        tool_filter=[
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
        ],
    )
    profile_tools = resolve_canonical_tools(
        toolset_names=("InstitutionProfileToolset",),
        function_names=("get_institution_profile",),
        tool_filter=["get_institution_profile"],
    )
    return [*regulatory_tools, *profile_tools]


def build_cyber_cloud_specialist(settings: Settings | None = None) -> Any:
    """Build cyber_cloud_specialist (ORCH-AGT-004): MODEL_FAST, MEDIUM thinking, temp 0.1."""
    cfg = settings or get_settings()
    return create_llm_agent(
        name="cyber_cloud_specialist",
        model=cfg.model_fast,
        instruction=CYBER_CLOUD_SPECIALIST_INSTRUCTION,
        description=(
            "Researches BACEN/CMN cloud computing outsourcing and cybersecurity rules "
            "(CMN 4.893/2021, CMN 5.274/2025, BCB 85/2021, BCB 538/2025)."
        ),
        thinking_level="MEDIUM",
        temperature=0.1,
        max_output_tokens=3072,
        tools=_resolve_specialist_tools(),
        output_key="temp:finding_cyber_cloud",
    )


def build_pix_openfinance_specialist(settings: Settings | None = None) -> Any:
    """Build pix_openfinance_specialist (ORCH-AGT-005): MODEL_FAST, MEDIUM thinking, temp 0.1."""
    cfg = settings or get_settings()
    return create_llm_agent(
        name="pix_openfinance_specialist",
        model=cfg.model_fast,
        instruction=PIX_OPENFINANCE_SPECIALIST_INSTRUCTION,
        description=(
            "Researches Pix (BCB 1/2020, BCB 403/2024, BCB 496-498/2025) and Open Finance "
            "(Resolução Conjunta 1/2020, 21/2026, BCB 32/2020) obligations."
        ),
        thinking_level="MEDIUM",
        temperature=0.1,
        max_output_tokens=3072,
        tools=_resolve_specialist_tools(),
        output_key="temp:finding_pix_openfinance",
    )


def build_oprisk_bcm_lgpd_specialist(settings: Settings | None = None) -> Any:
    """Build oprisk_bcm_lgpd_specialist (ORCH-AGT-006): MODEL_FAST, MEDIUM thinking, temp 0.1."""
    cfg = settings or get_settings()
    return create_llm_agent(
        name="oprisk_bcm_lgpd_specialist",
        model=cfg.model_fast,
        instruction=OPRISK_BCM_LGPD_SPECIALIST_INSTRUCTION,
        description=(
            "Researches Operational Risk (CMN 4.557/2017, CMN 4.968/2021, BCB 198/2022, "
            "BCB 265/2022, BCB 356/2023), BCM/PCN, and LGPD/ANPD 15/2024 overlaps."
        ),
        thinking_level="MEDIUM",
        temperature=0.1,
        max_output_tokens=3072,
        tools=_resolve_specialist_tools(),
        output_key="temp:finding_oprisk_bcm_lgpd",
    )


__all__ = [
    "SPECIALIST_TOOL_NAMES",
    "build_cyber_cloud_specialist",
    "build_oprisk_bcm_lgpd_specialist",
    "build_pix_openfinance_specialist",
]
