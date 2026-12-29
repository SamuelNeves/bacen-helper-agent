"""GCP Architect Mapper LlmAgent (ORCH-AGT-007).

Pinned to MODEL_REASONING (gemini-4-neon) with constant thinking_level=HIGH,
temperature=0.2, max_output_tokens=6144, and catalog-backed mapping tools.
"""

from __future__ import annotations

import json
import re
from typing import Any

from bacen_helper_agent.agents.intake_router import (
    create_llm_agent,
    resolve_canonical_tools,
)
from bacen_helper_agent.agents.prompts import GCP_ARCHITECT_MAPPER_INSTRUCTION
from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.guardrails.plugin import extract_text_from_content, make_llm_response
from bacen_helper_agent.schemas import CitedNormativoRef

_CITED_BLOCK_RE = re.compile(
    r"```(?:json:cited_normativos|cited_normativos)\s*([\s\S]*?)```",
    re.IGNORECASE,
)


def _resolve_mapper_tools() -> list[Any]:
    mapping_tools = resolve_canonical_tools(
        toolset_names=("GcpComplianceMappingToolset",),
        function_names=("get_gcp_control_mapping", "generate_compliance_matrix"),
        tool_filter=["get_gcp_control_mapping", "generate_compliance_matrix"],
    )
    applicability_tools = resolve_canonical_tools(
        toolset_names=("RegulatoryResearchToolset",),
        function_names=("check_normative_applicability",),
        tool_filter=["check_normative_applicability"],
    )
    profile_tools = resolve_canonical_tools(
        toolset_names=("InstitutionProfileToolset",),
        function_names=("get_institution_profile",),
        tool_filter=["get_institution_profile"],
    )
    return [*applicability_tools, *mapping_tools, *profile_tools]


def gcp_mapper_after_model_callback(
    callback_context: Any,
    llm_response: Any,
) -> Any | None:
    """Strip hidden cited_normativos metadata fence into state and store clean Markdown draft."""
    state: dict[str, Any] = getattr(callback_context, "state", {})
    raw_text = extract_text_from_content(getattr(llm_response, "content", None))
    if not raw_text:
        return None

    match = _CITED_BLOCK_RE.search(raw_text)
    cleaned_markdown = raw_text
    if match:
        json_blob = match.group(1).strip()
        cleaned_markdown = _CITED_BLOCK_RE.sub("", raw_text).strip()
        try:
            parsed_items = json.loads(json_blob)
            if isinstance(parsed_items, list):
                validated: list[dict[str, Any]] = []
                for entry in parsed_items:
                    if isinstance(entry, dict):
                        try:
                            ref = CitedNormativoRef.model_validate(entry)
                            validated.append(ref.model_dump(mode="json"))
                        except Exception:  # noqa: BLE001
                            validated.append(entry)
                if validated:
                    state["temp:cited_normativos"] = validated
        except json.JSONDecodeError:
            pass

    state["temp:draft_response"] = cleaned_markdown
    if cleaned_markdown != raw_text:
        return make_llm_response(cleaned_markdown)
    return None


def build_gcp_architect_mapper(settings: Settings | None = None) -> Any:
    """Build gcp_architect_mapper (ORCH-AGT-007): MODEL_REASONING, HIGH thinking, temp 0.2."""
    cfg = settings or get_settings()
    return create_llm_agent(
        name="gcp_architect_mapper",
        model=cfg.model_reasoning,
        instruction=GCP_ARCHITECT_MAPPER_INSTRUCTION,
        description=(
            "Synthesizes verified BACEN/CMN/ANPD findings into Google Cloud security controls, "
            "Shared Responsibility boundaries, and compliance matrices."
        ),
        thinking_level="HIGH",
        temperature=0.2,
        max_output_tokens=6144,
        tools=_resolve_mapper_tools(),
        output_key="temp:draft_response",
        after_model_callback=gcp_mapper_after_model_callback,
    )


__all__ = [
    "build_gcp_architect_mapper",
    "gcp_mapper_after_model_callback",
]
