"""Canonical Google ADK and agents-cli entrypoint exposing `root_agent` and `app`.

Aligned with agents-cli-manifest.yaml (`app_name: bacen_helper_agent`,
`root_agent_name: bacen_helper_root`) and SPEC-04 ORCH-ARCH-003 dual-target parity.
"""

from __future__ import annotations

from bacen_helper_agent.agents.root_agent import build_adk_app, build_root_agent
from bacen_helper_agent.config import get_settings

_settings = get_settings()
root_agent = build_root_agent(_settings)
app = build_adk_app(_settings)

__all__ = ["app", "root_agent"]
