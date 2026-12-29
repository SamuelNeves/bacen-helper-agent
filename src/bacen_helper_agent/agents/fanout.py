"""Conditional parallel research fan-out agent (ORCH-ARCH-002 / ORCH-AGT-003).

Dispatches ONLY domains selected in `temp:routed_domains` using isolated
InvocationContext branches and fault-isolated asyncio.gather with per-specialist
timeouts, followed by a single atomic merge into `temp:specialist_findings`.
"""

from __future__ import annotations

import asyncio
import importlib
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from bacen_helper_agent.agents.specialists import (
    build_cyber_cloud_specialist,
    build_oprisk_bcm_lgpd_specialist,
    build_pix_openfinance_specialist,
)
from bacen_helper_agent.config import Settings, get_settings


class FallbackEventActions(BaseModel):
    """Typed stand-in mirroring google.adk.events.EventActions."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    state_delta: dict[str, Any] = Field(default_factory=dict)
    escalate: bool = False


class FallbackEvent(BaseModel):
    """Typed stand-in mirroring google.adk.events.Event."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    author: str
    content: Any = None
    actions: FallbackEventActions = Field(default_factory=FallbackEventActions)


class FallbackBaseAgent(BaseModel):
    """Typed stand-in mirroring google.adk.agents.BaseAgent when ADK is mocked."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    name: str
    description: str = ""
    sub_agents: list[Any] = Field(default_factory=list)
    before_agent_callback: Any = None
    after_agent_callback: Any = None

    async def run_async(self, ctx: Any) -> AsyncGenerator[Any, None]:
        async for ev in self._run_async_impl(ctx):
            yield ev

    async def _run_async_impl(self, ctx: Any) -> AsyncGenerator[Any, None]:
        raise NotImplementedError
        yield  # pragma: no cover


if TYPE_CHECKING:
    _BaseAgentClass = FallbackBaseAgent
else:
    try:
        from google.adk.agents import BaseAgent as _BaseAgentClass
    except ImportError:
        _BaseAgentClass = FallbackBaseAgent


def make_adk_event(
    author: str,
    content: Any = None,
    state_delta: dict[str, Any] | None = None,
    escalate: bool = False,
) -> Any:
    """Build google.adk.events.Event when ADK is installed, else FallbackEvent."""
    delta = state_delta or {}
    try:
        events_mod = importlib.import_module("google.adk.events")
        actions_mod = importlib.import_module("google.adk.events.event_actions")
        actions = actions_mod.EventActions(state_delta=delta, escalate=escalate)
        return events_mod.Event(author=author, content=content, actions=actions)
    except Exception:  # noqa: BLE001
        return FallbackEvent(
            author=author,
            content=content,
            actions=FallbackEventActions(state_delta=delta, escalate=escalate),
        )


DOMAIN_TO_AGENT_NAME: dict[str, str] = {
    "cyber_cloud": "cyber_cloud_specialist",
    "pix_openfinance": "pix_openfinance_specialist",
    "oprisk_bcm_lgpd": "oprisk_bcm_lgpd_specialist",
}

AGENT_NAME_TO_FINDING_KEY: dict[str, str] = {
    "cyber_cloud_specialist": "temp:finding_cyber_cloud",
    "pix_openfinance_specialist": "temp:finding_pix_openfinance",
    "oprisk_bcm_lgpd_specialist": "temp:finding_oprisk_bcm_lgpd",
}


class ConditionalResearchFanoutAgent(_BaseAgentClass):
    """Deterministic conditional parallel dispatcher over the 3 regulatory specialists."""

    domain_to_agent_name: dict[str, str] = Field(
        default_factory=lambda: dict(DOMAIN_TO_AGENT_NAME)
    )
    per_specialist_timeout_s: float = 15.0

    async def _run_async_impl(self, ctx: Any) -> AsyncGenerator[Any, None]:
        state: dict[str, Any] = ctx.session.state
        routed_raw = state.get("temp:routed_domains", [])
        routed: list[str] = [str(item) for item in routed_raw] if isinstance(routed_raw, list) else []

        active_names = {
            self.domain_to_agent_name[domain]
            for domain in routed
            if domain in self.domain_to_agent_name
        }
        selected = [agent for agent in self.sub_agents if getattr(agent, "name", "") in active_names]

        if not selected:
            yield make_adk_event(
                author=self.name,
                state_delta={
                    "temp:specialist_findings": {
                        "domains": {},
                        "partial_failures": [
                            {"specialist": "none", "error": "NO_DOMAIN_ROUTED"}
                        ],
                        "routed_domains": routed,
                        "corpus_version": state.get("app:corpus_version", "2026.12.2"),
                    }
                },
            )
            return

        async def _run_one(agent: Any) -> tuple[str, list[Any], str | None]:
            agent_name = str(getattr(agent, "name", "specialist"))
            parent_branch = getattr(ctx, "branch", None)
            branch_name = (
                f"{parent_branch}.{agent_name}"
                if parent_branch
                else f"{self.name}.{agent_name}"
            )
            branch_ctx = (
                ctx.model_copy(update={"branch": branch_name})
                if hasattr(ctx, "model_copy")
                else ctx
            )
            collected: list[Any] = []
            try:
                async def _drain() -> None:
                    async for ev in agent.run_async(branch_ctx):
                        collected.append(ev)

                await asyncio.wait_for(_drain(), timeout=self.per_specialist_timeout_s)
                return agent_name, collected, None
            except TimeoutError:
                return agent_name, collected, f"TIMEOUT_AFTER_{self.per_specialist_timeout_s}S"
            except Exception as exc:  # noqa: BLE001
                return agent_name, collected, f"SPECIALIST_ERROR:{type(exc).__name__}"

        gathered = await asyncio.gather(
            *[_run_one(agent) for agent in selected],
            return_exceptions=True,
        )

        merged_domains: dict[str, Any] = {}
        partial_failures: list[dict[str, str]] = []

        for idx, item in enumerate(gathered):
            if isinstance(item, BaseException):
                failed_name = str(getattr(selected[idx], "name", f"specialist_{idx}"))
                partial_failures.append(
                    {"specialist": failed_name, "error": f"GATHER_ERROR:{type(item).__name__}"}
                )
                continue

            agent_name, events, err = item
            delta_finding: Any = None
            canonical_key = AGENT_NAME_TO_FINDING_KEY.get(
                agent_name, f"temp:finding_{agent_name}"
            )
            legacy_key = f"temp:_orch_findings_{agent_name}"

            for ev in events:
                actions = getattr(ev, "actions", None)
                delta = getattr(actions, "state_delta", None)
                if isinstance(delta, dict):
                    if canonical_key in delta:
                        delta_finding = delta[canonical_key]
                    elif legacy_key in delta:
                        delta_finding = delta[legacy_key]
                yield ev  # Runner commits per-specialist state_delta before merge read.

            if err is not None:
                partial_failures.append({"specialist": agent_name, "error": err})
            elif canonical_key in state:
                merged_domains[agent_name] = state[canonical_key]
            elif legacy_key in state:
                merged_domains[agent_name] = state[legacy_key]
            elif delta_finding is not None:
                merged_domains[agent_name] = delta_finding

        yield make_adk_event(
            author=self.name,
            state_delta={
                "temp:specialist_findings": {
                    "domains": merged_domains,
                    "partial_failures": partial_failures,
                    "routed_domains": routed,
                    "corpus_version": state.get("app:corpus_version", "2026.12.2"),
                }
            },
        )


def build_regulatory_research_fanout(
    settings: Settings | None = None,
) -> ConditionalResearchFanoutAgent:
    """Build regulatory_research_fanout with all 3 specialists statically registered."""
    cfg = settings or get_settings()
    specialists = [
        build_cyber_cloud_specialist(cfg),
        build_pix_openfinance_specialist(cfg),
        build_oprisk_bcm_lgpd_specialist(cfg),
    ]
    return ConditionalResearchFanoutAgent(
        name="regulatory_research_fanout",
        description=(
            "Conditionally dispatches routed regulatory specialists in parallel with "
            "branch and timeout isolation, then atomically merges temp:specialist_findings."
        ),
        sub_agents=specialists,
        per_specialist_timeout_s=cfg.per_specialist_timeout_s,
    )


__all__ = [
    "AGENT_NAME_TO_FINDING_KEY",
    "DOMAIN_TO_AGENT_NAME",
    "ConditionalResearchFanoutAgent",
    "FallbackBaseAgent",
    "FallbackEvent",
    "FallbackEventActions",
    "build_regulatory_research_fanout",
    "make_adk_event",
]
