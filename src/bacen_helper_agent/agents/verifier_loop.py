"""Bounded Verification & Refinement Loop (ORCH-AGT-008 / ORCH-VER-001..003).

Implements LoopAgent(max_iterations=2) containing:
- citation_vigencia_verifier (include_contents='none', owns approve_and_exit_verification)
- response_refiner (strictly zero tools, Iteration-2 FAIL before_agent_callback short-circuit)
plus deterministic apply_degraded_safe_output claim quarantine and localized warning banners.
"""

from __future__ import annotations

import importlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import ValidationError

from bacen_helper_agent.agents.intake_router import (
    create_llm_agent,
    resolve_canonical_tools,
)
from bacen_helper_agent.agents.prompts import (
    CITATION_VIGENCIA_VERIFIER_INSTRUCTION,
    RESPONSE_REFINER_INSTRUCTION,
)
from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.guardrails.plugin import (
    extract_text_from_content,
    make_text_content,
)
from bacen_helper_agent.schemas import (
    DISCLAIMER_EN_US,
    DISCLAIMER_PT_BR,
    VerificationIssue,
    VerifierVerdict,
)

DEGRADED_BANNER_PT_BR = (
    "> **Aviso de Verificação (Modo Degradado)**: A verificação automática de citações, "
    "vigência e controles não foi integralmente aprovada após 2 ciclos. Trechos não "
    "verificados foram removidos abaixo. Valide todas as obrigações diretamente nas normas "
    "oficiais do Banco Central do Brasil e com suas equipes de Compliance e Jurídico."
)

DEGRADED_BANNER_EN_US = (
    "> **Verification Notice (Degraded Mode)**: Automated citation and control verification "
    "did not fully pass after 2 verification cycles. Unverified claims were removed below. "
    "Validate all regulatory obligations directly against official Banco Central do Brasil "
    "publications and your Compliance/Legal team before architectural decisions."
)

QUARANTINE_PLACEHOLDER_PT_BR = (
    "[Detalhe regulatório ou controle não verificado removido para revisão manual]"
)
QUARANTINE_PLACEHOLDER_EN_US = (
    "[Unverified regulatory/control detail removed pending manual review]"
)

BCB_BUSCANORMAS_URL = "https://www.bcb.gov.br/estabilidadefinanceira/buscanormas"


@dataclass(slots=True)
class FallbackLoopAgent:
    """Typed stand-in mirroring google.adk.agents.LoopAgent when ADK is mocked."""

    name: str
    sub_agents: list[Any] = field(default_factory=list)
    max_iterations: int = 2
    description: str = ""

    async def run_async(self, ctx: Any) -> Any:
        for _ in range(self.max_iterations):
            should_stop = False
            for agent in self.sub_agents:
                if hasattr(agent, "run_async"):
                    async for ev in agent.run_async(ctx):
                        yield ev
                        actions = getattr(ev, "actions", None)
                        if getattr(actions, "escalate", False):
                            should_stop = True
                if should_stop:
                    break
            if should_stop:
                break


def _strip_json_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _resolve_verifier_tools() -> list[Any]:
    verify_tools = resolve_canonical_tools(
        toolset_names=("VerificationControlToolset",),
        function_names=("verify_citations_and_vigencia", "approve_and_exit_verification"),
        tool_filter=["verify_citations_and_vigencia", "approve_and_exit_verification"],
    )
    spotcheck_tools = resolve_canonical_tools(
        toolset_names=("RegulatoryResearchToolset",),
        function_names=("lookup_bcb_normativo_live",),
        tool_filter=["lookup_bcb_normativo_live"],
    )
    return [*verify_tools, *spotcheck_tools]


def verifier_after_model_callback(
    callback_context: Any,
    llm_response: Any,
) -> Any | None:
    """Enforce deterministic Stage A hard gate over LLM rubric verdict (ORCH-VER-001 / FAIL-007)."""
    state: dict[str, Any] = getattr(callback_context, "state", {})
    raw_text = extract_text_from_content(getattr(llm_response, "content", None))
    iteration = max(1, min(2, int(state.get("temp:_orch_verification_iter", 1) or 1)))
    det_passed = state.get("temp:_orch_det_verify_passed") is True

    verdict_obj: VerifierVerdict | None = None
    if raw_text:
        try:
            payload = json.loads(_strip_json_fences(raw_text))
            if isinstance(payload, dict):
                verdict_obj = VerifierVerdict.model_validate(payload)
        except (json.JSONDecodeError, ValidationError):
            verdict_obj = None

    if verdict_obj is None:
        # ORCH-FAIL-007: fail closed on malformed verifier JSON.
        verdict_obj = VerifierVerdict(
            status="FAIL",
            iteration=iteration,
            deterministic_passed=det_passed,
            issues=[
                VerificationIssue(
                    rule_id="R1",
                    severity="BLOCKING",
                    excerpt="SCHEMA_PARSE_FAILURE",
                    remediation="Re-verify all citations and emit valid VerifierVerdict JSON.",
                )
            ],
        )

    has_blocking = any(issue.severity == "BLOCKING" for issue in verdict_obj.issues)
    final_status: Literal["PASS", "FAIL"] = (
        "PASS"
        if (det_passed and verdict_obj.status == "PASS" and not has_blocking)
        else "FAIL"
    )
    enforced = verdict_obj.model_copy(
        update={
            "status": final_status,
            "iteration": iteration,
            "deterministic_passed": det_passed,
        }
    )

    state["temp:verifier_verdict"] = enforced.status
    state["temp:verifier_feedback"] = [
        issue.model_dump(mode="json") for issue in enforced.issues
    ]
    state["temp:_orch_last_verdict"] = enforced.model_dump(mode="json")
    return None


def refiner_before_agent_callback(callback_context: Any) -> Any | None:
    """Short-circuit response_refiner on Iteration 2 FAIL so no unverified rewrite leaks (ORCH-VER-002)."""
    state: dict[str, Any] = getattr(callback_context, "state", {})
    iter_num = int(state.get("temp:_orch_verification_iter", 0))
    verdict = str(state.get("temp:verifier_verdict", "")).upper()
    if iter_num >= 2 and verdict != "PASS":
        state["temp:_orch_refiner_short_circuited"] = True
        return make_text_content("[VERIFICATION_ITERATION_2_SHORT_CIRCUIT]")
    return None


def build_citation_vigencia_verifier(settings: Settings | None = None) -> Any:
    """Build citation_vigencia_verifier (ORCH-AGT-008A): include_contents='none', owns exit tool."""
    cfg = settings or get_settings()
    return create_llm_agent(
        name="citation_vigencia_verifier",
        model=cfg.model_fast,
        instruction=CITATION_VIGENCIA_VERIFIER_INSTRUCTION,
        description=(
            "Independent critic auditing citations, vigência, GCP controls, Shared Responsibility, "
            "and language consistency; invokes approve_and_exit_verification on PASS."
        ),
        thinking_level="MEDIUM",
        temperature=0.0,
        max_output_tokens=2048,
        tools=_resolve_verifier_tools(),
        include_contents="none",
        after_model_callback=verifier_after_model_callback,
    )


def build_response_refiner(settings: Settings | None = None) -> Any:
    """Build response_refiner (ORCH-AGT-008B): strictly zero tools, runs on Iter 1 FAIL only."""
    cfg = settings or get_settings()
    return create_llm_agent(
        name="response_refiner",
        model=cfg.model_fast,
        instruction=RESPONSE_REFINER_INSTRUCTION,
        description=(
            "Zero-tool surgical refiner applying temp:verifier_feedback to temp:draft_response "
            "on Iteration 1 FAIL only."
        ),
        thinking_level="MEDIUM",
        temperature=0.1,
        max_output_tokens=6144,
        tools=[],
        output_key="temp:draft_response",
        before_agent_callback=refiner_before_agent_callback,
    )


def build_verification_refinement_loop(settings: Settings | None = None) -> Any:
    """Build bounded LoopAgent(max_iterations=2) wrapping verifier and zero-tool refiner."""
    cfg = settings or get_settings()
    verifier = build_citation_vigencia_verifier(cfg)
    refiner = build_response_refiner(cfg)
    bounded_iters = min(2, max(1, cfg.max_verification_iterations))

    try:
        adk_agents = importlib.import_module("google.adk.agents")
        return adk_agents.LoopAgent(
            name="verification_refinement_loop",
            description=(
                "Bounded 2-iteration maker-checker verification loop terminating early via "
                "verifier-owned approve_and_exit_verification (escalate=True)."
            ),
            sub_agents=[verifier, refiner],
            max_iterations=bounded_iters,
        )
    except Exception:  # noqa: BLE001
        return FallbackLoopAgent(
            name="verification_refinement_loop",
            description=(
                "Bounded 2-iteration maker-checker verification loop terminating early via "
                "verifier-owned approve_and_exit_verification (escalate=True)."
            ),
            sub_agents=[verifier, refiner],
            max_iterations=bounded_iters,
        )


def _extract_blocking_issues(
    verdict: VerifierVerdict | dict[str, Any] | None,
) -> list[dict[str, str]]:
    if verdict is None:
        return []
    raw_issues: list[Any]
    if isinstance(verdict, VerifierVerdict):
        raw_issues = [item.model_dump(mode="json") for item in verdict.issues]
    elif isinstance(verdict, dict):
        issues_val = verdict.get("issues", [])
        raw_issues = issues_val if isinstance(issues_val, list) else []
    else:
        return []

    blocking: list[dict[str, str]] = []
    for item in raw_issues:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "BLOCKING")).upper()
        if severity != "BLOCKING":
            continue
        rule_id = str(item.get("rule_id") or _map_issue_code_to_rule(str(item.get("issue_code", ""))))
        excerpt = str(item.get("excerpt") or item.get("subject") or "").strip()
        remediation = str(item.get("remediation") or "").strip()
        blocking.append(
            {
                "rule_id": rule_id,
                "excerpt": excerpt,
                "remediation": remediation,
            }
        )
    return blocking


def _map_issue_code_to_rule(issue_code: str) -> str:
    upper = issue_code.upper()
    if upper in {"UNGROUNDED_CITATION", "UNVERIFIED_ARTICLE_REF"}:
        return "R1"
    if upper in {"REVOKED_PRESENTED_AS_ACTIVE", "MISSING_DEGRADED_CAVEAT"}:
        return "R2"
    if upper in {"UNKNOWN_GCP_SERVICE", "INVENTED_GCP_CONTROL"}:
        return "R3"
    if upper == "MISSING_DISCLAIMER":
        return "R4"
    if upper == "LANGUAGE_MISMATCH":
        return "R5"
    return "R1"


def _extract_verified_norm_titles(findings: dict[str, Any] | None) -> list[str]:
    titles: list[str] = []
    if not isinstance(findings, dict):
        return titles

    def _collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for key in ("display_title", "citation_key", "norm_id", "title"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    clean = val.strip()
                    if clean not in titles and len(clean) <= 180:
                        titles.append(clean)
            for child in obj.values():
                if isinstance(child, (dict, list)):
                    _collect(child)
        elif isinstance(obj, list):
            for item in obj:
                _collect(item)

    _collect(findings)
    return titles[:15]


def _append_disclaimer_and_shared_resp(
    text: str,
    language: Literal["pt-BR", "en-US"],
    force_shared_resp: bool = False,
) -> str:
    output = text.rstrip()
    if force_shared_resp:
        if language == "en-US" and "shared responsibility" not in output.lower():
            output += (
                "\n\n### Shared Responsibility Note\n"
                "- **Google Cloud**: Physical data-center security, hypervisor, and managed "
                "infrastructure attestations.\n"
                "- **Regulated Institution (Customer)**: IAM least privilege, Cloud KMS/CMEK key "
                "governance, VPC Service Controls, BCB regulatory notifications, and audit evidence."
            )
        elif language == "pt-BR" and "responsabilidade compartilhada" not in output.lower():
            output += (
                "\n\n### Responsabilidade Compartilhada\n"
                "- **Google Cloud**: Segurança física dos data centers, hypervisor e certificações "
                "de infraestrutura gerenciada.\n"
                "- **Instituição Regulada (Cliente)**: Menor privilégio IAM, gestão de chaves "
                "Cloud KMS/CMEK, perímetros VPC Service Controls, comunicações ao BCB e evidências de auditoria."
            )

    disclaimer = DISCLAIMER_EN_US if language == "en-US" else DISCLAIMER_PT_BR
    has_disclaimer = (
        ("parecer jurídico" in output.lower() or "formal legal advice" in output.lower())
        and ("banco central" in output.lower() or "bcb" in output.lower())
    )
    if not has_disclaimer:
        output = f"{output}\n\n---\n{disclaimer}"
    return output


def apply_degraded_safe_output(
    draft: str,
    verdict: VerifierVerdict | dict[str, Any] | None,
    findings: dict[str, Any] | None,
    language: Literal["pt-BR", "en-US"] = "pt-BR",
) -> str:
    """Apply ORCH-VER-003 deterministic claim quarantine, catastrophic fallback, and warning banner.

    1. Extracts all BLOCKING issues (R1..R5).
    2. Quarantines lines/rows matching failing R1/R2/R3 excerpts.
    3. If >50% of substantive lines fail OR R5 (language mismatch) blocks, discards the draft
       and emits a grounded safe summary of verified normativos + official BCB Busca Normas URL.
    4. Repairs missing R4 disclaimer/Shared Responsibility footer.
    5. Prepends high-visibility localized Degraded Mode warning banner.
    """
    banner = DEGRADED_BANNER_EN_US if language == "en-US" else DEGRADED_BANNER_PT_BR
    placeholder = (
        QUARANTINE_PLACEHOLDER_EN_US if language == "en-US" else QUARANTINE_PLACEHOLDER_PT_BR
    )

    blocking = _extract_blocking_issues(verdict)
    failed_rules = {item["rule_id"] for item in blocking}
    quarantine_excerpts = [
        item["excerpt"]
        for item in blocking
        if item["rule_id"] in {"R1", "R2", "R3"} and item["excerpt"]
    ]

    lines = draft.splitlines() if draft else []
    substantive_lines = [
        ln
        for ln in lines
        if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("---")
    ]
    total_substantive = len(substantive_lines)
    quarantined_count = 0
    rebuilt_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        is_substantive = bool(
            stripped and not stripped.startswith("#") and not stripped.startswith("---")
        )
        matched_excerpt = any(
            ex.lower() in line.lower() for ex in quarantine_excerpts
        )
        if is_substantive and matched_excerpt:
            quarantined_count += 1
            if stripped.startswith("|") and stripped.endswith("|"):
                # Preserve Markdown table geometry while stripping unverified row claims.
                col_count = max(1, stripped.count("|") - 1)
                cells = [placeholder] + ["—"] * (col_count - 1)
                rebuilt_lines.append("| " + " | ".join(cells) + " |")
            elif stripped.startswith(("- ", "* ")):
                rebuilt_lines.append(f"- {placeholder}")
            else:
                rebuilt_lines.append(placeholder)
        else:
            rebuilt_lines.append(line)

    catastrophic_ratio = (
        total_substantive == 0
        or (quarantined_count / max(1, total_substantive)) > 0.5
        or "R5" in failed_rules
    )

    if catastrophic_ratio:
        verified_titles = _extract_verified_norm_titles(findings)
        if language == "en-US":
            if verified_titles:
                bullets = "\n".join(f"- `{title}`" for title in verified_titles)
                body = (
                    "### Verified Regulatory References Retrieved\n"
                    "The draft response failed automated verification beyond the safe quarantine "
                    "threshold and was withheld. Only verified regulatory references retrieved "
                    "during this turn are listed below:\n\n"
                    f"{bullets}\n\n"
                    f"Verify authoritative consolidated texts directly on the official Banco Central "
                    f"do Brasil portal: {BCB_BUSCANORMAS_URL}"
                )
            else:
                body = (
                    "### Grounded Regulatory Summary Unavailable\n"
                    "The draft response failed automated verification beyond the safe quarantine "
                    "threshold and no fully verified regulatory claims remained. Consult the "
                    f"official Banco Central do Brasil Busca Normas portal directly: {BCB_BUSCANORMAS_URL}"
                )
        else:
            if verified_titles:
                bullets = "\n".join(f"- `{title}`" for title in verified_titles)
                body = (
                    "### Referências Regulatórias Verificadas Recuperadas\n"
                    "O rascunho da resposta falhou na verificação automatizada acima do limite "
                    "seguro de quarentena e foi retido. Apenas as referências regulatórias "
                    "recuperadas neste turno são listadas abaixo:\n\n"
                    f"{bullets}\n\n"
                    f"Valide os textos consolidados diretamente no portal oficial do Banco Central "
                    f"do Brasil: {BCB_BUSCANORMAS_URL}"
                )
            else:
                body = (
                    "### Resumo Regulatório Verificado Indisponível\n"
                    "O rascunho da resposta falhou na verificação automatizada acima do limite "
                    "seguro de quarentena. Consulte diretamente o portal oficial Busca Normas "
                    f"do Banco Central do Brasil: {BCB_BUSCANORMAS_URL}"
                )
    else:
        body = "\n".join(rebuilt_lines).strip()

    repaired_body = _append_disclaimer_and_shared_resp(
        body,
        language=language,
        force_shared_resp=("R4" in failed_rules or catastrophic_ratio),
    )
    return f"{banner}\n\n{repaired_body}"


__all__ = [
    "BCB_BUSCANORMAS_URL",
    "DEGRADED_BANNER_EN_US",
    "DEGRADED_BANNER_PT_BR",
    "QUARANTINE_PLACEHOLDER_EN_US",
    "QUARANTINE_PLACEHOLDER_PT_BR",
    "FallbackLoopAgent",
    "apply_degraded_safe_output",
    "build_citation_vigencia_verifier",
    "build_response_refiner",
    "build_verification_refinement_loop",
    "refiner_before_agent_callback",
    "verifier_after_model_callback",
]
