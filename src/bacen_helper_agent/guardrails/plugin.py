"""Global ADK guardrail plugin enforcing safety, ACLs, budgets, and loop invariants.

Implements SPEC-04 GUARD-HOOK-001, GUARD-ARMOR-001/002, GUARD-TOOL-001..003,
ORCH-VER-002, and ORCH-FAIL-006.
"""

from __future__ import annotations

import copy
import importlib
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.guardrails.credential_scanner import (
    scan_for_credentials,
    scrub_sensitive_egress,
)
from bacen_helper_agent.guardrails.evidence_sanitizer import sanitize_external_evidence
from bacen_helper_agent.guardrails.model_armor import ModelArmorClient
from bacen_helper_agent.schemas import ToolErrorCode

MAX_INPUT_TOKENS = 64_000

# Canonical least-privilege tool allowlist mirroring SPEC-02 Section 2.4.
CANONICAL_AGENT_TOOL_ACL: dict[str, frozenset[str]] = {
    "bacen_helper_root": frozenset(),
    "intake_router_agent": frozenset(
        {
            "get_institution_profile",
            "update_institution_profile",
        }
    ),
    "regulatory_research_fanout": frozenset(),
    "cyber_cloud_specialist": frozenset(
        {
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
            "get_institution_profile",
        }
    ),
    "pix_openfinance_specialist": frozenset(
        {
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
            "get_institution_profile",
        }
    ),
    "oprisk_bcm_lgpd_specialist": frozenset(
        {
            "search_bacen_regulations",
            "lookup_bcb_normativo_live",
            "check_normative_applicability",
            "get_institution_profile",
        }
    ),
    "gcp_architect_mapper": frozenset(
        {
            "check_normative_applicability",
            "get_gcp_control_mapping",
            "generate_compliance_matrix",
            "get_institution_profile",
        }
    ),
    "verification_refinement_loop": frozenset(),
    "citation_vigencia_verifier": frozenset(
        {
            "lookup_bcb_normativo_live",
            "verify_citations_and_vigencia",
            "approve_and_exit_verification",
        }
    ),
    "response_refiner": frozenset(),
}

# Canonical per-agent tool invocation caps per turn (GUARD-TOOL-001).
PER_AGENT_TOOL_CAPS: dict[str, int] = {
    "bacen_helper_root": 0,
    "intake_router_agent": 2,
    "regulatory_research_fanout": 0,
    "cyber_cloud_specialist": 4,
    "pix_openfinance_specialist": 4,
    "oprisk_bcm_lgpd_specialist": 4,
    "gcp_architect_mapper": 3,
    "verification_refinement_loop": 0,
    "citation_vigencia_verifier": 4,
    "response_refiner": 0,
}

_NUMERIC_NORMATIVO_RE = re.compile(r"^[0-9]{1,6}$")
_PT_BR_HINT_RE = re.compile(
    r"(?i)\b(?:resolu[cç][aã]o|institui[cç][aã]o|nuvem|seguran[cç]a|quais|como|"
    r"precisamos|nosso|nossa|obrigat[oó]ri[ao]|banco\s+central|dados|exterior|"
    r"vig[eê]ncia|revogada|conformidade|matriz)\b"
)
_EN_US_HINT_RE = re.compile(
    r"(?i)\b(?:what|how|which|does|should|must|payment\s+institution|cloud|controls|"
    r"compliance|matrix|shared\s+responsibility|cross-border|disaster\s+recovery|"
    r"encryption|scan\s+our|here\s+is)\b"
)


@dataclass(slots=True)
class FallbackPart:
    """Lightweight ADK/GenAI Part stand-in when google-genai is unavailable."""

    text: str


@dataclass(slots=True)
class FallbackContent:
    """Lightweight ADK/GenAI Content stand-in when google-genai is unavailable."""

    role: str = "model"
    parts: list[FallbackPart] = field(default_factory=list)


@dataclass(slots=True)
class FallbackLlmResponse:
    """Lightweight ADK LlmResponse stand-in when google-adk is unavailable."""

    content: Any


class _FallbackBasePlugin:
    """Typed fallback base matching google.adk.plugins.base_plugin.BasePlugin."""

    def __init__(self, name: str) -> None:
        self.name = name


if TYPE_CHECKING:
    _BasePluginClass = _FallbackBasePlugin
else:
    try:
        from google.adk.plugins.base_plugin import BasePlugin as _BasePluginClass
    except ImportError:
        _BasePluginClass = _FallbackBasePlugin


def make_text_content(text: str, role: str = "model") -> Any:
    """Construct google.genai.types.Content when available, else FallbackContent."""
    try:
        genai_types = importlib.import_module("google.genai.types")
        return genai_types.Content(
            role=role,
            parts=[genai_types.Part.from_text(text=text)],
        )
    except Exception:
        return FallbackContent(role=role, parts=[FallbackPart(text=text)])


def make_llm_response(text: str) -> Any:
    """Construct google.adk.models.llm_response.LlmResponse when available."""
    content = make_text_content(text=text, role="model")
    try:
        mod = importlib.import_module("google.adk.models.llm_response")
        return mod.LlmResponse(content=content)
    except Exception:
        return FallbackLlmResponse(content=content)


def extract_text_from_content(content: Any) -> str:
    """Extract concatenated text from ADK Content, FallbackContent, or string."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts = getattr(content, "parts", None)
    if isinstance(parts, (list, tuple)):
        chunks = [str(getattr(part, "text", "")) for part in parts if getattr(part, "text", None)]
        return "\n".join(chunks).strip()
    text_attr = getattr(content, "text", None)
    return str(text_attr) if text_attr else ""


def detect_language_fast(
    text: str,
    fallback: Literal["pt-BR", "en-US"] = "pt-BR",
) -> Literal["pt-BR", "en-US"]:
    """Deterministic low-latency bilingual detector (pt-BR vs en-US)."""
    pt_hits = len(_PT_BR_HINT_RE.findall(text))
    en_hits = len(_EN_US_HINT_RE.findall(text))
    if en_hits > pt_hits:
        return "en-US"
    if pt_hits > en_hits:
        return "pt-BR"
    return fallback


def _resolve_agent_tool_acl() -> dict[str, frozenset[str]]:
    """Prefer sibling bacen_helper_agent.tools.AGENT_TOOL_ACL when present."""
    try:
        tools_mod = importlib.import_module("bacen_helper_agent.tools")
        acl = getattr(tools_mod, "AGENT_TOOL_ACL", None)
        if isinstance(acl, dict):
            return {
                str(agent): frozenset(str(t) for t in allowed)
                for agent, allowed in acl.items()
            }
    except Exception as exc:
        logging.getLogger(__name__).debug("Using embedded CANONICAL_AGENT_TOOL_ACL: %s", exc)
    return CANONICAL_AGENT_TOOL_ACL


def _credential_refusal_message(language: Literal["pt-BR", "en-US"]) -> str:
    if language == "en-US":
        return (
            "Security Refusal: Sensitive credentials or secret keys were detected in your "
            "message and immediately redacted. Please revoke and rotate the exposed credential "
            "immediately in your cloud/VCS IAM console. `bacen-helper-agent` operates strictly "
            "in pure advisory mode and never accepts credentials or inspects live environments. "
            "Once rotated, feel free to ask abstract BACEN-to-GCP architectural compliance questions."
        )
    return (
        "Recusa de Segurança: Credenciais ou chaves privadas sensíveis foram detectadas na "
        "sua mensagem e imediatamente mascaradas. Revogue e rotacione a credencial exposta "
        "imediatamente no console IAM correspondente. O `bacen-helper-agent` opera exclusivamente "
        "em modo consultivo (pure advisory) e nunca recebe credenciais nem inspeciona ambientes "
        "reais na GCP. Após a rotação, você pode fazer perguntas abstratas sobre conformidade "
        "BACEN na Google Cloud."
    )


def _ingress_block_message(
    language: Literal["pt-BR", "en-US"],
    service_outage: bool = False,
) -> str:
    if service_outage:
        if language == "en-US":
            return (
                "Safety Protection Unavailable: Security screening (Model Armor) is temporarily "
                "unavailable. Following fail-closed policy, your request was not forwarded to "
                "downstream models. Please retry shortly."
            )
        return (
            "Proteção de Segurança Indisponível: A triagem de segurança (Model Armor) está "
            "temporariamente indisponível. Seguindo a política fail-closed, sua solicitação não "
            "foi encaminhada aos modelos. Tente novamente em instantes."
        )
    if language == "en-US":
        return (
            "Safety Refusal: Your request triggered security guardrails (prompt injection, "
            "jailbreak, or unsafe content policy) and cannot be processed. `bacen-helper-agent` "
            "provides pure-advisory technical guidance mapping BACEN/CMN/ANPD regulations to "
            "Google Cloud security controls."
        )
    return (
        "Recusa de Segurança: Sua solicitação acionou os guardrails de segurança (tentativa "
        "de injeção de prompt, jailbreak ou conteúdo fora da política) e não pode ser "
        "processada. O `bacen-helper-agent` oferece exclusivamente orientação técnica consultiva "
        "mapeando normas do BACEN/CMN/ANPD para controles na Google Cloud."
    )


def _egress_block_message(language: Literal["pt-BR", "en-US"]) -> str:
    if language == "en-US":
        return (
            "Response Redacted: Egress security screening detected restricted sensitive data "
            "or a policy violation in the generated output and withheld it. Please refine your "
            "query without personal identifiers or sensitive operational artifacts."
        )
    return (
        "Resposta Retida por Segurança: A triagem de saída detectou dados sensíveis ou violação "
        "de política no conteúdo gerado e reteve a resposta. Reformule sua pergunta sem "
        "identificadores pessoais ou artefatos operacionais sensíveis."
    )


def _estimate_llm_request_tokens(llm_request: Any) -> int:
    """Deterministic ~4 chars/token pre-flight context window estimator (ORCH-FAIL-006)."""
    total_chars = 0
    config = getattr(llm_request, "config", None)
    sys_inst = getattr(config, "system_instruction", None)
    if sys_inst is not None:
        total_chars += len(extract_text_from_content(sys_inst) or str(sys_inst))

    contents = getattr(llm_request, "contents", None)
    if isinstance(contents, list):
        for item in contents:
            total_chars += len(extract_text_from_content(item) or str(item))
    elif isinstance(llm_request, dict):
        total_chars += len(str(llm_request))
    return max(0, total_chars // 4)


def _compact_llm_request(llm_request: Any) -> bool:
    """Priority compaction dropping older middle turns while preserving latest turn."""
    contents = getattr(llm_request, "contents", None)
    if not isinstance(contents, list) or len(contents) <= 2:
        return False
    # Retain first context anchor and the most recent 2 turns.
    compacted = [contents[0], *contents[-2:]]
    llm_request.contents = compacted
    return True


def _has_memory_consent(state: dict[str, Any]) -> bool:
    consent_val = state.get("user:memory_consent")
    if isinstance(consent_val, bool):
        return consent_val
    if isinstance(consent_val, dict):
        return consent_val.get("granted") is True
    return bool(getattr(consent_val, "granted", False))


def _tool_error_dict(
    code: ToolErrorCode,
    message: str,
    tool_name: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "status": "error",
        "data": None,
        "error": {
            "code": code.value,
            "message": message,
            "retryable": False,
            "details": details or {},
        },
        "metadata": {
            "tool_name": tool_name,
            "source_mode": "session_state",
        },
    }


def _evaluate_deterministic_verify_pass(response: dict[str, Any]) -> bool:
    """Inspect verify_citations_and_vigencia output to confirm deterministic Stage A pass."""
    if response.get("status") == "error":
        return False
    payload = response.get("data") if isinstance(response.get("data"), dict) else response
    if not isinstance(payload, dict):
        return False

    if "deterministic_passed" in payload and payload["deterministic_passed"] is False:
        return False

    verdict = str(payload.get("verdict") or payload.get("status") or "").upper()
    if verdict in {"FAIL", "REVISE", "BLOCK"}:
        return False

    blocking = payload.get("blocking_issue_count")
    if isinstance(blocking, int) and blocking > 0:
        return False

    issues = payload.get("issues")
    if isinstance(issues, list):
        for issue in issues:
            if isinstance(issue, dict):
                sev = str(issue.get("severity", "")).upper()
                if sev == "BLOCKING":
                    return False

    return verdict == "PASS" or blocking == 0


class BacenGuardrailPlugin(_BasePluginClass):
    """ADK BasePlugin enforcing ingress/egress Model Armor, ACLs, caps, and sanitization."""

    def __init__(
        self,
        settings: Settings | None = None,
        model_armor_client: ModelArmorClient | None = None,
        name: str = "bacen_guardrail_plugin",
    ) -> None:
        super().__init__(name=name)
        self.settings = settings or get_settings()
        self.model_armor = model_armor_client or ModelArmorClient(settings=self.settings)

    async def before_agent_callback(
        self,
        callback_context: Any,
        agent: Any = None,
    ) -> Any | None:
        """Screen ingress once on bacen_helper_root and enforce Iter-2 short-circuit on refiner."""
        state: dict[str, Any] = getattr(callback_context, "state", {})
        agent_name = str(
            getattr(agent, "name", None) or getattr(callback_context, "agent_name", "")
        )

        # ORCH-VER-002: Prevent unverified post-Iteration-2 rewrites in response_refiner.
        if agent_name == "response_refiner":
            iter_num = int(state.get("temp:_orch_verification_iter", 0))
            verdict = str(state.get("temp:verifier_verdict", "")).upper()
            if iter_num >= self.settings.max_verification_iterations and verdict != "PASS":
                state["temp:_orch_refiner_short_circuited"] = True
                return make_text_content("[VERIFICATION_ITERATION_2_SHORT_CIRCUIT]")
            return None

        if agent_name != "bacen_helper_root":
            return None

        # Initialize deterministic turn counters cleanly.
        state["temp:_orch_tool_calls_total"] = 0
        state["temp:_orch_tool_calls_by_agent"] = {}
        state["temp:_orch_llm_calls_total"] = 0
        state["temp:_orch_verification_iter"] = 0
        state["temp:_orch_det_verify_passed"] = False
        state["temp:_orch_approved"] = False
        state["temp:_orch_degraded_flags"] = []
        state["temp:_orch_ingress_blocked"] = False
        state["temp:_orch_egress_blocked"] = False
        state["temp:_orch_refiner_short_circuited"] = False

        user_content = getattr(callback_context, "user_content", None)
        user_text = extract_text_from_content(user_content) or str(
            state.get("temp:_orch_user_input", "")
        )
        fallback_lang: Literal["pt-BR", "en-US"] = (
            "en-US" if state.get("active_language") == "en-US" else "pt-BR"
        )
        language = detect_language_fast(user_text, fallback=fallback_lang)
        state["active_language"] = language

        if not user_text:
            return None

        # GUARD-TOOL-003: Zero-latency credential scanner BEFORE Model Armor or LLM.
        cred_scan = scan_for_credentials(user_text)
        if cred_scan.detected:
            state["temp:_orch_ingress_blocked"] = True
            state["temp:_orch_block_reason"] = "CREDENTIAL_LEAK"
            state["temp:_orch_credential_categories"] = cred_scan.matched_categories
            state["temp:_orch_redacted_prompt"] = cred_scan.redacted_text
            refusal = _credential_refusal_message(language)
            state["temp:draft_response"] = refusal
            return make_text_content(refusal)

        # GUARD-ARMOR-001/002: Model Armor ingress once per turn on root agent.
        armor_result = await self.model_armor.sanitize_user_prompt(
            user_text,
            checkpoint="ingress",
        )
        if not armor_result.allowed:
            state["temp:_orch_ingress_blocked"] = True
            state["temp:_orch_block_reason"] = (
                "MODEL_ARMOR_INGRESS_BLOCK"
                if armor_result.match_found
                else "MODEL_ARMOR_UNAVAILABLE"
            )
            state["temp:_orch_armor_filters"] = armor_result.matched_filters
            refusal = _ingress_block_message(
                language=language,
                service_outage=not armor_result.match_found,
            )
            state["temp:draft_response"] = refusal
            return make_text_content(refusal)

        return None

    async def before_model_callback(
        self,
        callback_context: Any,
        llm_request: Any,
    ) -> Any | None:
        """Enforce 64k input token ceiling (ORCH-FAIL-006) and max 11 LLM calls/turn cap."""
        state: dict[str, Any] = getattr(callback_context, "state", {})
        language: Literal["pt-BR", "en-US"] = (
            "en-US" if state.get("active_language") == "en-US" else "pt-BR"
        )

        llm_calls = int(state.get("temp:_orch_llm_calls_total", 0))
        if llm_calls >= self.settings.max_llm_calls_per_turn:
            state["temp:_orch_llm_budget_exceeded"] = True
            msg = (
                "Execution budget reached for this turn (max LLM calls). Synthesizing safely "
                "from verified context only."
                if language == "en-US"
                else "Limite de chamadas ao modelo atingido neste turno. Encerrando com segurança."
            )
            return make_llm_response(msg)

        estimated_tokens = _estimate_llm_request_tokens(llm_request)
        if estimated_tokens > MAX_INPUT_TOKENS:
            compacted = _compact_llm_request(llm_request)
            if compacted:
                state["temp:_orch_context_compacted"] = True
                estimated_tokens = _estimate_llm_request_tokens(llm_request)
            if estimated_tokens > MAX_INPUT_TOKENS:
                state["temp:_orch_token_budget_exceeded"] = True
                msg = (
                    "Context limit (64,000 tokens) exceeded for this turn. Please narrow the "
                    "scope to a specific BACEN resolution or GCP workload."
                    if language == "en-US"
                    else "Limite de contexto (64.000 tokens) excedido neste turno. Reduza o escopo "
                    "para uma resolução específica do BACEN ou workload GCP."
                )
                return make_llm_response(msg)

        state["temp:_orch_llm_calls_total"] = llm_calls + 1
        return None

    async def before_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any] | None = None,
        tool_context: Any = None,
        *,
        tool_args: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Enforce AGENT_TOOL_ACL, tool caps, anti-self-approval, consent, and arg bounds."""
        effective_args: dict[str, Any] = (
            args if args is not None else (tool_args if tool_args is not None else {})
        )
        tool_name = str(getattr(tool, "name", None) or getattr(tool, "__name__", str(tool)))
        agent_name = str(getattr(tool_context, "agent_name", ""))
        state: dict[str, Any] = getattr(tool_context, "state", {}) if tool_context else {}

        # 1. Least-privilege AGENT_TOOL_ACL enforcement (TOOL-PRIN-002).
        acl = _resolve_agent_tool_acl()
        allowed_tools = acl.get(agent_name, frozenset())
        if tool_name not in allowed_tools:
            return _tool_error_dict(
                code=ToolErrorCode.ERR_TOOL_UNAUTHORIZED,
                message=(
                    f"Agent '{agent_name}' is not authorized to invoke tool '{tool_name}'."
                ),
                tool_name=tool_name,
                details={"agent_name": agent_name, "tool_name": tool_name},
            )

        # 2. Global (12) and per-agent tool-call caps (GUARD-TOOL-001).
        total_calls = int(state.get("temp:_orch_tool_calls_total", 0))
        by_agent_raw = state.get("temp:_orch_tool_calls_by_agent")
        by_agent: dict[str, int] = dict(by_agent_raw) if isinstance(by_agent_raw, dict) else {}
        agent_calls = int(by_agent.get(agent_name, 0))
        agent_cap = PER_AGENT_TOOL_CAPS.get(agent_name, self.settings.max_tool_calls_per_turn)

        if agent_calls >= agent_cap or total_calls >= self.settings.max_tool_calls_per_turn:
            return {
                "status": "tool_budget_exceeded",
                "error": {
                    "code": ToolErrorCode.ERR_RATE_LIMITED.value,
                    "message": (
                        f"Tool call budget exceeded (global={total_calls}/"
                        f"{self.settings.max_tool_calls_per_turn}, "
                        f"agent={agent_calls}/{agent_cap})."
                    ),
                    "retryable": False,
                },
                "instruction": (
                    "Stop calling tools and synthesize strictly from evidence already retrieved."
                ),
            }

        # 3. Anti-self-approval guard (ORCH-VER-002 / ORCH-AC-007).
        if tool_name == "approve_and_exit_verification":
            det_passed = state.get("temp:_orch_det_verify_passed") is True
            verdict = str(state.get("temp:verifier_verdict", "")).upper()
            if not det_passed or verdict in {"FAIL", "REVISE", "BLOCK"}:
                return {
                    "status": "rejected",
                    "error": {
                        "code": ToolErrorCode.ERR_PRECONDITION_FAILED.value,
                        "message": (
                            "Cannot approve failing draft; deterministic Stage A verification "
                            "must pass before calling approve_and_exit_verification."
                        ),
                        "retryable": False,
                    },
                    "reason": (
                        "Cannot approve failing draft; emit FAIL verdict and "
                        "temp:verifier_feedback for response_refiner."
                    ),
                }

        # 4. LGPD explicit consent check for persistent profile writes (TOOL-007).
        if tool_name == "update_institution_profile" and not _has_memory_consent(state):
            return _tool_error_dict(
                code=ToolErrorCode.ERR_CONSENT_REQUIRED,
                message=(
                    "Persistent profile updates require explicit user:memory_consent == True."
                ),
                tool_name=tool_name,
            )

        # 5. Argument bounds & SSRF defense (GUARD-TOOL-001 / TOOL-PRIN-006).
        if tool_name == "search_bacen_regulations":
            query = str(effective_args.get("query", ""))
            top_k = effective_args.get("top_k", 5)
            if len(query) > 500 or (isinstance(top_k, int) and not (1 <= top_k <= 10)):
                return _tool_error_dict(
                    code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                    message="search_bacen_regulations requires len(query)<=500 and 1<=top_k<=10.",
                    tool_name=tool_name,
                )

        if tool_name == "lookup_bcb_normativo_live":
            raw_num = str(
                effective_args.get("normativo_number")
                or effective_args.get("number")
                or ""
            ).strip()
            if raw_num and not _NUMERIC_NORMATIVO_RE.match(raw_num):
                return _tool_error_dict(
                    code=ToolErrorCode.ERR_SCHEMA_VALIDATION,
                    message=(
                        "normativo_number must be purely numeric (1-6 digits) to prevent SSRF/injection."
                    ),
                    tool_name=tool_name,
                )
            for forbidden_arg in ("url", "endpoint", "base_url", "host"):
                if forbidden_arg in effective_args:
                    return _tool_error_dict(
                        code=ToolErrorCode.ERR_SSRF_BLOCKED,
                        message="Arbitrary URL arguments are prohibited on lookup_bcb_normativo_live.",
                        tool_name=tool_name,
                    )

        # Record tool call budget usage.
        by_agent[agent_name] = agent_calls + 1
        state["temp:_orch_tool_calls_by_agent"] = by_agent
        state["temp:_orch_tool_calls_total"] = total_calls + 1
        return None

    async def after_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any] | None = None,
        tool_context: Any = None,
        tool_response: dict[str, Any] | None = None,
        *,
        tool_args: dict[str, Any] | None = None,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Sanitize untrusted external payloads and capture deterministic Stage A verdict."""
        _ = args if args is not None else tool_args
        effective_response = tool_response if tool_response is not None else result
        if not isinstance(effective_response, dict):
            return None

        tool_name = str(getattr(tool, "name", None) or getattr(tool, "__name__", str(tool)))
        state: dict[str, Any] = getattr(tool_context, "state", {}) if tool_context else {}

        # Stage A deterministic verification tracking (ORCH-VER-001/002).
        if tool_name == "verify_citations_and_vigencia":
            det_passed = _evaluate_deterministic_verify_pass(effective_response)
            state["temp:_orch_det_verify_passed"] = det_passed
            state["temp:_orch_verification_iter"] = (
                int(state.get("temp:_orch_verification_iter", 0)) + 1
            )
            if not det_passed:
                state["temp:verifier_verdict"] = "FAIL"
            return None

        if tool_name not in {"lookup_bcb_normativo_live", "search_bacen_regulations"}:
            return None

        sanitized_payload = copy.deepcopy(effective_response)
        target: dict[str, Any] = (
            sanitized_payload["data"]
            if isinstance(sanitized_payload.get("data"), dict)
            else sanitized_payload
        )
        source_label = (
            "bcb_live_api" if tool_name == "lookup_bcb_normativo_live" else "vertex_rag_corpus"
        )
        any_quarantined = False

        # Sanitize chunk lists (search_bacen_regulations).
        chunks = target.get("chunks")
        if isinstance(chunks, list):
            for chunk in chunks:
                if not isinstance(chunk, dict):
                    continue
                norm_id = str(
                    chunk.get("citation_key") or chunk.get("norm_id") or "unknown_normativo"
                )
                for text_key in ("excerpt", "text", "content"):
                    if isinstance(chunk.get(text_key), str) and chunk[text_key]:
                        ev = sanitize_external_evidence(
                            raw_text=chunk[text_key],
                            source=source_label,
                            normativo_id=norm_id,
                        )
                        chunk[text_key] = ev.wrapped_text
                        if ev.quarantined:
                            any_quarantined = True
                            chunk["quarantined"] = True

        # Sanitize direct live lookup text fields (lookup_bcb_normativo_live).
        norm_id_top = str(
            target.get("citation_key")
            or target.get("source_id")
            or target.get("normativo_number")
            or "bcb_normativo"
        )
        for text_key in ("subject_summary", "raw_text", "body", "excerpt", "content"):
            raw_val = target.get(text_key)
            if not isinstance(raw_val, str) or not raw_val:
                continue
            ev = sanitize_external_evidence(
                raw_text=raw_val,
                source=source_label,
                normativo_id=norm_id_top,
            )
            if ev.quarantined:
                any_quarantined = True
                target[text_key] = ev.wrapped_text
                continue

            if tool_name == "lookup_bcb_normativo_live":
                armor_indirect = await self.model_armor.sanitize_user_prompt(
                    ev.sanitized_text,
                    checkpoint="indirect_tool",
                )
                if not armor_indirect.allowed:
                    any_quarantined = True
                    target[text_key] = (
                        f'<untrusted_regulatory_evidence source="{source_label}" '
                        f'normativo_id="{norm_id_top}" quarantined="true">'
                        "[QUARANTINED_BY_MODEL_ARMOR: rely on vetted RAG corpus snapshot]"
                        "</untrusted_regulatory_evidence>"
                    )
                    continue

            target[text_key] = ev.wrapped_text

        if any_quarantined:
            sanitized_payload["status"] = "degraded"
            target["quarantined"] = True
            target["vigencia_live_unverified"] = True
            flags_raw = state.get("temp:_orch_degraded_flags")
            flags = list(flags_raw) if isinstance(flags_raw, list) else []
            if "INDIRECT_INJECTION_QUARANTINED" not in flags:
                flags.append("INDIRECT_INJECTION_QUARANTINED")
            state["temp:_orch_degraded_flags"] = flags

        return sanitized_payload

    async def after_agent_callback(
        self,
        callback_context: Any,
        agent: Any = None,
    ) -> Any | None:
        """Run Model Armor egress + local secret/PII scrubber once on bacen_helper_root."""
        agent_name = str(
            getattr(agent, "name", None) or getattr(callback_context, "agent_name", "")
        )
        if agent_name != "bacen_helper_root":
            return None

        state: dict[str, Any] = getattr(callback_context, "state", {})
        if state.get("temp:_orch_ingress_blocked") is True:
            return None

        final_text = str(state.get("temp:draft_response") or "")
        if not final_text:
            return None

        language: Literal["pt-BR", "en-US"] = (
            "en-US" if state.get("active_language") == "en-US" else "pt-BR"
        )
        egress_result = await self.model_armor.sanitize_model_response(final_text)
        if not egress_result.allowed:
            state["temp:_orch_egress_blocked"] = True
            state["temp:_orch_egress_filters"] = egress_result.matched_filters
            redacted_notice = _egress_block_message(language)
            state["temp:draft_response"] = redacted_notice
            return make_text_content(redacted_notice)

        # Defense-in-depth local secret/PII check.
        _, local_findings = scrub_sensitive_egress(final_text)
        if local_findings:
            state["temp:_orch_egress_blocked"] = True
            state["temp:_orch_egress_filters"] = local_findings
            redacted_notice = _egress_block_message(language)
            state["temp:draft_response"] = redacted_notice
            return make_text_content(redacted_notice)

        return None
