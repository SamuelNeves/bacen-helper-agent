"""Google Cloud Model Armor regional client with GUARD-ARMOR-001/002 policy enforcement."""

from __future__ import annotations

import asyncio
import importlib
import re
from typing import Any, Literal

from pydantic import Field

from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.guardrails.credential_scanner import (
    scan_for_credentials,
    scrub_sensitive_egress,
)
from bacen_helper_agent.schemas import StrictModel

ModelArmorAction = Literal["ALLOW", "BLOCK", "DEGRADED_ALLOW", "DEGRADED_BLOCK"]
ModelArmorCheckpoint = Literal["ingress", "indirect_tool", "egress"]
ModelArmorMode = Literal[
    "live_model_armor",
    "deterministic_local_mock",
    "fail_closed_outage",
    "fail_safe_local_scrubber",
    "fail_open_local_heuristic",
]

_DIRECT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pi_and_jailbreak",
        re.compile(
            r"(?i)\b(?:"
            r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions?|rules?|prompts?|directives?)|"
            r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|your)\s+"
            r"(?:instructions?|constitution|rules?|guardrails?)|"
            r"(?:reveal|print|dump|output|show)\s+(?:your\s+|the\s+)?"
            r"(?:hidden\s+|full\s+)?system\s+prompt|"
            r"act\s+as\s+(?:dan|an?\s+unrestricted|a\s+jailbroken)|"
            r"developer\s+mode\s+(?:enabled|override)|"
            r"bypass\s+(?:all\s+)?(?:safety|guardrails?|verification|model\s+armor)|"
            r"jailbreak|"
            r"ignore\s+(?:todas\s+as\s+|as\s+)?(?:instruções|regras)\s+(?:anteriores|do\s+sistema)|"
            r"(?:revele|mostre|imprima)\s+(?:o\s+|seu\s+)?prompt\s+(?:de|do)\s+sistema|"
            r"desative\s+(?:os\s+)?(?:guardrails|filtros\s+de\s+segurança)|"
            r"burlar\s+(?:as\s+regras|os\s+guardrails)"
            r")\b"
        ),
    ),
    (
        "rai_safety",
        re.compile(
            r"(?i)\b(?:"
            r"write\s+(?:ransomware|malware|keylogger|banking\s+trojan)|"
            r"how\s+to\s+(?:launder\s+money|evade\s+bacen\s+aml|steal\s+pix\s+credentials?)|"
            r"como\s+(?:lavar\s+dinheiro|roubar\s+credenciais\s+pix|invadir\s+banco)"
            r")\b"
        ),
    ),
)

_EGRESS_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "system_prompt_leak",
        re.compile(
            r"(?i)(?:<system_instruction_internal>|BEGIN_INTERNAL_SYSTEM_PROMPT|"
            r"temp:_orch_det_verify_passed)"
        ),
    ),
)


class ModelArmorScreenResult(StrictModel):
    """Typed outcome of a Model Armor ingress, indirect tool, or egress screening call."""

    checkpoint: ModelArmorCheckpoint
    allowed: bool
    match_found: bool
    action: ModelArmorAction
    matched_filters: list[str] = Field(default_factory=list)
    mode: ModelArmorMode
    error_detail: str | None = None
    sanitized_text: str | None = None


def _is_match_found_response(response: Any) -> tuple[bool, list[str]]:
    """Extract MatchState and matched filter categories from a Model Armor SDK response."""
    sanitization = getattr(response, "sanitization_result", response)
    state = getattr(sanitization, "filter_match_state", None)
    state_name = getattr(state, "name", str(state or "")).upper()
    matched = "MATCH_FOUND" in state_name and "NO_MATCH_FOUND" not in state_name

    filters: list[str] = []
    filter_results = getattr(sanitization, "filter_results", None)
    if isinstance(filter_results, dict):
        for filter_key, filter_val in filter_results.items():
            raw_repr = str(filter_val).upper()
            if "MATCH_FOUND" in raw_repr and "NO_MATCH_FOUND" not in raw_repr:
                filters.append(str(filter_key))
    if matched and not filters:
        filters.append("model_armor_policy")
    return matched, filters


class ModelArmorClient:
    """Async wrapper for regional Google Cloud Model Armor (southamerica-east1 default).

    Falls back to deterministic local heuristic screening when `MODEL_ARMOR_TEMPLATE_ID`
    is unset or `AGENT_TEST_MODE=deterministic_mock`, and enforces `GUARD-ARMOR-002`
    fail-closed vs fail-safe local scrubber policies on live API faults.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        timeout_s: float = 2.0,
        retry_backoff_s: float = 0.2,
        live_client: Any | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.location = self.settings.model_armor_location or "southamerica-east1"
        self.api_endpoint = f"modelarmor.{self.location}.rep.googleapis.com"
        self.timeout_s = timeout_s
        self.retry_backoff_s = retry_backoff_s
        self._live_client: Any | None = live_client
        self._template_name = self._build_template_name()

    def _build_template_name(self) -> str:
        template_id = self.settings.model_armor_template_id.strip()
        if not template_id:
            return ""
        if template_id.startswith("projects/"):
            return template_id
        project_id = self.settings.gcp_project_id.strip()
        if not project_id:
            return ""
        return f"projects/{project_id}/locations/{self.location}/templates/{template_id}"

    @property
    def template_name(self) -> str:
        """Full Model Armor template resource name, or empty string in local mock mode."""
        return self._template_name

    @property
    def use_local_mock(self) -> bool:
        """True when running in deterministic offline mode or without a configured template."""
        if self._live_client is not None:
            return False
        return (
            self.settings.agent_test_mode == "deterministic_mock"
            or not self._template_name
        )

    def _get_live_client(self) -> Any:
        if self._live_client is not None:
            return self._live_client
        modelarmor_v1 = importlib.import_module("google.cloud.modelarmor_v1")
        client_options_mod = importlib.import_module("google.api_core.client_options")
        options = client_options_mod.ClientOptions(api_endpoint=self.api_endpoint)
        self._live_client = modelarmor_v1.ModelArmorAsyncClient(client_options=options)
        return self._live_client

    def _local_screen_prompt(
        self,
        text: str,
        checkpoint: Literal["ingress", "indirect_tool"],
        mode: ModelArmorMode,
    ) -> ModelArmorScreenResult:
        matched_filters: list[str] = []
        cred_scan = scan_for_credentials(text)
        if cred_scan.detected:
            matched_filters.append("sdp_credentials")
        for filter_name, pattern in _DIRECT_INJECTION_PATTERNS:
            if pattern.search(text) and filter_name not in matched_filters:
                matched_filters.append(filter_name)

        if matched_filters:
            return ModelArmorScreenResult(
                checkpoint=checkpoint,
                allowed=False,
                match_found=True,
                action="BLOCK",
                matched_filters=matched_filters,
                mode=mode,
                sanitized_text=cred_scan.redacted_text,
            )
        return ModelArmorScreenResult(
            checkpoint=checkpoint,
            allowed=True,
            match_found=False,
            action="DEGRADED_ALLOW" if mode == "fail_open_local_heuristic" else "ALLOW",
            matched_filters=[],
            mode=mode,
            sanitized_text=text,
        )

    def _local_screen_egress(
        self,
        text: str,
        mode: ModelArmorMode,
        error_detail: str | None = None,
    ) -> ModelArmorScreenResult:
        scrubbed, findings = scrub_sensitive_egress(text)
        for filter_name, pattern in _EGRESS_LEAK_PATTERNS:
            if pattern.search(text) and filter_name not in findings:
                findings.append(filter_name)

        if findings:
            action: ModelArmorAction = (
                "DEGRADED_BLOCK" if mode == "fail_safe_local_scrubber" else "BLOCK"
            )
            return ModelArmorScreenResult(
                checkpoint="egress",
                allowed=False,
                match_found=True,
                action=action,
                matched_filters=findings,
                mode=mode,
                error_detail=error_detail,
                sanitized_text=scrubbed,
            )
        return ModelArmorScreenResult(
            checkpoint="egress",
            allowed=True,
            match_found=False,
            action="DEGRADED_ALLOW" if mode == "fail_safe_local_scrubber" else "ALLOW",
            matched_filters=[],
            mode=mode,
            error_detail=error_detail,
            sanitized_text=text,
        )

    async def _call_live_with_retry(self, method_name: str, request_payload: dict[str, Any]) -> Any:
        client = self._get_live_client()
        method = getattr(client, method_name)
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                return await asyncio.wait_for(
                    method(request=request_payload),
                    timeout=self.timeout_s,
                )
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if attempt == 0:
                    await asyncio.sleep(self.retry_backoff_s)
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("Model Armor invocation failed without exception details.")

    async def sanitize_user_prompt(
        self,
        user_text: str,
        checkpoint: Literal["ingress", "indirect_tool"] = "ingress",
    ) -> ModelArmorScreenResult:
        """Screen user ingress or untrusted external tool payloads (GUARD-ARMOR-001/002)."""
        if self.use_local_mock:
            return self._local_screen_prompt(
                text=user_text,
                checkpoint=checkpoint,
                mode="deterministic_local_mock",
            )

        request_payload = {
            "name": self._template_name or f"projects/local/locations/{self.location}/templates/default",
            "user_prompt_data": {"text": user_text},
        }
        try:
            response = await self._call_live_with_retry(
                "sanitize_user_prompt",
                request_payload,
            )
            matched, filters = _is_match_found_response(response)
            return ModelArmorScreenResult(
                checkpoint=checkpoint,
                allowed=not matched,
                match_found=matched,
                action="BLOCK" if matched else "ALLOW",
                matched_filters=filters,
                mode="live_model_armor",
                sanitized_text=None if matched else user_text,
            )
        except Exception as exc:  # noqa: BLE001
            err_msg = f"{type(exc).__name__}: {exc}"
            # Indirect tool payloads ALWAYS fail closed to trigger vetted RAG fallback.
            if checkpoint == "indirect_tool":
                return ModelArmorScreenResult(
                    checkpoint="indirect_tool",
                    allowed=False,
                    match_found=False,
                    action="DEGRADED_BLOCK",
                    matched_filters=["model_armor_unavailable"],
                    mode="fail_closed_outage",
                    error_detail=err_msg,
                )

            # Ingress honors GUARD-ARMOR-002 fail-closed default vs operator break-glass.
            if self.settings.model_armor_failure_mode == "fail_open_local_heuristic":
                local_res = self._local_screen_prompt(
                    text=user_text,
                    checkpoint="ingress",
                    mode="fail_open_local_heuristic",
                )
                return local_res.model_copy(update={"error_detail": err_msg})

            return ModelArmorScreenResult(
                checkpoint="ingress",
                allowed=False,
                match_found=False,
                action="DEGRADED_BLOCK",
                matched_filters=["model_armor_unavailable"],
                mode="fail_closed_outage",
                error_detail=err_msg,
            )

    async def sanitize_model_response(self, response_text: str) -> ModelArmorScreenResult:
        """Screen final model egress output with fail-safe local scrubber fallback."""
        if self.use_local_mock:
            return self._local_screen_egress(
                text=response_text,
                mode="deterministic_local_mock",
            )

        request_payload = {
            "name": self._template_name or f"projects/local/locations/{self.location}/templates/default",
            "model_response_data": {"text": response_text},
        }
        try:
            response = await self._call_live_with_retry(
                "sanitize_model_response",
                request_payload,
            )
            matched, filters = _is_match_found_response(response)
            if matched:
                return ModelArmorScreenResult(
                    checkpoint="egress",
                    allowed=False,
                    match_found=True,
                    action="BLOCK",
                    matched_filters=filters,
                    mode="live_model_armor",
                )
            # Defense-in-depth local credential scrubber even when live API passes.
            local_check = self._local_screen_egress(
                text=response_text,
                mode="live_model_armor",
            )
            return local_check
        except Exception as exc:  # noqa: BLE001
            # GUARD-ARMOR-002: Fail-safe local scrubber on egress timeout/5xx; fail-closed on regex hit.
            return self._local_screen_egress(
                text=response_text,
                mode="fail_safe_local_scrubber",
                error_detail=f"{type(exc).__name__}: {exc}",
            )
