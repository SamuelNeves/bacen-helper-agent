"""Typed runtime settings aligned with SPEC-00, SPEC-03, SPEC-04, SPEC-05, and SPEC-06."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Verified retired / sunsetting Vertex AI models as of 2026-12-29 (SPEC-00 / SPEC-04)
PROHIBITED_MODELS: frozenset[str] = frozenset(
    {
        "gemini-2.5-pro",
        "gemini-2.5-flash",
        "gemini-2.5-flash-lite",
        "gemini-3.6-flash",
        "gemini-3.7-flash",
        "gemini-4-argon",
        "text-embedding-005",
        "text-embedding-004",
        "text-multilingual-embedding-002",
    }
)


class Settings(BaseSettings):
    """Application runtime configuration loaded strictly from environment variables."""

    model_config = SettingsConfigDict(
        env_file=None,
        case_sensitive=False,
        extra="ignore",
    )

    deployment_env: Literal["dev", "staging", "prod"] = "dev"
    deployment_target: Literal["cloud_run", "agent_runtime"] = "cloud_run"
    session_backend: Literal["memory", "firestore", "cloud_sql", "vertex_ai"] = "memory"

    gcp_project_id: str = ""
    gcp_region: str = "southamerica-east1"
    vertex_location: str = "southamerica-east1"
    agent_engine_id: str = ""
    firestore_database: str = "(default)"
    database_url: str = ""

    # Late-2026 GA Vertex AI model pins (SPEC-00 / SPEC-04)
    model_fast: str = "gemini-3.8-flash"
    model_reasoning: str = "gemini-4-neon"
    model_embedding: str = "gemini-embedding-001"

    # Guardrails & Model Armor (SPEC-04)
    model_armor_location: str = "southamerica-east1"
    model_armor_template_id: str = ""
    model_armor_failure_mode: Literal["fail_closed", "fail_open_local_heuristic"] = "fail_closed"
    max_verification_iterations: int = Field(default=2, ge=1, le=2)
    max_tool_calls_per_turn: int = Field(default=12, ge=1, le=20)
    max_llm_calls_per_turn: int = Field(default=11, ge=1, le=20)
    per_specialist_timeout_s: float = Field(default=15.0, gt=0.0, le=30.0)

    # BCB Normativos live lookup & RAG (SPEC-02 / SPEC-03)
    egress_live_bcb_enabled: bool = True
    bcb_api_base_url: str = "https://www.bcb.gov.br"
    rag_corpus_id: str = ""
    https_proxy: str | None = None

    # Observability, Privacy & FinOps (SPEC-05)
    otel_exporter_otlp_endpoint: str = "http://127.0.0.1:4317"
    otel_instrumentation_genai_capture_message_content: str = "NO_CONTENT"
    adk_capture_message_content_in_spans: bool = False
    log_prompt_content: bool = False
    enable_bq_analytics: bool = False
    bq_dataset_id: str = "bacen_telemetry"
    telemetry_hash_salt: str = "dev-only-non-secret-salt"
    daily_budget_usd: float = Field(default=50.0, gt=0.0)
    max_turn_cost_usd: float = Field(default=0.35, gt=0.0)
    max_turn_tokens: int = Field(default=60000, ge=1000)

    # Test / offline mode
    agent_test_mode: Literal["live", "deterministic_mock"] = "deterministic_mock"

    @field_validator("model_fast", "model_reasoning", "model_embedding")
    @classmethod
    def _reject_retired_models(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized in PROHIBITED_MODELS:
            raise ValueError(
                f"Model '{value}' is retired or sunsetting under SPEC-00/SPEC-04 "
                f"(prohibited: {sorted(PROHIBITED_MODELS)})."
            )
        return value.strip()

    @field_validator("bcb_api_base_url")
    @classmethod
    def _pin_bcb_host(cls, value: str) -> str:
        if value.rstrip("/") != "https://www.bcb.gov.br":
            raise ValueError(
                "bcb_api_base_url MUST be pinned strictly to 'https://www.bcb.gov.br' (TOOL-PRIN-006)."
            )
        return "https://www.bcb.gov.br"

    def validate_prod_privacy_invariants(self) -> None:
        """Enforce OBS-LOG-004 / OBS-AC-004 fail-closed startup invariant in prod."""
        if self.deployment_env == "prod":
            capture_env = os.environ.get(
                "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT",
                self.otel_instrumentation_genai_capture_message_content,
            )
            if (
                self.log_prompt_content
                or self.adk_capture_message_content_in_spans
                or capture_env.upper() != "NO_CONTENT"
            ):
                raise RuntimeError(
                    "OBS-AC-004 VIOLATION: Prompt content logging/span capture is prohibited in prod."
                )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
