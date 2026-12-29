"""Dual-target Tier 2 session & Tier 3 memory factories (SPEC-03 MEM-SESS-001 / MEM-LONG-003)."""

from __future__ import annotations

import importlib
from typing import Any

from bacen_helper_agent.config import Settings
from bacen_helper_agent.memory.firestore_memory import FirestoreVectorMemoryService
from bacen_helper_agent.memory.firestore_session import FirestoreSessionService
from bacen_helper_agent.memory.profile_repository import (
    FirestoreProfileRepository,
    InMemoryProfileRepository,
    ProfileRepository,
)


def _import_adk_symbol(module_name: str, symbol_name: str) -> Any:
    try:
        mod = importlib.import_module(module_name)
    except ModuleNotFoundError as err:
        raise RuntimeError(
            f"Google ADK module '{module_name}' is required for '{symbol_name}'."
        ) from err
    symbol = getattr(mod, symbol_name, None)
    if symbol is None:
        raise RuntimeError(f"Symbol '{symbol_name}' was not found in '{module_name}'.")
    return symbol


def build_profile_repository(settings: Settings) -> ProfileRepository:
    """Build the Tier 3 InstitutionProfile & MemoryConsent repository for the active target."""
    if settings.session_backend == "memory" or (
        settings.agent_test_mode == "deterministic_mock" and not settings.gcp_project_id
    ):
        return InMemoryProfileRepository()
    return FirestoreProfileRepository(
        project_id=settings.gcp_project_id,
        database=settings.firestore_database,
    )


def build_session_service(settings: Settings) -> Any:
    """Build the Tier 2 ADK SessionService adapter selected by runtime settings (MEM-SESS-001).

    Selection order:
        - ``memory`` -> ADK ``InMemorySessionService`` (or offline in-memory fallback)
        - ``vertex_ai`` or ``deployment_target == "agent_runtime"`` -> ADK ``VertexAiSessionService``
        - ``firestore`` (default ``cloud_run`` CMEK target) -> ``FirestoreSessionService``
        - ``cloud_sql`` -> ADK ``DatabaseSessionService``
    """
    if settings.session_backend == "memory":
        try:
            in_memory_cls = _import_adk_symbol("google.adk.sessions", "InMemorySessionService")
            return in_memory_cls()
        except RuntimeError:
            return FirestoreSessionService(in_memory=True)

    if settings.session_backend == "vertex_ai" or settings.deployment_target == "agent_runtime":
        if not settings.gcp_project_id or not settings.agent_engine_id:
            raise ValueError(
                "gcp_project_id and agent_engine_id are required for VertexAiSessionService."
            )
        vertex_cls = _import_adk_symbol("google.adk.sessions", "VertexAiSessionService")
        return vertex_cls(
            project=settings.gcp_project_id,
            location=settings.vertex_location,
            agent_engine_id=settings.agent_engine_id,
        )

    if settings.session_backend == "firestore":
        use_in_memory = (
            settings.agent_test_mode == "deterministic_mock" and not settings.gcp_project_id
        )
        return FirestoreSessionService(
            project_id=settings.gcp_project_id,
            database=settings.firestore_database,
            in_memory=use_in_memory,
        )

    if settings.session_backend == "cloud_sql":
        if not settings.database_url:
            raise ValueError("database_url is required when session_backend='cloud_sql'.")
        db_cls = _import_adk_symbol("google.adk.sessions", "DatabaseSessionService")
        return db_cls(db_url=settings.database_url)

    raise ValueError(
        f"Unsupported session backend configuration: target={settings.deployment_target}, "
        f"backend={settings.session_backend}."
    )


def build_memory_service(
    settings: Settings,
    *,
    profile_repository: ProfileRepository | None = None,
) -> Any:
    """Build the Tier 3 ADK MemoryService adapter selected by runtime settings (MEM-LONG-003).

    Selection order:
        - ``vertex_ai`` or (``agent_runtime`` with non-memory backend) -> ``VertexAiMemoryBankService``
        - ``memory`` -> in-memory ``FirestoreVectorMemoryService`` (768-dim consent-gated)
        - ``firestore`` / ``cloud_sql`` -> ``FirestoreVectorMemoryService`` (CMEK Firestore Native)
    """
    if settings.session_backend == "vertex_ai" or (
        settings.deployment_target == "agent_runtime" and settings.session_backend != "memory"
    ):
        if not settings.gcp_project_id or not settings.agent_engine_id:
            raise ValueError(
                "gcp_project_id and agent_engine_id are required for VertexAiMemoryBankService."
            )
        bank_cls = _import_adk_symbol("google.adk.memory", "VertexAiMemoryBankService")
        return bank_cls(
            project=settings.gcp_project_id,
            location=settings.vertex_location,
            agent_engine_id=settings.agent_engine_id,
        )

    if settings.session_backend == "memory":
        return FirestoreVectorMemoryService(
            profile_repository=profile_repository,
            embedding_model=settings.model_embedding,
            in_memory=True,
        )

    if settings.session_backend in ("firestore", "cloud_sql"):
        use_in_memory = (
            settings.agent_test_mode == "deterministic_mock" and not settings.gcp_project_id
        )
        return FirestoreVectorMemoryService(
            project_id=settings.gcp_project_id,
            database=settings.firestore_database,
            profile_repository=profile_repository,
            embedding_model=settings.model_embedding,
            in_memory=use_in_memory,
        )

    raise ValueError(
        f"Unsupported memory backend configuration: target={settings.deployment_target}, "
        f"backend={settings.session_backend}."
    )


__all__ = [
    "build_memory_service",
    "build_profile_repository",
    "build_session_service",
]
