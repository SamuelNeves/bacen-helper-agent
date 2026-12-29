"""LGPD Art. 18 cascading right-to-erasure executor and zero-PII receipt (SPEC-03 MEM-LONG-006)."""

from __future__ import annotations

import inspect
import time
from datetime import UTC, datetime
from typing import Any, Final
from uuid import uuid4

from pydantic import Field

from bacen_helper_agent.memory.profile_repository import (
    ProfileRepository,
    parse_composite_user_id,
)
from bacen_helper_agent.schemas import StrictModel

LGPD_ONLINE_PURGE_SLA_MS: Final[float] = 60_000.0


class ErasureReceipt(StrictModel):
    """Pseudonymized, zero-PII audit receipt emitted after LGPD Art. 18 cascading erasure."""

    erasure_receipt_id: str = Field(min_length=8, max_length=64)
    composite_user_id: str = Field(min_length=34, max_length=100)
    stores_purged: list[str] = Field(default_factory=list, max_length=10)
    deleted_counts: dict[str, int] = Field(default_factory=dict)
    residual_memory_count: int = Field(default=0, ge=0)
    purged_at_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    elapsed_ms: float = Field(default=0.0, ge=0.0)
    sla_compliant: bool = True
    trace_id: str = Field(default="", max_length=64)


async def _maybe_await(result: Any) -> Any:
    if inspect.isawaitable(result):
        return await result
    return result


async def _purge_sessions(session_service: Any, *, app_name: str, composite_user_id: str) -> int:
    delete_all = getattr(session_service, "delete_all_user_sessions", None)
    if callable(delete_all):
        count = await _maybe_await(delete_all(app_name=app_name, user_id=composite_user_id))
        return int(count)

    list_fn = getattr(session_service, "list_sessions", None)
    delete_fn = getattr(session_service, "delete_session", None)
    if not callable(list_fn) or not callable(delete_fn):
        return 0

    listed = await _maybe_await(list_fn(app_name=app_name, user_id=composite_user_id))
    raw_sessions = getattr(listed, "sessions", listed)
    sessions_list = list(raw_sessions) if raw_sessions is not None else []
    deleted = 0
    for sess in sessions_list:
        session_id = (
            sess.get("id")
            if isinstance(sess, dict)
            else getattr(sess, "id", None)
        )
        if isinstance(session_id, str) and session_id:
            await _maybe_await(
                delete_fn(
                    app_name=app_name,
                    user_id=composite_user_id,
                    session_id=session_id,
                )
            )
            deleted += 1
    return deleted


async def _purge_memories(
    memory_service: Any,
    *,
    app_name: str,
    composite_user_id: str,
) -> tuple[int, int]:
    deleted = 0
    purge_fn = getattr(memory_service, "purge_user_memories", None)
    if callable(purge_fn):
        raw_deleted = await _maybe_await(purge_fn(app_name=app_name, user_id=composite_user_id))
        deleted = int(raw_deleted)

    residual = 0
    search_fn = getattr(memory_service, "search_memory", None)
    if callable(search_fn):
        verify_resp = await _maybe_await(
            search_fn(app_name=app_name, user_id=composite_user_id, query="*")
        )
        memories = getattr(verify_resp, "memories", None)
        if memories is not None:
            residual = len(memories)

    return deleted, residual


async def _purge_artifacts(
    artifact_store: Any,
    *,
    app_name: str,
    composite_user_id: str,
) -> int:
    purge_fn = getattr(artifact_store, "purge_user_artifacts", None)
    if callable(purge_fn):
        raw_deleted = await _maybe_await(purge_fn(app_name=app_name, user_id=composite_user_id))
        return int(raw_deleted)

    if isinstance(artifact_store, dict):
        removed = 0
        if composite_user_id in artifact_store:
            bucket = artifact_store.pop(composite_user_id)
            removed = len(bucket) if isinstance(bucket, dict | list | set) else 1
        return removed

    return 0


async def execute_lgpd_erasure(
    *,
    app_name: str,
    composite_user_id: str,
    profile_repository: ProfileRepository | None = None,
    session_service: Any | None = None,
    memory_service: Any | None = None,
    artifact_store: Any | None = None,
    trace_id: str = "",
) -> ErasureReceipt:
    """Execute LGPD Art. 18 cascading deletion across Tier 2, Tier 3, and artifact stores.

    Procedure (SPEC-03 Section 4.5 / AC-CTX-14):
        1. Revoke ``user:memory_consent`` and hard-delete ``InstitutionProfile``.
        2. Hard-delete all Tier 2 sessions and events for ``composite_user_id``.
        3. Hard-delete all Tier 3 episodic memories and verify zero residual search hits.
        4. Hard-delete all user/session artifacts.
        5. Return a pseudonymized, zero-PII ``ErasureReceipt`` with 60s SLA compliance check.
    """
    # Strictly enforce pseudonymized composite_user_id (zero raw PII in receipt)
    parse_composite_user_id(composite_user_id)

    started = time.perf_counter()
    stores_purged: list[str] = []
    deleted_counts: dict[str, int] = {
        "profile_cleared": 0,
        "sessions": 0,
        "memory_records": 0,
        "artifacts": 0,
    }
    residual_memory_count = 0

    if profile_repository is not None:
        await profile_repository.set_consent(composite_user_id, granted=False)
        profile_result = await profile_repository.delete_user_data(composite_user_id)
        stores_purged.append("profile_repository")
        deleted_counts["profile_cleared"] = 1 if profile_result.get("profile_deleted") else 0

    if session_service is not None:
        sessions_deleted = await _purge_sessions(
            session_service,
            app_name=app_name,
            composite_user_id=composite_user_id,
        )
        stores_purged.append("session_store")
        deleted_counts["sessions"] = sessions_deleted

    if memory_service is not None:
        memories_deleted, residual_memory_count = await _purge_memories(
            memory_service,
            app_name=app_name,
            composite_user_id=composite_user_id,
        )
        stores_purged.append("memory_store")
        deleted_counts["memory_records"] = memories_deleted

    if artifact_store is not None:
        artifacts_deleted = await _purge_artifacts(
            artifact_store,
            app_name=app_name,
            composite_user_id=composite_user_id,
        )
        stores_purged.append("artifact_store")
        deleted_counts["artifacts"] = artifacts_deleted

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    sla_compliant = elapsed_ms <= LGPD_ONLINE_PURGE_SLA_MS and residual_memory_count == 0

    return ErasureReceipt(
        erasure_receipt_id=f"erasure_{uuid4().hex}",
        composite_user_id=composite_user_id,
        stores_purged=stores_purged,
        deleted_counts=deleted_counts,
        residual_memory_count=residual_memory_count,
        purged_at_utc=datetime.now(UTC).isoformat(),
        elapsed_ms=elapsed_ms,
        sla_compliant=sla_compliant,
        trace_id=trace_id,
    )


__all__ = [
    "LGPD_ONLINE_PURGE_SLA_MS",
    "ErasureReceipt",
    "execute_lgpd_erasure",
]
