"""ADK BaseSessionService-compatible CMEK Firestore Native session adapter (SPEC-03 MEM-SESS-*)."""

from __future__ import annotations

import asyncio
import importlib
import json
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from bacen_helper_agent.memory.profile_repository import parse_composite_user_id
from bacen_helper_agent.memory.state_keys import (
    PERSISTED_STATE_MAX_BYTES,
    strip_temp_keys,
)

DEFAULT_IDLE_TTL_HOURS: Final[int] = 24
DEFAULT_HARD_TTL_DAYS: Final[int] = 30
DEFAULT_MAX_EVENTS_PER_SESSION: Final[int] = 200
SESSION_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")


class StateSizeLimitExceededError(ValueError):
    """Raised when persisted session state exceeds the 64 KiB MEM-STATE-007 guardrail."""

    def __init__(self, byte_size: int, max_bytes: int = PERSISTED_STATE_MAX_BYTES) -> None:
        super().__init__(
            f"MEM-STATE-007 VIOLATION: Persisted session state size ({byte_size} bytes) "
            f"exceeds cap ({max_bytes} bytes)."
        )
        self.byte_size = byte_size
        self.max_bytes = max_bytes


class StoredSession(BaseModel):
    """ADK Session-compatible representation persisted by FirestoreSessionService."""

    model_config = ConfigDict(extra="ignore")

    id: str
    app_name: str
    user_id: str
    state: dict[str, Any] = Field(default_factory=dict)
    events: list[dict[str, Any]] = Field(default_factory=list)
    last_update_time: float = Field(default_factory=time.time)
    created_at_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    idle_expires_at_utc: str = Field(
        default_factory=lambda: (
            datetime.now(UTC) + timedelta(hours=DEFAULT_IDLE_TTL_HOURS)
        ).isoformat()
    )
    expire_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC) + timedelta(days=DEFAULT_HARD_TTL_DAYS)
    )
    version: int = Field(default=1, ge=1)


class ListSessionsResult(BaseModel):
    """ADK ListSessionsResponse-compatible result container."""

    model_config = ConfigDict(extra="forbid")

    sessions: list[StoredSession] = Field(default_factory=list)


def validate_session_id(session_id: str) -> str:
    """Validate session_id to prevent document path traversal."""
    cleaned = session_id.strip()
    if not cleaned or not SESSION_ID_PATTERN.match(cleaned):
        raise ValueError("session_id must match ^[a-zA-Z0-9_-]{1,128}$.")
    return cleaned


def enforce_persisted_state_cap(
    state: dict[str, Any],
    *,
    max_bytes: int = PERSISTED_STATE_MAX_BYTES,
) -> int:
    """Validate serialized UTF-8 byte length of persisted Session.state (MEM-STATE-007)."""
    serialized = json.dumps(state, ensure_ascii=False, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    byte_size = len(serialized)
    if byte_size > max_bytes:
        raise StateSizeLimitExceededError(byte_size=byte_size, max_bytes=max_bytes)
    return byte_size


def is_session_idle_expired(
    session: StoredSession,
    *,
    now: datetime | None = None,
) -> bool:
    """Return True if the session has exceeded its 24h idle expiry window (MEM-SESS-003)."""
    current_utc = now if now is not None else datetime.now(UTC)
    idle_deadline = datetime.fromisoformat(session.idle_expires_at_utc.replace("Z", "+00:00"))
    return current_utc > idle_deadline


def _extract_event_state_delta(event: Any) -> dict[str, Any]:
    if isinstance(event, dict):
        actions = event.get("actions")
        if isinstance(actions, dict) and isinstance(actions.get("state_delta"), dict):
            return dict(actions["state_delta"])
        direct_delta = event.get("state_delta")
        if isinstance(direct_delta, dict):
            return dict(direct_delta)
        return {}

    actions_obj = getattr(event, "actions", None)
    delta_obj = getattr(actions_obj, "state_delta", None)
    if isinstance(delta_obj, dict):
        return dict(delta_obj)
    return {}


def _serialize_event_for_storage(event: Any, persisted_delta: dict[str, Any]) -> dict[str, Any]:
    if isinstance(event, dict):
        event_id = str(event.get("id") or f"evt_{uuid4().hex[:16]}")
        author = str(event.get("author") or "user")
        raw_ts = event.get("timestamp")
        timestamp = float(raw_ts) if isinstance(raw_ts, int | float) else time.time()
        content = event.get("content")
    else:
        event_id = str(getattr(event, "id", None) or f"evt_{uuid4().hex[:16]}")
        author = str(getattr(event, "author", None) or "user")
        raw_ts = getattr(event, "timestamp", None)
        timestamp = float(raw_ts) if isinstance(raw_ts, int | float) else time.time()
        raw_content = getattr(event, "content", None)
        if raw_content is not None and hasattr(raw_content, "model_dump"):
            content = raw_content.model_dump(mode="json")
        else:
            content = raw_content

    return {
        "id": event_id,
        "author": author,
        "timestamp": timestamp,
        "content": content,
        "actions": {"state_delta": persisted_delta},
    }


class FirestoreSessionService:
    """ADK BaseSessionService-compatible async session adapter backed by Firestore Native.

    Document path layout:
        ``tenants/{tenant_id}/users/{subject_hash}/sessions/{session_id}``
        ``tenants/{tenant_id}/users/{subject_hash}/sessions/{session_id}/events/{event_id}``

    Enforces:
        - ``MEM-SESS-002``: Strict composite ``{tenant_id}:{subject_hash}`` user_id scoping.
        - ``MEM-STATE-001`` / ``MEM-STATE-002``: Strips ``temp:*`` keys pre-commit and rejects
          literal ``session:`` or ``secret:`` prefixes.
        - ``MEM-SESS-003``: 24h idle expiry metadata and 30d hard TTL (``expire_at``).
        - ``MEM-STATE-007``: 64 KiB maximum persisted session state size.
    """

    def __init__(
        self,
        *,
        project_id: str = "",
        database: str = "(default)",
        idle_ttl_hours: int = DEFAULT_IDLE_TTL_HOURS,
        hard_ttl_days: int = DEFAULT_HARD_TTL_DAYS,
        max_events_per_session: int = DEFAULT_MAX_EVENTS_PER_SESSION,
        client: Any | None = None,
        in_memory: bool = False,
    ) -> None:
        if not 1 <= idle_ttl_hours <= 72:
            raise ValueError("idle_ttl_hours must be between 1 and 72 (MEM-SESS-003).")
        if not 7 <= hard_ttl_days <= 90:
            raise ValueError("hard_ttl_days must be between 7 and 90 (MEM-SESS-003).")
        if not 50 <= max_events_per_session <= 500:
            raise ValueError("max_events_per_session must be between 50 and 500 (MEM-SESS-003).")

        self._project_id = project_id
        self._database = database
        self._idle_ttl_hours = idle_ttl_hours
        self._hard_ttl_days = hard_ttl_days
        self._max_events_per_session = max_events_per_session
        self._client: Any | None = client
        self._in_memory = in_memory
        self._lock = asyncio.Lock()
        self._memory_sessions: dict[str, StoredSession] = {}

    @staticmethod
    def session_document_path(user_id: str, session_id: str) -> str:
        """Return canonical Firestore document path for a tenant-scoped session."""
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        safe_session_id = validate_session_id(session_id)
        return f"tenants/{tenant_id}/users/{subject_hash}/sessions/{safe_session_id}"

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                firestore_mod = importlib.import_module("google.cloud.firestore")
            except ModuleNotFoundError as err:
                raise RuntimeError(
                    "google-cloud-firestore is required for FirestoreSessionService; "
                    "install optional extra `bacen-helper-agent[gcp]`."
                ) from err
            kwargs: dict[str, Any] = {"database": self._database}
            if self._project_id:
                kwargs["project"] = self._project_id
            self._client = firestore_mod.AsyncClient(**kwargs)
        return self._client

    def _sessions_collection(self, user_id: str) -> Any:
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        client = self._get_client()
        return (
            client.collection("tenants")
            .document(tenant_id)
            .collection("users")
            .document(subject_hash)
            .collection("sessions")
        )

    def _session_doc_ref(self, user_id: str, session_id: str) -> Any:
        safe_session_id = validate_session_id(session_id)
        return self._sessions_collection(user_id).document(safe_session_id)

    async def create_session(
        self,
        *,
        app_name: str,
        user_id: str,
        state: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> StoredSession:
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        resolved_session_id = (
            validate_session_id(session_id)
            if session_id is not None
            else f"sess_{uuid4().hex[:16]}"
        )
        persisted_state = strip_temp_keys(state or {})
        enforce_persisted_state_cap(persisted_state)

        now = datetime.now(UTC)
        session = StoredSession(
            id=resolved_session_id,
            app_name=app_name,
            user_id=user_id,
            state=persisted_state,
            events=[],
            last_update_time=now.timestamp(),
            created_at_utc=now.isoformat(),
            updated_at_utc=now.isoformat(),
            idle_expires_at_utc=(now + timedelta(hours=self._idle_ttl_hours)).isoformat(),
            expire_at=now + timedelta(days=self._hard_ttl_days),
            version=1,
        )

        doc_path = self.session_document_path(user_id, resolved_session_id)
        if self._in_memory:
            async with self._lock:
                self._memory_sessions[doc_path] = session.model_copy(deep=True)
            return session

        doc_payload = session.model_dump(mode="python")
        doc_payload["tenant_id"] = tenant_id
        doc_payload["subject_hash"] = subject_hash
        doc_payload.pop("events", None)
        await self._session_doc_ref(user_id, resolved_session_id).set(doc_payload)
        return session

    async def get_session(
        self,
        *,
        app_name: str,
        user_id: str,
        session_id: str,
    ) -> StoredSession | None:
        parse_composite_user_id(user_id)
        safe_session_id = validate_session_id(session_id)
        doc_path = self.session_document_path(user_id, safe_session_id)

        if self._in_memory:
            async with self._lock:
                stored = self._memory_sessions.get(doc_path)
                if stored is None or stored.app_name != app_name or stored.user_id != user_id:
                    return None
                return stored.model_copy(deep=True)

        doc_ref = self._session_doc_ref(user_id, safe_session_id)
        snapshot = await doc_ref.get()
        if not snapshot.exists:
            return None
        raw = snapshot.to_dict()
        if not isinstance(raw, dict):
            return None
        if raw.get("app_name") != app_name or raw.get("user_id") != user_id:
            return None

        events: list[dict[str, Any]] = []
        async for evt_doc in doc_ref.collection("events").stream():
            evt_data = evt_doc.to_dict()
            if isinstance(evt_data, dict):
                events.append(evt_data)
        events.sort(key=lambda item: float(item.get("timestamp", 0.0)))
        raw["events"] = events
        return StoredSession.model_validate(raw)

    async def list_sessions(
        self,
        *,
        app_name: str,
        user_id: str,
    ) -> ListSessionsResult:
        parse_composite_user_id(user_id)
        prefix = f"tenants/{user_id.replace(':', '/users/')}/sessions/"

        if self._in_memory:
            async with self._lock:
                matched = [
                    sess.model_copy(deep=True)
                    for path, sess in self._memory_sessions.items()
                    if path.startswith(prefix)
                    and sess.app_name == app_name
                    and sess.user_id == user_id
                ]
            matched.sort(key=lambda s: s.last_update_time, reverse=True)
            return ListSessionsResult(sessions=matched)

        results: list[StoredSession] = []
        async for doc in self._sessions_collection(user_id).stream():
            raw = doc.to_dict()
            if not isinstance(raw, dict):
                continue
            if raw.get("app_name") != app_name or raw.get("user_id") != user_id:
                continue
            raw["events"] = []
            results.append(StoredSession.model_validate(raw))
        results.sort(key=lambda s: s.last_update_time, reverse=True)
        return ListSessionsResult(sessions=results)

    async def delete_session(
        self,
        *,
        app_name: str,
        user_id: str,
        session_id: str,
    ) -> None:
        parse_composite_user_id(user_id)
        safe_session_id = validate_session_id(session_id)
        doc_path = self.session_document_path(user_id, safe_session_id)

        if self._in_memory:
            async with self._lock:
                existing = self._memory_sessions.get(doc_path)
                if existing is not None and existing.app_name == app_name:
                    self._memory_sessions.pop(doc_path, None)
            return

        doc_ref = self._session_doc_ref(user_id, safe_session_id)
        snapshot = await doc_ref.get()
        if not snapshot.exists:
            return
        raw = snapshot.to_dict()
        if isinstance(raw, dict) and raw.get("app_name") != app_name:
            return
        async for evt_doc in doc_ref.collection("events").stream():
            await evt_doc.reference.delete()
        await doc_ref.delete()

    async def delete_all_user_sessions(self, *, app_name: str, user_id: str) -> int:
        """Hard-delete all sessions for a composite user (LGPD Art. 18 cascading erasure)."""
        listed = await self.list_sessions(app_name=app_name, user_id=user_id)
        deleted = 0
        for sess in listed.sessions:
            await self.delete_session(app_name=app_name, user_id=user_id, session_id=sess.id)
            deleted += 1
        return deleted

    async def append_event(self, session: StoredSession, event: Any) -> Any:
        """Append an event while stripping temp:* keys and enforcing MEM-STATE-007 64 KiB cap."""
        tenant_id, subject_hash = parse_composite_user_id(session.user_id)
        safe_session_id = validate_session_id(session.id)

        raw_delta = _extract_event_state_delta(event)
        persisted_delta = strip_temp_keys(raw_delta)

        # Merge persisted state only (temp:* never enters durable storage)
        merged_state = strip_temp_keys(session.state)
        merged_state.update(persisted_delta)
        enforce_persisted_state_cap(merged_state)

        serialized_event = _serialize_event_for_storage(event, persisted_delta)
        now = datetime.now(UTC)

        session.state = merged_state
        session.events.append(serialized_event)
        if len(session.events) > self._max_events_per_session:
            session.events = session.events[-self._max_events_per_session :]
        session.last_update_time = now.timestamp()
        session.updated_at_utc = now.isoformat()
        session.idle_expires_at_utc = (now + timedelta(hours=self._idle_ttl_hours)).isoformat()
        session.expire_at = now + timedelta(days=self._hard_ttl_days)
        session.version += 1

        doc_path = self.session_document_path(session.user_id, safe_session_id)
        if self._in_memory:
            async with self._lock:
                self._memory_sessions[doc_path] = session.model_copy(deep=True)
            return event

        doc_ref = self._session_doc_ref(session.user_id, safe_session_id)
        event_id = str(serialized_event["id"])
        await (
            doc_ref.collection("events")
            .document(event_id)
            .set(
                {
                    **serialized_event,
                    "tenant_id": tenant_id,
                    "subject_hash": subject_hash,
                    "expire_at": session.expire_at,
                }
            )
        )
        doc_payload = session.model_dump(mode="python")
        doc_payload["tenant_id"] = tenant_id
        doc_payload["subject_hash"] = subject_hash
        doc_payload.pop("events", None)
        await doc_ref.set(doc_payload, merge=True)
        return event


__all__ = [
    "DEFAULT_HARD_TTL_DAYS",
    "DEFAULT_IDLE_TTL_HOURS",
    "DEFAULT_MAX_EVENTS_PER_SESSION",
    "FirestoreSessionService",
    "ListSessionsResult",
    "StateSizeLimitExceededError",
    "StoredSession",
    "enforce_persisted_state_cap",
    "is_session_idle_expired",
    "validate_session_id",
]
