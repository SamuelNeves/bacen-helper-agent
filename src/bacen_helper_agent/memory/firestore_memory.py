"""ADK BaseMemoryService-compatible Firestore Vector episodic memory adapter (SPEC-03 MEM-LONG-*)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import math
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from uuid import uuid4

from pydantic import Field

from bacen_helper_agent.config import PROHIBITED_MODELS
from bacen_helper_agent.memory.profile_repository import (
    ConsentRequiredError,
    ProfileRepository,
    ProfileValidationError,
    contains_pii_or_secret,
    parse_composite_user_id,
)
from bacen_helper_agent.memory.state_keys import USER_MEMORY_CONSENT
from bacen_helper_agent.schemas import StrictModel

DEFAULT_EMBEDDING_MODEL: Final[str] = "gemini-embedding-001"
EMBEDDING_DIMENSIONS: Final[int] = 768
DEFAULT_MEMORY_RETENTION_DAYS: Final[int] = 365
MAX_SUMMARY_CHARS: Final[int] = 1000
TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[a-zA-Z0-9_\u00c0-\u024f]+")

EmbeddingFn = Callable[[str], Awaitable[list[float]]]


class MemoryEntry(StrictModel):
    """Sanitized, tenant-scoped episodic memory record (strictly zero PII / zero credentials)."""

    memory_id: str = Field(min_length=4, max_length=64)
    app_name: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    subject_hash: str = Field(min_length=32, max_length=32)
    composite_user_id: str = Field(min_length=34, max_length=100)
    summary: str = Field(min_length=1, max_length=MAX_SUMMARY_CHARS)
    source_session_id: str = Field(default="", max_length=128)
    embedding_model: str = Field(default=DEFAULT_EMBEDDING_MODEL, max_length=64)
    embedding_dims: int = Field(default=EMBEDDING_DIMENSIONS, ge=768, le=768)
    created_at_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    expire_at_utc: str = Field(
        default_factory=lambda: (
            datetime.now(UTC) + timedelta(days=DEFAULT_MEMORY_RETENTION_DAYS)
        ).isoformat()
    )
    similarity_score: float = Field(default=0.0, ge=-1.0, le=1.0)


class MemorySearchResponse(StrictModel):
    """ADK SearchMemoryResponse-compatible search output."""

    memories: list[MemoryEntry] = Field(default_factory=list)


def deterministic_768_embedding(text: str, dims: int = EMBEDDING_DIMENSIONS) -> list[float]:
    """Produce a deterministic L2-normalized 768-dim feature vector for offline/mock vector search."""
    vector = [0.0] * dims
    tokens = TOKEN_RE.findall(text.lower())
    if not tokens:
        vector[0] = 1.0
        return vector

    for token in tokens:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") % dims
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vector[bucket] += sign

    norm = math.sqrt(sum(val * val for val in vector))
    if norm == 0.0:
        vector[0] = 1.0
        return vector
    return [val / norm for val in vector]


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Compute bounded cosine similarity between two equal-length vectors."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    score = dot / (norm_a * norm_b)
    return max(-1.0, min(1.0, score))


def _extract_user_authored_text(event: Any) -> str | None:
    """Extract text ONLY from authenticated user-authored events (anti-poisoning MEM-LONG-005)."""
    if isinstance(event, dict):
        author = str(event.get("author") or "")
        content = event.get("content")
    else:
        author = str(getattr(event, "author", "") or "")
        content = getattr(event, "content", None)

    if author.lower() != "user":
        return None

    if isinstance(content, str):
        return content.strip() or None

    parts: list[Any] = []
    if isinstance(content, dict):
        raw_parts = content.get("parts")
        if isinstance(raw_parts, list):
            parts = raw_parts
        elif isinstance(content.get("text"), str):
            return str(content["text"]).strip() or None
    elif content is not None:
        raw_parts = getattr(content, "parts", None)
        if isinstance(raw_parts, list):
            parts = raw_parts

    collected: list[str] = []
    for part in parts:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            collected.append(part["text"].strip())
        else:
            text_attr = getattr(part, "text", None)
            if isinstance(text_attr, str) and text_attr.strip():
                collected.append(text_attr.strip())

    joined = " ".join(chunk for chunk in collected if chunk).strip()
    return joined[:MAX_SUMMARY_CHARS] if joined else None


def _session_has_consent_flag(session_state: Mapping[str, Any] | None) -> bool | None:
    if not session_state or USER_MEMORY_CONSENT not in session_state:
        return None
    raw = session_state[USER_MEMORY_CONSENT]
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, Mapping):
        granted = raw.get("granted")
        if isinstance(granted, bool):
            return granted
    granted_attr = getattr(raw, "granted", None)
    if isinstance(granted_attr, bool):
        return granted_attr
    return None


class FirestoreVectorMemoryService:
    """ADK BaseMemoryService-compatible consent-gated episodic memory store.

    Collection path:
        ``tenants/{tenant_id}/users/{subject_hash}/memories/{memory_id}``

    Enforces:
        - ``MEM-LONG-002``: Zero PII, CPF/CNPJ, credentials, or prompt-injection in memory summaries.
        - ``MEM-LONG-003``: ``gemini-embedding-001`` 768-dim cosine vectors (rejects retired models).
        - ``MEM-LONG-005``: Consent-gated writes + strict ``author == "user"`` provenance filter.
        - ``AC-CTX-02``: Strict ``tenant_id`` + ``subject_hash`` pre-filtering and read assertions.
    """

    def __init__(
        self,
        *,
        project_id: str = "",
        database: str = "(default)",
        profile_repository: ProfileRepository | None = None,
        embedding_model: str = DEFAULT_EMBEDDING_MODEL,
        embedding_dims: int = EMBEDDING_DIMENSIONS,
        retention_days: int = DEFAULT_MEMORY_RETENTION_DAYS,
        embedder: EmbeddingFn | None = None,
        client: Any | None = None,
        in_memory: bool = False,
    ) -> None:
        normalized_model = embedding_model.strip().lower()
        if normalized_model in PROHIBITED_MODELS:
            raise ValueError(
                f"Embedding model '{embedding_model}' is prohibited under SPEC-03 "
                "(use 'gemini-embedding-001')."
            )
        if embedding_dims != EMBEDDING_DIMENSIONS:
            raise ValueError(
                f"FirestoreVectorMemoryService requires {EMBEDDING_DIMENSIONS}-dim embeddings."
            )

        self._project_id = project_id
        self._database = database
        self._profile_repository = profile_repository
        self._embedding_model = embedding_model.strip()
        self._embedding_dims = embedding_dims
        self._retention_days = retention_days
        self._embedder = embedder
        self._client: Any | None = client
        self._in_memory = in_memory
        self._lock = asyncio.Lock()
        self._memory_records: dict[str, tuple[MemoryEntry, list[float]]] = {}

    @staticmethod
    def memory_collection_path(user_id: str) -> str:
        """Return canonical Firestore collection path for a composite user's episodic memories."""
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        return f"tenants/{tenant_id}/users/{subject_hash}/memories"

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                firestore_mod = importlib.import_module("google.cloud.firestore")
            except ModuleNotFoundError as err:
                raise RuntimeError(
                    "google-cloud-firestore is required for FirestoreVectorMemoryService; "
                    "install optional extra `bacen-helper-agent[gcp]`."
                ) from err
            kwargs: dict[str, Any] = {"database": self._database}
            if self._project_id:
                kwargs["project"] = self._project_id
            self._client = firestore_mod.AsyncClient(**kwargs)
        return self._client

    def _memories_collection(self, user_id: str) -> Any:
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        client = self._get_client()
        return (
            client.collection("tenants")
            .document(tenant_id)
            .collection("users")
            .document(subject_hash)
            .collection("memories")
        )

    async def _embed(self, text: str) -> list[float]:
        if self._embedder is not None:
            vector = await self._embedder(text)
        else:
            vector = deterministic_768_embedding(text, dims=self._embedding_dims)

        if len(vector) != self._embedding_dims:
            raise ValueError(
                f"Expected {self._embedding_dims}-dim embedding from {self._embedding_model}, "
                f"got {len(vector)}."
            )
        return [float(x) for x in vector]

    async def _is_consent_granted(
        self,
        composite_user_id: str,
        session_state: Mapping[str, Any] | None = None,
    ) -> bool:
        if self._profile_repository is not None:
            consent = await self._profile_repository.get_consent(composite_user_id)
            return bool(consent.granted)
        flag = _session_has_consent_flag(session_state)
        return bool(flag) if flag is not None else False

    async def add_memory_summary(
        self,
        *,
        app_name: str,
        user_id: str,
        summary: str,
        source_session_id: str = "",
        session_state: Mapping[str, Any] | None = None,
        require_consent: bool = True,
    ) -> MemoryEntry:
        """Persist a single consent-gated, zero-PII episodic memory summary."""
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        if require_consent and not await self._is_consent_granted(user_id, session_state):
            raise ConsentRequiredError(
                "Cannot persist episodic memory while user:memory_consent.granted is false."
            )

        cleaned_summary = summary.strip()
        if not cleaned_summary:
            raise ProfileValidationError(
                "Episodic memory summary must be non-empty.",
                error_code="ERR_SCHEMA_VALIDATION",
            )
        if len(cleaned_summary) > MAX_SUMMARY_CHARS:
            cleaned_summary = cleaned_summary[:MAX_SUMMARY_CHARS]

        matched_rule = contains_pii_or_secret(cleaned_summary, check_injection=True)
        if matched_rule is not None:
            raise ProfileValidationError(
                f"Blocked episodic memory write due to prohibited pattern ({matched_rule}).",
                error_code="ERR_FORBIDDEN_PII_OR_SECRET",
            )

        embedding = await self._embed(cleaned_summary)
        now = datetime.now(UTC)
        expire_dt = now + timedelta(days=self._retention_days)
        memory_id = f"mem_{uuid4().hex[:16]}"

        entry = MemoryEntry(
            memory_id=memory_id,
            app_name=app_name,
            tenant_id=tenant_id,
            subject_hash=subject_hash,
            composite_user_id=user_id,
            summary=cleaned_summary,
            source_session_id=source_session_id,
            embedding_model=self._embedding_model,
            embedding_dims=self._embedding_dims,
            created_at_utc=now.isoformat(),
            expire_at_utc=expire_dt.isoformat(),
        )

        record_key = f"{self.memory_collection_path(user_id)}/{memory_id}"
        if self._in_memory:
            async with self._lock:
                self._memory_records[record_key] = (entry.model_copy(deep=True), embedding)
            return entry

        doc_payload = entry.model_dump(mode="json")
        doc_payload["expire_at"] = expire_dt
        try:
            vector_mod = importlib.import_module("google.cloud.firestore_v1.vector")
            doc_payload["embedding"] = vector_mod.Vector(embedding)
        except ModuleNotFoundError:
            doc_payload["embedding"] = embedding

        await self._memories_collection(user_id).document(memory_id).set(doc_payload)
        return entry

    async def add_events_to_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        events: Sequence[Any],
        session_id: str = "",
        session_state: Mapping[str, Any] | None = None,
    ) -> int:
        """Consent-gated, provenance-filtered ingestion of user-authored events into memory."""
        parse_composite_user_id(user_id)
        if not await self._is_consent_granted(user_id, session_state):
            return 0

        stored_count = 0
        for event in events:
            text = _extract_user_authored_text(event)
            if text is None:
                continue
            if contains_pii_or_secret(text, check_injection=True) is not None:
                continue
            await self.add_memory_summary(
                app_name=app_name,
                user_id=user_id,
                summary=text,
                source_session_id=session_id,
                session_state=session_state,
                require_consent=True,
            )
            stored_count += 1
        return stored_count

    async def add_session_to_memory(self, session: Any) -> None:
        """ADK BaseMemoryService-compatible session ingestion entry point."""
        app_name = str(getattr(session, "app_name", ""))
        user_id = str(getattr(session, "user_id", ""))
        session_id = str(getattr(session, "id", ""))
        events = getattr(session, "events", []) or []
        state = getattr(session, "state", None)
        await self.add_events_to_memory(
            app_name=app_name,
            user_id=user_id,
            events=events,
            session_id=session_id,
            session_state=state if isinstance(state, Mapping) else None,
        )

    async def search_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        query: str,
        top_k: int = 5,
    ) -> MemorySearchResponse:
        """Search episodic memory pre-filtered strictly by tenant_id and subject_hash (AC-CTX-02)."""
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        bounded_k = max(1, min(top_k, 20))
        query_vec = await self._embed(query)
        prefix = f"{self.memory_collection_path(user_id)}/"

        scored: list[MemoryEntry] = []
        if self._in_memory:
            async with self._lock:
                candidates = [
                    (entry, vec)
                    for key, (entry, vec) in self._memory_records.items()
                    if key.startswith(prefix)
                    and entry.app_name == app_name
                    and entry.tenant_id == tenant_id
                    and entry.subject_hash == subject_hash
                    and entry.composite_user_id == user_id
                ]
            for entry, vec in candidates:
                sim = cosine_similarity(query_vec, vec)
                scored.append(entry.model_copy(update={"similarity_score": round(sim, 6)}))
        else:
            collection = self._memories_collection(user_id)
            async for doc in collection.stream():
                raw = doc.to_dict()
                if not isinstance(raw, dict):
                    continue
                if (
                    raw.get("app_name") != app_name
                    or raw.get("tenant_id") != tenant_id
                    or raw.get("subject_hash") != subject_hash
                    or raw.get("composite_user_id") != user_id
                ):
                    continue
                raw_embedding = raw.get("embedding")
                if raw_embedding is not None and hasattr(raw_embedding, "to_map_value"):
                    vec_values = list(raw_embedding)
                elif isinstance(raw_embedding, list):
                    vec_values = [float(v) for v in raw_embedding]
                else:
                    vec_values = deterministic_768_embedding(str(raw.get("summary", "")))
                sim = cosine_similarity(query_vec, vec_values)
                cleaned = {k: v for k, v in raw.items() if k in MemoryEntry.model_fields}
                cleaned["similarity_score"] = round(sim, 6)
                scored.append(MemoryEntry.model_validate(cleaned))

        scored.sort(key=lambda item: (item.similarity_score, item.created_at_utc), reverse=True)
        return MemorySearchResponse(memories=scored[:bounded_k])

    async def list_user_memories(
        self,
        *,
        app_name: str,
        user_id: str,
    ) -> list[MemoryEntry]:
        """List all persisted episodic memories for a user (LGPD Art. 18 portability export)."""
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        prefix = f"{self.memory_collection_path(user_id)}/"

        results: list[MemoryEntry] = []
        if self._in_memory:
            async with self._lock:
                for key, (entry, _vec) in self._memory_records.items():
                    if (
                        key.startswith(prefix)
                        and entry.app_name == app_name
                        and entry.tenant_id == tenant_id
                        and entry.subject_hash == subject_hash
                    ):
                        results.append(entry.model_copy(deep=True))
        else:
            async for doc in self._memories_collection(user_id).stream():
                raw = doc.to_dict()
                if not isinstance(raw, dict):
                    continue
                if (
                    raw.get("app_name") != app_name
                    or raw.get("tenant_id") != tenant_id
                    or raw.get("subject_hash") != subject_hash
                ):
                    continue
                cleaned = {k: v for k, v in raw.items() if k in MemoryEntry.model_fields}
                results.append(MemoryEntry.model_validate(cleaned))

        results.sort(key=lambda item: item.created_at_utc, reverse=True)
        return results

    async def purge_user_memories(
        self,
        *,
        app_name: str,
        user_id: str,
    ) -> int:
        """Hard-delete all episodic memories belonging to composite user_id (LGPD Art. 18)."""
        tenant_id, subject_hash = parse_composite_user_id(user_id)
        prefix = f"{self.memory_collection_path(user_id)}/"

        if self._in_memory:
            async with self._lock:
                keys_to_delete = [
                    key
                    for key, (entry, _vec) in self._memory_records.items()
                    if key.startswith(prefix)
                    and entry.app_name == app_name
                    and entry.tenant_id == tenant_id
                    and entry.subject_hash == subject_hash
                ]
                for key in keys_to_delete:
                    self._memory_records.pop(key, None)
            return len(keys_to_delete)

        deleted = 0
        async for doc in self._memories_collection(user_id).stream():
            raw = doc.to_dict()
            if isinstance(raw, dict) and raw.get("app_name") == app_name:
                await doc.reference.delete()
                deleted += 1
        return deleted


__all__ = [
    "DEFAULT_EMBEDDING_MODEL",
    "DEFAULT_MEMORY_RETENTION_DAYS",
    "EMBEDDING_DIMENSIONS",
    "EmbeddingFn",
    "FirestoreVectorMemoryService",
    "MemoryEntry",
    "MemorySearchResponse",
    "cosine_similarity",
    "deterministic_768_embedding",
]
