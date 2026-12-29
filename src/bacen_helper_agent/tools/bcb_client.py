"""BCB Normativos live lookup client with SafeHttpClient, TTL cache, circuit breaker, and offline fallback."""

from __future__ import annotations

import asyncio
import secrets
import time
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import Field

from bacen_helper_agent.config import Settings, get_settings
from bacen_helper_agent.schemas import (
    NormativoType,
    StrictModel,
    ToolErrorCode,
    VigenciaStatus,
)
from bacen_helper_agent.tools.circuit_breaker import POL_CB_BCB_LIVE, CircuitBreaker
from bacen_helper_agent.tools.safe_http import (
    PayloadTooLargeError,
    SafeHttpClient,
    SsrfBlockedError,
)

DEFAULT_POSITIVE_TTL_S: float = 86_400.0  # 24 hours (SPEC-01 REQ-NFR-008)
DEFAULT_NEGATIVE_TTL_S: float = 900.0  # 15 minutes (SPEC-02 TOOL-002)
BCB_NORMATIVO_ENDPOINT = "https://www.bcb.gov.br/api/servico/sitebcb/normativos/normativo"
BCB_EXIBE_BASE_URL = "https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo"


def _default_manifest_path() -> Path:
    return Path(__file__).resolve().parents[3] / "knowledge" / "corpus_manifest.yaml"


class NormativoVinculo(StrictModel):
    """Amendment or revocation relationship link for a BACEN/CMN normativo."""

    relation_type: str = Field(max_length=40)
    related_normativo: str = Field(max_length=128)
    effective_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class BcbNormativoRecord(StrictModel):
    """Structured normative vigência record returned by BcbNormativosClient."""

    source_id: str = Field(max_length=80)
    norm_id: str = Field(max_length=80)
    citation_key: str = Field(max_length=128)
    normativo_type: NormativoType
    normativo_number: str = Field(max_length=16)
    year: int | None = Field(default=None, ge=1964, le=2035)
    publication_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    subject_summary: str = Field(max_length=500)
    vigencia_status: VigenciaStatus
    is_revoked: bool
    revoked_by: str | None = Field(default=None, max_length=128)
    amended_by: list[str] = Field(default_factory=list, max_length=20)
    vinculos: list[NormativoVinculo] = Field(default_factory=list, max_length=20)
    canonical_url: str = Field(max_length=256)
    live_verification_performed: bool
    verified_at_utc: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    staleness_warning: str | None = Field(default=None, max_length=300)


@dataclass(frozen=True)
class BcbLookupOutcome:
    """Result envelope produced by BcbNormativosClient.lookup()."""

    status: Literal["ok", "degraded", "error"]
    source_mode: Literal[
        "live_bcb",
        "live_bcb_cache",
        "corpus_snapshot_fallback",
        "deterministic_catalog",
    ]
    record: BcbNormativoRecord | None = None
    error_code: ToolErrorCode | None = None
    error_message: str | None = None
    retryable: bool = False


@dataclass
class _CacheEntry:
    expires_at: float
    record: BcbNormativoRecord | None


def _utc_now_z() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_number(raw: str) -> str:
    return raw.replace(".", "").strip()


def _build_canonical_url(norm_type: NormativoType, number: str) -> str:
    encoded_tipo = urllib.parse.quote(norm_type.value, safe="")
    encoded_num = urllib.parse.quote(number, safe="")
    return f"{BCB_EXIBE_BASE_URL}?tipo={encoded_tipo}&numero={encoded_num}"


def _format_pt_number(number: str) -> str:
    if len(number) == 4 and number.isdigit():
        return f"{number[0]}.{number[1:]}"
    if len(number) == 5 and number.isdigit():
        return f"{number[:2]}.{number[2:]}"
    return number


def _short_type_slug(norm_type: NormativoType) -> str:
    mapping = {
        NormativoType.RESOLUCAO_CMN: "cmn",
        NormativoType.RESOLUCAO_BCB: "bcb",
        NormativoType.RESOLUCAO_CONJUNTA: "conj",
        NormativoType.INSTRUCAO_NORMATIVA_BCB: "in-bcb",
        NormativoType.CIRCULAR: "circ",
        NormativoType.LEI_FEDERAL: "lei",
        NormativoType.RESOLUCAO_ANPD: "anpd",
    }
    return mapping[norm_type]


def _parse_iso_date(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = value.strip()
    if len(cleaned) >= 10 and cleaned[4] == "-" and cleaned[7] == "-":
        candidate = cleaned[:10]
        if all(part.isdigit() for part in candidate.split("-")):
            return candidate
    if len(cleaned) == 10 and cleaned[2] == "/" and cleaned[5] == "/":
        dd, mm, yyyy = cleaned.split("/")
        if dd.isdigit() and mm.isdigit() and yyyy.isdigit():
            return f"{yyyy}-{mm}-{dd}"
    return None


@lru_cache(maxsize=4)
def load_corpus_manifest(manifest_path: str | None = None) -> dict[str, Any]:
    """Load and cache the curated corpus_manifest.yaml file."""
    path = Path(manifest_path) if manifest_path else _default_manifest_path()
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid corpus manifest YAML at {path}")
    return raw


class BcbNormativosClient:
    """Resilient client for BCB Normativos with SSRF protection, circuit breaker, and offline fallback."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        http_client: SafeHttpClient | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        positive_ttl_s: float = DEFAULT_POSITIVE_TTL_S,
        negative_ttl_s: float = DEFAULT_NEGATIVE_TTL_S,
        manifest_path: Path | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._http_client = http_client or SafeHttpClient(
            https_proxy=self._settings.https_proxy,
        )
        self._circuit_breaker = circuit_breaker or POL_CB_BCB_LIVE
        self._positive_ttl_s = positive_ttl_s
        self._negative_ttl_s = negative_ttl_s
        self._manifest_path = str(manifest_path) if manifest_path else None
        self._manifest = load_corpus_manifest(self._manifest_path)
        self._cache: dict[tuple[str, str, int | None], _CacheEntry] = {}

    @property
    def corpus_version(self) -> str:
        return str(self._manifest.get("corpus_version", "2026.12.2"))

    @property
    def snapshot_date(self) -> str:
        return str(self._manifest.get("snapshot_date", "2026-12-29"))

    @property
    def circuit_breaker(self) -> CircuitBreaker:
        return self._circuit_breaker

    def clear_cache(self) -> None:
        """Clear in-memory TTL cache."""
        self._cache.clear()

    def get_manifest_entry(
        self,
        normativo_type: NormativoType,
        normativo_number: str,
        year: int | None = None,
    ) -> dict[str, Any] | None:
        """Look up a normativo entry in the curated corpus manifest snapshot."""
        normalized_num = _normalize_number(normativo_number)
        entries: list[dict[str, Any]] = self._manifest.get("normativos", [])
        for entry in entries:
            if (
                str(entry.get("norm_type", "")) == normativo_type.value
                and _normalize_number(str(entry.get("norm_number", ""))) == normalized_num
            ):
                entry_year = entry.get("year")
                if year is not None and entry_year is not None and int(entry_year) != year:
                    continue
                return entry
        return None

    def get_known_revoked_norms(self) -> dict[str, dict[str, Any]]:
        """Return mapping of revoked norm_ids to their manifest metadata."""
        entries: list[dict[str, Any]] = self._manifest.get("normativos", [])
        return {
            str(entry["norm_id"]): entry
            for entry in entries
            if bool(entry.get("is_revoked")) or entry.get("vigencia_status") == "REVOGADA"
        }

    def _record_from_manifest(
        self,
        entry: dict[str, Any],
        *,
        include_vinculos: bool,
        staleness_warning: str | None,
        live_verification_performed: bool = False,
    ) -> BcbNormativoRecord:
        norm_type = NormativoType(str(entry["norm_type"]))
        norm_num = _normalize_number(str(entry["norm_number"]))
        raw_vinculos = entry.get("vinculos", []) if include_vinculos else []
        vinculos = [
            NormativoVinculo(
                relation_type=str(v["relation_type"]),
                related_normativo=str(v["related_normativo"]),
                effective_date=v.get("effective_date"),
            )
            for v in raw_vinculos[:20]
        ]
        summary = str(entry.get("subject_summary", ""))[:500]
        return BcbNormativoRecord(
            source_id=f"corpus-snap:{_short_type_slug(norm_type)}:{norm_num}",
            norm_id=str(entry["norm_id"]),
            citation_key=str(entry["display_title"]),
            normativo_type=norm_type,
            normativo_number=norm_num,
            year=int(entry["year"]) if entry.get("year") is not None else None,
            publication_date=_parse_iso_date(entry.get("publication_date")),
            subject_summary=summary,
            vigencia_status=VigenciaStatus(str(entry["vigencia_status"])),
            is_revoked=bool(entry.get("is_revoked", False)),
            revoked_by=entry.get("revoked_by"),
            amended_by=[str(a) for a in entry.get("amended_by", [])][:20],
            vinculos=vinculos,
            canonical_url=str(
                entry.get("canonical_url") or _build_canonical_url(norm_type, norm_num)
            ),
            live_verification_performed=live_verification_performed,
            verified_at_utc=_utc_now_z(),
            staleness_warning=staleness_warning[:300] if staleness_warning else None,
        )

    def _parse_live_payload(
        self,
        payload: dict[str, Any],
        *,
        normativo_type: NormativoType,
        normativo_number: str,
        year: int | None,
        include_vinculos: bool,
    ) -> BcbNormativoRecord | None:
        if "conteudo" not in payload:
            raise ValueError("Schema drift: missing 'conteudo' key in BCB response.")
        conteudo = payload["conteudo"]
        if conteudo is None:
            return None
        if not isinstance(conteudo, dict):
            raise ValueError("Schema drift: 'conteudo' is not a JSON object.")

        pub_date = _parse_iso_date(conteudo.get("DataPublicacao") or conteudo.get("DataTexto"))
        parsed_year = int(pub_date[:4]) if pub_date else year
        if year is not None and parsed_year is not None and parsed_year != year:
            return None

        situacao = str(conteudo.get("Situacao") or "").upper()
        is_revoked = bool(conteudo.get("Revogado")) or "REVOGAD" in situacao
        raw_vinculos = conteudo.get("Vinculos") or []
        vinculos: list[NormativoVinculo] = []
        revoked_by: str | None = None
        amended_by: list[str] = []

        if isinstance(raw_vinculos, list):
            for item in raw_vinculos[:20]:
                if not isinstance(item, dict):
                    continue
                rel = str(item.get("TipoVinculo") or item.get("relation_type") or "vinculo").lower()
                target = str(item.get("Normativo") or item.get("related_normativo") or "").strip()
                eff = _parse_iso_date(item.get("Data") or item.get("effective_date"))
                if not target:
                    continue
                if "revogado" in rel and revoked_by is None:
                    revoked_by = target
                    is_revoked = True
                if "alterado" in rel:
                    amended_by.append(target)
                if include_vinculos:
                    vinculos.append(
                        NormativoVinculo(
                            relation_type=rel[:40],
                            related_normativo=target[:128],
                            effective_date=eff,
                        )
                    )

        if is_revoked:
            vigencia = VigenciaStatus.REVOGADA
        elif "PARCIAL" in situacao:
            vigencia = VigenciaStatus.PARCIALMENTE_REVOGADA
        elif amended_by or "ALTERAD" in situacao:
            vigencia = VigenciaStatus.VIGENTE_COM_ALTERACOES
        else:
            vigencia = VigenciaStatus.VIGENTE

        year_suffix = f"/{parsed_year}" if parsed_year else ""
        citation_key = (
            f"{normativo_type.value} nº {_format_pt_number(normativo_number)}{year_suffix}"
        )
        slug = _short_type_slug(normativo_type)
        norm_id = f"RES-{slug.upper()}-{normativo_number}-{parsed_year or '0000'}"
        manifest_match = self.get_manifest_entry(normativo_type, normativo_number, year)
        if manifest_match is not None:
            norm_id = str(manifest_match["norm_id"])
            citation_key = str(manifest_match["display_title"])

        subject = str(conteudo.get("Assunto") or "").strip()[:500]
        if not subject:
            subject = f"Normativo oficial {citation_key} consultado via SiteBCB."

        return BcbNormativoRecord(
            source_id=f"bcb-live:{slug}:{normativo_number}",
            norm_id=norm_id,
            citation_key=citation_key,
            normativo_type=normativo_type,
            normativo_number=normativo_number,
            year=parsed_year,
            publication_date=pub_date,
            subject_summary=subject,
            vigencia_status=vigencia,
            is_revoked=is_revoked,
            revoked_by=revoked_by,
            amended_by=amended_by[:20],
            vinculos=vinculos if include_vinculos else [],
            canonical_url=_build_canonical_url(normativo_type, normativo_number),
            live_verification_performed=True,
            verified_at_utc=_utc_now_z(),
            staleness_warning=None,
        )

    def _fallback_from_manifest(
        self,
        *,
        normativo_type: NormativoType,
        normativo_number: str,
        year: int | None,
        include_vinculos: bool,
        reason: str,
        error_code: ToolErrorCode | None = None,
    ) -> BcbLookupOutcome:
        entry = self.get_manifest_entry(normativo_type, normativo_number, year)
        if entry is None:
            return BcbLookupOutcome(
                status="error",
                source_mode="corpus_snapshot_fallback",
                record=None,
                error_code=ToolErrorCode.ERR_NORMATIVO_NOT_FOUND,
                error_message=(
                    f"Normativo {normativo_type.value} nº {normativo_number} not found in "
                    f"corpus snapshot {self.corpus_version} ({reason})."
                ),
                retryable=False,
            )

        warning = (
            f"Live BCB verification unavailable ({reason}); verified only against "
            f"corpus_version={self.corpus_version} (snapshot {self.snapshot_date})."
        )
        record = self._record_from_manifest(
            entry,
            include_vinculos=include_vinculos,
            staleness_warning=warning,
            live_verification_performed=False,
        )
        return BcbLookupOutcome(
            status="degraded",
            source_mode="corpus_snapshot_fallback",
            record=record,
            error_code=error_code,
            error_message=warning,
            retryable=error_code
            in {ToolErrorCode.ERR_TIMEOUT, ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE},
        )

    async def lookup(
        self,
        *,
        normativo_type: NormativoType,
        normativo_number: str,
        year: int | None = None,
        include_vinculos: bool = True,
    ) -> BcbLookupOutcome:
        """Look up a normativo via live BCB API with SSRF guard, TTL cache, CB, and snapshot fallback."""
        normalized_num = _normalize_number(normativo_number)

        # Federal laws and ANPD resolutions are not indexed as BCB normativos on www.bcb.gov.br.
        if normativo_type in {NormativoType.LEI_FEDERAL, NormativoType.RESOLUCAO_ANPD}:
            entry = self.get_manifest_entry(normativo_type, normalized_num, year)
            if entry is None:
                return BcbLookupOutcome(
                    status="error",
                    source_mode="deterministic_catalog",
                    error_code=ToolErrorCode.ERR_NORMATIVO_NOT_FOUND,
                    error_message=(
                        f"{normativo_type.value} nº {normalized_num} not found in curated statutory manifest."
                    ),
                )
            record = self._record_from_manifest(
                entry,
                include_vinculos=include_vinculos,
                staleness_warning=None,
                live_verification_performed=False,
            )
            return BcbLookupOutcome(
                status="ok",
                source_mode="deterministic_catalog",
                record=record,
            )

        # Check TTL cache first.
        cache_key = (normativo_type.value, normalized_num, year)
        now = time.monotonic()
        cached = self._cache.get(cache_key)
        if cached is not None and cached.expires_at > now:
            if cached.record is None:
                return BcbLookupOutcome(
                    status="error",
                    source_mode="live_bcb_cache",
                    error_code=ToolErrorCode.ERR_NORMATIVO_NOT_FOUND,
                    error_message=(
                        f"Cached not-found result for {normativo_type.value} nº {normalized_num}."
                    ),
                )
            return BcbLookupOutcome(
                status="ok",
                source_mode="live_bcb_cache",
                record=cached.record,
            )

        # Offline / air-gapped / deterministic_mock mode short-circuits cleanly to snapshot.
        if not self._settings.egress_live_bcb_enabled:
            return self._fallback_from_manifest(
                normativo_type=normativo_type,
                normativo_number=normalized_num,
                year=year,
                include_vinculos=include_vinculos,
                reason="EGRESS_LIVE_BCB_ENABLED=false",
                error_code=ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE,
            )

        if self._settings.agent_test_mode == "deterministic_mock":
            return self._fallback_from_manifest(
                normativo_type=normativo_type,
                normativo_number=normalized_num,
                year=year,
                include_vinculos=include_vinculos,
                reason="AGENT_TEST_MODE=deterministic_mock",
                error_code=None,
            )

        if not self._circuit_breaker.allow_request():
            return self._fallback_from_manifest(
                normativo_type=normativo_type,
                normativo_number=normalized_num,
                year=year,
                include_vinculos=include_vinculos,
                reason="DEGRADED_CIRCUIT_OPEN",
                error_code=ToolErrorCode.ERR_CIRCUIT_OPEN,
            )

        # Live request with POL-RETRY-EXTERNAL (max 3 attempts, full jitter via secrets).
        last_error_code = ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE
        last_reason = "upstream_unavailable"
        max_attempts = 3
        base_ms = 300
        cap_ms = 2000

        for attempt in range(max_attempts):
            try:
                status_code, payload = await self._http_client.get_json(
                    BCB_NORMATIVO_ENDPOINT,
                    params={"p1": normativo_type.value, "p2": normalized_num},
                )
                if status_code == 404:
                    self._circuit_breaker.record_success()
                    self._cache[cache_key] = _CacheEntry(
                        expires_at=time.monotonic() + self._negative_ttl_s,
                        record=None,
                    )
                    return BcbLookupOutcome(
                        status="error",
                        source_mode="live_bcb",
                        error_code=ToolErrorCode.ERR_NORMATIVO_NOT_FOUND,
                        error_message=(
                            f"Normativo {normativo_type.value} nº {normalized_num} not found on BCB."
                        ),
                    )
                if status_code == 429:
                    last_error_code = ToolErrorCode.ERR_RATE_LIMITED
                    last_reason = "http_429_rate_limited"
                elif status_code >= 500:
                    last_error_code = ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE
                    last_reason = f"http_{status_code}"
                elif status_code == 200:
                    parsed_record = self._parse_live_payload(
                        payload,
                        normativo_type=normativo_type,
                        normativo_number=normalized_num,
                        year=year,
                        include_vinculos=include_vinculos,
                    )
                    self._circuit_breaker.record_success()
                    if parsed_record is None:
                        self._cache[cache_key] = _CacheEntry(
                            expires_at=time.monotonic() + self._negative_ttl_s,
                            record=None,
                        )
                        return BcbLookupOutcome(
                            status="error",
                            source_mode="live_bcb",
                            error_code=ToolErrorCode.ERR_NORMATIVO_NOT_FOUND,
                            error_message=(
                                f"Normativo {normativo_type.value} nº {normalized_num} not found on BCB."
                            ),
                        )
                    self._cache[cache_key] = _CacheEntry(
                        expires_at=time.monotonic() + self._positive_ttl_s,
                        record=parsed_record,
                    )
                    return BcbLookupOutcome(
                        status="ok",
                        source_mode="live_bcb",
                        record=parsed_record,
                    )
                else:
                    last_error_code = ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE
                    last_reason = f"http_{status_code}"
            except SsrfBlockedError:
                # Never silently degrade on SSRF violations; fail closed immediately.
                raise
            except PayloadTooLargeError:
                self._circuit_breaker.record_failure()
                last_error_code = ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE
                last_reason = "payload_too_large"
                break
            except httpx.TimeoutException:
                last_error_code = ToolErrorCode.ERR_TIMEOUT
                last_reason = "timeout"
            except (httpx.HTTPError, ValueError):
                last_error_code = ToolErrorCode.ERR_UPSTREAM_UNAVAILABLE
                last_reason = "network_or_schema_drift"

            if attempt + 1 < max_attempts:
                upper_ms = min(cap_ms, base_ms * (2**attempt))
                delay_s = secrets.randbelow(upper_ms + 1) / 1000.0
                await asyncio.sleep(delay_s)

        self._circuit_breaker.record_failure()
        return self._fallback_from_manifest(
            normativo_type=normativo_type,
            normativo_number=normalized_num,
            year=year,
            include_vinculos=include_vinculos,
            reason=last_reason,
            error_code=last_error_code,
        )

    async def close(self) -> None:
        """Close underlying SafeHttpClient resources."""
        await self._http_client.close()
