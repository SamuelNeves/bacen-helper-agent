"""Local hybrid BM25 + token-overlap + metadata-filtered retriever over curated BACEN corpus."""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field

from bacen_helper_agent.schemas import (
    NormativoType,
    RegulatoryDomain,
    StrictModel,
    VigenciaStatus,
)

MAX_TOP_K: int = 10
MAX_EXCERPT_CHARS: int = 600
MAX_REVOKED_IN_HISTORICAL: int = 3

EXACT_CITATION_RE = re.compile(
    r"(?:Art\.?\s*\d+|§\s*\d+|Resolu[çc][ãa]o|Circular|Lei|\b\d\.?\d{3}\b)",
    re.IGNORECASE,
)
TOKEN_RE = re.compile(r"[a-z0-9]+")

# Bilingual EN -> PT-BR regulatory term expansion for zero-translation offline retrieval.
BILINGUAL_SYNONYMS: dict[str, tuple[str, ...]] = {
    "cloud": ("nuvem", "computacao"),
    "outsourcing": ("contratacao", "terceiros", "servicos", "relevantes"),
    "cyber": ("cibernetica", "seguranca"),
    "cybersecurity": ("cibernetica", "seguranca"),
    "residency": ("exterior", "paises", "regioes", "localizacao"),
    "abroad": ("exterior", "paises", "convenio"),
    "overseas": ("exterior", "paises", "convenio"),
    "cross": ("exterior", "internacional"),
    "border": ("exterior", "internacional"),
    "transfer": ("transferencia", "internacional"),
    "payment": ("pagamento", "pix"),
    "payments": ("pagamento", "pagamentos", "pix"),
    "institution": ("instituicao", "instituicoes"),
    "bank": ("banco", "instituicoes", "financeiras"),
    "broker": ("corretoras", "ctvms", "dtvms"),
    "virtual": ("virtuais", "spsav", "ativos"),
    "crypto": ("virtuais", "spsav", "ativos"),
    "encryption": ("criptografia", "chaves", "criptograficas"),
    "certificate": ("certificados", "chaves", "digitais"),
    "certificates": ("certificados", "chaves", "digitais"),
    "pentest": ("intrusao", "pentest", "testes"),
    "penetration": ("intrusao", "pentest", "testes"),
    "incident": ("incidente", "incidentes", "comunicacao"),
    "incidents": ("incidente", "incidentes", "comunicacao"),
    "breach": ("incidente", "vazamento", "comunicacao"),
    "continuity": ("continuidade", "gcn", "pcn"),
    "bcm": ("continuidade", "gcn", "pcn"),
    "dr": ("continuidade", "recuperacao", "exterior"),
    "operational": ("operacional", "operacionais", "risco"),
    "loss": ("perdas", "operacionais", "rwaopad"),
    "losses": ("perdas", "operacionais", "rwaopad"),
    "basel": ("basileia", "rwaopad", "perdas"),
    "internal": ("internos", "controles"),
    "controls": ("controles", "internos", "segregacao"),
    "device": ("dispositivos", "cadastrados", "limites"),
    "unregistered": ("cadastrados", "dispositivos", "200"),
    "limit": ("limite", "limites", "teto"),
    "limits": ("limite", "limites", "teto"),
    "partner": ("parceiro", "parceiros", "integradora"),
    "partners": ("parceiro", "parceiros", "integradora"),
    "killswitch": ("interrupcao", "kill", "switch"),
    "revoked": ("revogada", "revogadas", "historica"),
    "superseded": ("revogada", "substituiu"),
    "personal": ("pessoais", "dados", "lgpd"),
    "privacy": ("pessoais", "dados", "lgpd", "titular"),
    "erasure": ("eliminacao", "titular", "revogacao"),
    "audit": ("auditoria", "trilhas", "evidencias"),
    "retention": ("prazo", "anos", "guarda", "retencao"),
    "availability": ("disponibilidade", "24x7x365", "redundancia"),
    "redundancy": ("redundancia", "conectividade", "rsfn"),
    "consent": ("consentimento", "explicito", "revogacao"),
}


def _default_corpus_path() -> Path:
    return Path(__file__).resolve().parents[3] / "knowledge" / "corpus_chunks.json"


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _tokenize(text: str) -> list[str]:
    normalized = _strip_accents(text.lower())
    # Normalize dotted Brazilian normative numbers like "4.893" -> "4893" alongside raw tokens.
    compact_nums = re.sub(r"\b(\d{1,2})\.(\d{3})\b", r"\1\2", normalized)
    return TOKEN_RE.findall(compact_nums)


def _expand_query_tokens(tokens: list[str]) -> list[str]:
    expanded = list(tokens)
    for tok in tokens:
        synonyms = BILINGUAL_SYNONYMS.get(tok)
        if synonyms:
            expanded.extend(synonyms)
    return expanded


def _truncate_word_boundary(text: str, max_chars: int = MAX_EXCERPT_CHARS) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= max_chars:
        return cleaned
    cutoff = cleaned[: max_chars - 3].rsplit(" ", 1)[0].rstrip(" ,;:")
    return f"{cutoff}..."


class CorpusChunk(StrictModel):
    """Schema matching SPEC-03 curated chunk records in knowledge/corpus_chunks.json."""

    chunk_id: str = Field(min_length=3, max_length=120)
    norm_id: str = Field(min_length=3, max_length=80)
    display_title: str = Field(min_length=3, max_length=200)
    norm_type: NormativoType
    norm_number: str = Field(default="", max_length=20)
    publication_date: str = Field(default="2021-01-01", pattern=r"^\d{4}-\d{2}-\d{2}$")
    effective_date: str = Field(default="2021-01-01", pattern=r"^\d{4}-\d{2}-\d{2}$")
    issuing_body: str = Field(min_length=2, max_length=40)
    article_ref: str = Field(min_length=2, max_length=120)
    vigencia_status: VigenciaStatus
    amended_by: list[str] = Field(default_factory=list)
    revoked_by: str | None = None
    domains: list[RegulatoryDomain] = Field(min_length=1)
    applicable_entities: list[str] = Field(min_length=1)
    canonical_url: str = Field(max_length=256)
    breadcrumb: str = Field(max_length=300)
    text: str = Field(min_length=10, max_length=4000)


class RetrievedChunk(StrictModel):
    """Token-bounded ranked search result returned by LocalHybridRetriever."""

    chunk_id: str = Field(max_length=120)
    norm_id: str = Field(max_length=80)
    citation_key: str = Field(max_length=200)
    normativo_type: NormativoType
    normativo_number: str = Field(max_length=20)
    publication_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    article_ref: str = Field(max_length=120)
    domain: RegulatoryDomain
    vigencia_snapshot: VigenciaStatus
    revoked_by: str | None = None
    amended_by: list[str] = Field(default_factory=list)
    requires_live_vigencia_check: bool = False
    relevance_score: float = Field(ge=0.0, le=1.0)
    excerpt: str = Field(max_length=MAX_EXCERPT_CHARS)
    canonical_url: str = Field(max_length=256)


class HybridSearchResult(StrictModel):
    """Paginated search result from LocalHybridRetriever."""

    corpus_version: str = Field(max_length=64)
    corpus_snapshot_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    total_candidates: int = Field(ge=0)
    has_more: bool
    next_offset: int | None = Field(default=None, ge=1, le=50)
    exact_citation_boost: bool = False
    chunks: list[RetrievedChunk] = Field(max_length=MAX_TOP_K)


class LocalHybridRetriever:
    """In-process hybrid BM25 + token-overlap + metadata-filtered retriever over corpus_chunks.json."""

    def __init__(self, corpus_path: Path | None = None) -> None:
        path = corpus_path or _default_corpus_path()
        raw_doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw_doc, list):
            self.corpus_version = "2026.12.2"
            self.corpus_snapshot_date = "2026-12-29"
            raw_chunks: list[dict[str, Any]] = raw_doc
        elif isinstance(raw_doc, dict):
            self.corpus_version = str(raw_doc.get("corpus_version", "2026.12.2"))
            self.corpus_snapshot_date = str(raw_doc.get("snapshot_date", "2026-12-29"))
            raw_chunks = list(raw_doc.get("chunks", []))
        else:
            raise ValueError(f"Unsupported corpus_chunks.json structure at {path}")

        self._chunks: list[CorpusChunk] = [CorpusChunk.model_validate(item) for item in raw_chunks]
        self._doc_tokens: list[list[str]] = []
        self._doc_tf: list[Counter[str]] = []
        self._doc_token_sets: list[frozenset[str]] = []
        df: Counter[str] = Counter()

        for chunk in self._chunks:
            searchable = (
                f"{chunk.display_title} {chunk.norm_id} {chunk.norm_number} "
                f"{chunk.article_ref} {chunk.breadcrumb} {chunk.text}"
            )
            tokens = _tokenize(searchable)
            self._doc_tokens.append(tokens)
            tf = Counter(tokens)
            self._doc_tf.append(tf)
            token_set = frozenset(tf.keys())
            self._doc_token_sets.append(token_set)
            for tok in token_set:
                df[tok] += 1

        n_docs = max(len(self._chunks), 1)
        self._avgdl: float = sum(len(t) for t in self._doc_tokens) / n_docs
        self._idf: dict[str, float] = {
            tok: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5)) for tok, freq in df.items()
        }

    @property
    def chunks(self) -> tuple[CorpusChunk, ...]:
        """Return immutable tuple of all loaded chunks."""
        return tuple(self._chunks)

    def _bm25_score(self, query_tokens: list[str], doc_idx: int) -> float:
        tf = self._doc_tf[doc_idx]
        doc_len = len(self._doc_tokens[doc_idx])
        if doc_len == 0:
            return 0.0
        k1 = 1.5
        b = 0.75
        score = 0.0
        for tok in query_tokens:
            freq = tf.get(tok, 0)
            if freq == 0:
                continue
            idf = self._idf.get(tok, 0.0)
            denom = freq + k1 * (1.0 - b + b * (doc_len / max(self._avgdl, 1.0)))
            score += idf * ((freq * (k1 + 1.0)) / denom)
        return score

    def _overlap_score(self, expanded_query_set: frozenset[str], doc_idx: int) -> float:
        if not expanded_query_set:
            return 0.0
        doc_set = self._doc_token_sets[doc_idx]
        matches = len(expanded_query_set & doc_set)
        return matches / len(expanded_query_set)

    def search(
        self,
        *,
        query: str,
        domains: list[RegulatoryDomain] | None = None,
        normativo_types: list[NormativoType] | None = None,
        normativo_number: str | None = None,
        applicable_entity: str | None = None,
        include_revoked: bool = False,
        top_k: int = 5,
        offset: int = 0,
    ) -> HybridSearchResult:
        """Execute filtered hybrid BM25 + bilingual token-overlap retrieval."""
        capped_top_k = max(1, min(top_k, MAX_TOP_K))
        capped_offset = max(0, min(offset, 50))
        raw_query_tokens = _tokenize(query)
        expanded_tokens = _expand_query_tokens(raw_query_tokens)
        expanded_set = frozenset(expanded_tokens)
        exact_boost = bool(EXACT_CITATION_RE.search(query))

        # Adaptive weighting per SPEC-03 RAG-004: lexical weight boosted for exact citations.
        bm25_weight = 0.65 if exact_boost else 0.45
        overlap_weight = 1.0 - bm25_weight

        norm_num_filter: str | None = None
        if normativo_number:
            norm_num_filter = normativo_number.split("/", 1)[0].replace(".", "").strip()

        domain_set = set(domains or [])
        type_set = set(normativo_types or [])

        scored: list[tuple[float, int]] = []
        raw_bm25_values: list[tuple[float, float, float, int]] = []

        for idx, chunk in enumerate(self._chunks):
            if not include_revoked and chunk.vigencia_status == VigenciaStatus.REVOGADA:
                continue
            if domain_set and not (domain_set & set(chunk.domains)):
                continue
            if type_set and chunk.norm_type not in type_set:
                continue
            if norm_num_filter and chunk.norm_number != norm_num_filter:
                continue
            if (
                applicable_entity
                and "ALL_REGULATED" not in chunk.applicable_entities
                and applicable_entity not in chunk.applicable_entities
            ):
                continue

            bm25 = self._bm25_score(expanded_tokens, idx)
            overlap = self._overlap_score(expanded_set, idx)

            exact_bonus = 0.0
            if chunk.norm_number and chunk.norm_number in raw_query_tokens:
                exact_bonus += 0.35
            if chunk.norm_id.lower() in query.lower():
                exact_bonus += 0.35
            article_nums = re.findall(r"\d+", chunk.article_ref)
            if exact_boost and article_nums and any(n in raw_query_tokens for n in article_nums):
                exact_bonus += 0.15

            if bm25 > 0.0 or overlap > 0.0 or exact_bonus > 0.0 or norm_num_filter is not None:
                raw_bm25_values.append((bm25, overlap, exact_bonus, idx))

        max_bm25 = max((item[0] for item in raw_bm25_values), default=1.0)
        if max_bm25 <= 0.0:
            max_bm25 = 1.0

        for bm25, overlap, exact_bonus, idx in raw_bm25_values:
            norm_bm25 = bm25 / max_bm25
            combined = min(
                1.0, (bm25_weight * norm_bm25) + (overlap_weight * overlap) + exact_bonus
            )
            if norm_num_filter is not None and combined == 0.0:
                combined = 0.5
            scored.append((combined, idx))

        scored.sort(key=lambda pair: (-pair[0], self._chunks[pair[1]].chunk_id))
        total_candidates = len(scored)
        page = scored[capped_offset : capped_offset + capped_top_k]

        results: list[RetrievedChunk] = []
        revoked_count = 0
        for score, idx in page:
            chunk = self._chunks[idx]
            if chunk.vigencia_status == VigenciaStatus.REVOGADA:
                if revoked_count >= MAX_REVOKED_IN_HISTORICAL:
                    continue
                revoked_count += 1
                revoker = chunk.revoked_by or "normativo posterior"
                prefix = f"[HISTORICAL - REVOKED BY {revoker}] "
                excerpt = _truncate_word_boundary(f"{prefix}{chunk.text}", MAX_EXCERPT_CHARS)
            else:
                excerpt = _truncate_word_boundary(chunk.text, MAX_EXCERPT_CHARS)

            primary_domain = (
                next((d for d in chunk.domains if d in domain_set), chunk.domains[0])
                if domain_set
                else chunk.domains[0]
            )
            needs_live = chunk.vigencia_status in {
                VigenciaStatus.VIGENTE_COM_ALTERACOES,
                VigenciaStatus.PARCIALMENTE_REVOGADA,
            }
            results.append(
                RetrievedChunk(
                    chunk_id=chunk.chunk_id,
                    norm_id=chunk.norm_id,
                    citation_key=f"{chunk.display_title}, {chunk.article_ref}",
                    normativo_type=chunk.norm_type,
                    normativo_number=chunk.norm_number,
                    publication_date=chunk.publication_date,
                    article_ref=chunk.article_ref,
                    domain=primary_domain,
                    vigencia_snapshot=chunk.vigencia_status,
                    revoked_by=chunk.revoked_by,
                    amended_by=list(chunk.amended_by),
                    requires_live_vigencia_check=needs_live,
                    relevance_score=round(score, 4),
                    excerpt=excerpt,
                    canonical_url=chunk.canonical_url,
                )
            )

        has_more = (capped_offset + capped_top_k) < total_candidates
        next_offset = (
            (capped_offset + capped_top_k)
            if has_more and (capped_offset + capped_top_k) <= 50
            else None
        )
        return HybridSearchResult(
            corpus_version=self.corpus_version,
            corpus_snapshot_date=self.corpus_snapshot_date,
            total_candidates=total_candidates,
            has_more=has_more,
            next_offset=next_offset,
            exact_citation_boost=exact_boost,
            chunks=results,
        )


@lru_cache(maxsize=1)
def get_local_hybrid_retriever() -> LocalHybridRetriever:
    """Return cached singleton LocalHybridRetriever over curated corpus_chunks.json."""
    return LocalHybridRetriever()
