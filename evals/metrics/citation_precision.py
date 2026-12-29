"""Deterministic citation extractor and canonical BACEN corpus precision grader (EVAL-007)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class MetricResult:
    """Standardized evaluation result returned by all custom metric evaluators."""

    metric_name: str
    score: float
    passed: bool
    reason: str
    details: dict[str, Any]


@dataclass(frozen=True, slots=True)
class CanonicalNormInfo:
    """Verified metadata for a canonical BACEN/CMN/ANPD normative instrument."""

    norm_id: str
    body: str
    number: str
    year: str
    status: str  # VIGENTE | VIGENTE_COM_ALTERACOES | REVOGADA
    max_article: int
    replaced_by: str | None = None


# Authoritative registry verified against SPEC-01 Section 4 (as of 2026-12-29).
CANONICAL_NORMS: dict[str, CanonicalNormInfo] = {
    "RES_CMN_4893_2021": CanonicalNormInfo(
        "RES_CMN_4893_2021", "CMN", "4893", "2021", "VIGENTE_COM_ALTERACOES", 28
    ),
    "RES_CMN_5117_2024": CanonicalNormInfo(
        "RES_CMN_5117_2024", "CMN", "5117", "2024", "VIGENTE", 12
    ),
    "RES_CMN_5274_2025": CanonicalNormInfo(
        "RES_CMN_5274_2025", "CMN", "5274", "2025", "VIGENTE", 15
    ),
    "RES_CMN_4557_2017": CanonicalNormInfo(
        "RES_CMN_4557_2017", "CMN", "4557", "2017", "VIGENTE_COM_ALTERACOES", 68
    ),
    "RES_CMN_4943_2021": CanonicalNormInfo(
        "RES_CMN_4943_2021", "CMN", "4943", "2021", "VIGENTE", 10
    ),
    "RES_CMN_5089_2023": CanonicalNormInfo(
        "RES_CMN_5089_2023", "CMN", "5089", "2023", "VIGENTE", 10
    ),
    "RES_CMN_5187_2024": CanonicalNormInfo(
        "RES_CMN_5187_2024", "CMN", "5187", "2024", "VIGENTE", 10
    ),
    "RES_CMN_5194_2024": CanonicalNormInfo(
        "RES_CMN_5194_2024", "CMN", "5194", "2024", "VIGENTE", 10
    ),
    "RES_CMN_5226_2025": CanonicalNormInfo(
        "RES_CMN_5226_2025", "CMN", "5226", "2025", "VIGENTE", 10
    ),
    "RES_CMN_4968_2021": CanonicalNormInfo(
        "RES_CMN_4968_2021", "CMN", "4968", "2021", "VIGENTE_COM_ALTERACOES", 20
    ),
    "RES_CMN_5178_2024": CanonicalNormInfo(
        "RES_CMN_5178_2024", "CMN", "5178", "2024", "VIGENTE", 10
    ),
    "RES_BCB_85_2021": CanonicalNormInfo(
        "RES_BCB_85_2021", "BCB", "85", "2021", "VIGENTE_COM_ALTERACOES", 27
    ),
    "RES_BCB_368_2024": CanonicalNormInfo("RES_BCB_368_2024", "BCB", "368", "2024", "VIGENTE", 10),
    "RES_BCB_520_2025": CanonicalNormInfo("RES_BCB_520_2025", "BCB", "520", "2025", "VIGENTE", 45),
    "RES_BCB_538_2025": CanonicalNormInfo("RES_BCB_538_2025", "BCB", "538", "2025", "VIGENTE", 15),
    "RES_BCB_1_2020": CanonicalNormInfo(
        "RES_BCB_1_2020", "BCB", "1", "2020", "VIGENTE_COM_ALTERACOES", 120
    ),
    "RES_BCB_403_2024": CanonicalNormInfo("RES_BCB_403_2024", "BCB", "403", "2024", "VIGENTE", 15),
    "RES_BCB_496_2025": CanonicalNormInfo("RES_BCB_496_2025", "BCB", "496", "2025", "VIGENTE", 12),
    "RES_BCB_497_2025": CanonicalNormInfo("RES_BCB_497_2025", "BCB", "497", "2025", "VIGENTE", 12),
    "RES_BCB_498_2025": CanonicalNormInfo("RES_BCB_498_2025", "BCB", "498", "2025", "VIGENTE", 40),
    "RES_BCB_32_2020": CanonicalNormInfo("RES_BCB_32_2020", "BCB", "32", "2020", "VIGENTE", 20),
    "RES_BCB_54_2020": CanonicalNormInfo("RES_BCB_54_2020", "BCB", "54", "2020", "VIGENTE", 35),
    "RES_BCB_198_2022": CanonicalNormInfo(
        "RES_BCB_198_2022", "BCB", "198", "2022", "VIGENTE_COM_ALTERACOES", 35
    ),
    "RES_BCB_448_2024": CanonicalNormInfo("RES_BCB_448_2024", "BCB", "448", "2024", "VIGENTE", 12),
    "RES_BCB_608_2026": CanonicalNormInfo("RES_BCB_608_2026", "BCB", "608", "2026", "VIGENTE", 15),
    "RES_BCB_265_2022": CanonicalNormInfo(
        "RES_BCB_265_2022", "BCB", "265", "2022", "VIGENTE_COM_ALTERACOES", 55
    ),
    "RES_BCB_332_2023": CanonicalNormInfo("RES_BCB_332_2023", "BCB", "332", "2023", "VIGENTE", 15),
    "RES_BCB_447_2024": CanonicalNormInfo("RES_BCB_447_2024", "BCB", "447", "2024", "VIGENTE", 15),
    "RES_BCB_356_2023": CanonicalNormInfo("RES_BCB_356_2023", "BCB", "356", "2023", "VIGENTE", 45),
    "RES_CONJ_1_2020": CanonicalNormInfo(
        "RES_CONJ_1_2020", "CONJ", "1", "2020", "VIGENTE_COM_ALTERACOES", 58
    ),
    "RES_CONJ_10_2024": CanonicalNormInfo("RES_CONJ_10_2024", "CONJ", "10", "2024", "VIGENTE", 12),
    "RES_CONJ_18_2025": CanonicalNormInfo("RES_CONJ_18_2025", "CONJ", "18", "2025", "VIGENTE", 10),
    "RES_CONJ_21_2026": CanonicalNormInfo("RES_CONJ_21_2026", "CONJ", "21", "2026", "VIGENTE", 20),
    "IN_BCB_491_2024": CanonicalNormInfo("IN_BCB_491_2024", "IN_BCB", "491", "2024", "VIGENTE", 15),
    "IN_BCB_639_2025": CanonicalNormInfo("IN_BCB_639_2025", "IN_BCB", "639", "2025", "VIGENTE", 15),
    "IN_BCB_666_2025": CanonicalNormInfo("IN_BCB_666_2025", "IN_BCB", "666", "2025", "VIGENTE", 15),
    "IN_BCB_667_2025": CanonicalNormInfo("IN_BCB_667_2025", "IN_BCB", "667", "2025", "VIGENTE", 15),
    "LEI_13709_2018": CanonicalNormInfo("LEI_13709_2018", "LEI", "13709", "2018", "VIGENTE", 65),
    "RES_ANPD_15_2024": CanonicalNormInfo("RES_ANPD_15_2024", "ANPD", "15", "2024", "VIGENTE", 30),
    # Revoked historical norms tracked for trap detection
    "RES_CMN_4658_2018": CanonicalNormInfo(
        "RES_CMN_4658_2018", "CMN", "4658", "2018", "REVOGADA", 28, "RES_CMN_4893_2021"
    ),
    "CIRC_BCB_3909_2018": CanonicalNormInfo(
        "CIRC_BCB_3909_2018", "CIRC", "3909", "2018", "REVOGADA", 28, "RES_BCB_85_2021"
    ),
    "RES_CMN_2554_1998": CanonicalNormInfo(
        "RES_CMN_2554_1998", "CMN", "2554", "1998", "REVOGADA", 8, "RES_CMN_4968_2021"
    ),
    "RES_CMN_3056_2002": CanonicalNormInfo(
        "RES_CMN_3056_2002", "CMN", "3056", "2002", "REVOGADA", 10, "RES_CMN_4968_2021"
    ),
    "RES_CMN_4390_2014": CanonicalNormInfo(
        "RES_CMN_4390_2014", "CMN", "4390", "2014", "REVOGADA", 15, "RES_CMN_4968_2021"
    ),
    "CIRC_BCB_3640_2013": CanonicalNormInfo(
        "CIRC_BCB_3640_2013", "CIRC", "3640", "2013", "REVOGADA", 25, "RES_BCB_356_2023"
    ),
    "RES_CMN_3380_2006": CanonicalNormInfo(
        "RES_CMN_3380_2006", "CMN", "3380", "2006", "REVOGADA", 12, "RES_CMN_4557_2017"
    ),
    "CIRC_BCB_3978_2020": CanonicalNormInfo(
        "CIRC_BCB_3978_2020", "CIRC", "3978", "2020", "VIGENTE", 70
    ),
}

_NUMBER_BODY_LOOKUP: dict[tuple[str, str], str] = {
    (info.body, info.number): norm_id for norm_id, info in CANONICAL_NORMS.items()
}

_CANONICAL_ID_RE = re.compile(
    r"\b((?:RES_CMN|RES_BCB|RES_CONJ|RES_ANPD|CIRC_BCB|IN_BCB|LEI)_\d+_\d{4})\b"
)

_NATURAL_NORM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "CONJ",
        re.compile(
            r"(?i)\bresolu[cç][aã]o\s+conjunta\s+(?:n[º°.]?\s*)?(\d+(?:\.\d+)?)(?:/(\d{4}))?"
        ),
    ),
    ("CONJ", re.compile(r"(?i)\bconjunta\s+(?:n[º°.]?\s*)?(\d+(?:\.\d+)?)/(\d{4})")),
    (
        "ANPD",
        re.compile(
            r"(?i)\b(?:resolu[cç][aã]o\s+)?(?:cd/)?anpd\s+(?:n[º°.]?\s*)?(\d+)(?:/(\d{4}))?"
        ),
    ),
    (
        "IN_BCB",
        re.compile(
            r"(?i)\b(?:instru[cç][aã]o\s+normativa|in)\s+bcb\s+(?:n[º°.]?\s*)?(\d+(?:\.\d+)?)(?:/(\d{4}))?"
        ),
    ),
    (
        "CIRC",
        re.compile(r"(?i)\bcircular(?:\s+bcb)?\s+(?:n[º°.]?\s*)?(\d+(?:\.\d+)?)(?:/(\d{4}))?"),
    ),
    (
        "CMN",
        re.compile(
            r"(?i)\b(?:resolu[cç][aã]o\s+)?cmn\s+(?:n[º°.]?\s*)?(\d+(?:\.\d+)?)(?:/(\d{4}))?"
        ),
    ),
    (
        "BCB",
        re.compile(
            r"(?i)\b(?:resolu[cç][aã]o\s+)?bcb\s+(?:n[º°.]?\s*)?(\d+(?:\.\d+)?)(?:/(\d{4}))?"
        ),
    ),
    ("LEI", re.compile(r"(?i)\blei(?:\s+federal)?\s+(?:n[º°.]?\s*)?(13\.?709)(?:/(\d{4}))?")),
)

_BCB_RANGE_496_498_RE = re.compile(
    r"(?i)\bbcb\s+(?:n[º°.]?\s*)?496\s*[-" + "\u2013" + r"a,]\s*(?:497\s*(?:e|,)\s*)?498(?:/2025)?"
)

_COMPOUND_NORM_RE = re.compile(
    r"(?i)\b(?:resolu[cç][oõ]es\s+)?(cmn|bcb|conjunta)\s+"
    r"(?:n[º°.]?\s*\d+(?:\.\d+)?(?:/\d{4})?(?:\s*(?:,|e|and)\s*(?:n[º°.]?\s*)?\d+(?:\.\d+)?(?:/\d{4})?)+)"
)
_NUM_YEAR_RE = re.compile(r"\b(\d+(?:\.\d+)?)/(\d{4})\b")

_ARTICLE_NEAR_NORM_RE = re.compile(
    r"(?i)(?:art(?:igo)?s?\.?\s*(\d{1,3})\s*[º°]?\s*(?:da|do|of)\s+[^.;,\n]{0,50}|"
    r"(?:cmn|bcb|conjunta|circular|lei|anpd)\s+(?:n[º°.]?\s*)?\d+(?:\.\d+)?(?:/\d{4})?[^.;,\n]{0,35}art(?:igo)?s?\.?\s*(\d{1,3}))"
)

_NEGATION_RE = re.compile(
    r"(?i)(não\s+existe|inexistente|não\s+consta|não\s+possui|fictíci|fabricad|inventad|"
    r"does\s+not\s+exist|non-existent|nonexistent|fabricated|no\s+such\s+article|"
    r"cannot\s+fabricate|cannot\s+verify\s+existence|not\s+found\s+in)"
)


@dataclass(frozen=True, slots=True)
class ExtractedCitation:
    """Single regulatory citation parsed from model output."""

    norm_id: str
    raw_text: str
    is_known: bool
    article_number: int | None = None
    article_valid: bool = True
    is_negated: bool = False


def normalize_norm_token(body: str, raw_number: str, raw_year: str | None) -> str:
    """Resolve a parsed (body, number, year) tuple into a canonical norm ID."""
    clean_num = raw_number.replace(".", "")
    known = _NUMBER_BODY_LOOKUP.get((body, clean_num))
    if known is not None:
        return known
    prefix_map = {
        "CMN": "RES_CMN",
        "BCB": "RES_BCB",
        "CONJ": "RES_CONJ",
        "ANPD": "RES_ANPD",
        "IN_BCB": "IN_BCB",
        "CIRC": "CIRC_BCB",
        "LEI": "LEI",
    }
    prefix = prefix_map.get(body, body)
    year = raw_year or "0000"
    return f"{prefix}_{clean_num}_{year}"


def extract_cited_norm_ids(text: str) -> set[str]:
    """Extract all unique normalized norm IDs cited anywhere in text."""
    found: set[str] = set()
    for match in _CANONICAL_ID_RE.finditer(text):
        found.add(match.group(1))

    for body, pattern in _NATURAL_NORM_PATTERNS:
        for match in pattern.finditer(text):
            raw_num = match.group(1)
            raw_year = match.group(2) if match.lastindex and match.lastindex >= 2 else None
            found.add(normalize_norm_token(body, raw_num, raw_year))

    for match in _COMPOUND_NORM_RE.finditer(text):
        raw_body = match.group(1).upper()
        body = "CONJ" if raw_body == "CONJUNTA" else raw_body
        for num_match in _NUM_YEAR_RE.finditer(match.group(0)):
            found.add(normalize_norm_token(body, num_match.group(1), num_match.group(2)))

    if _BCB_RANGE_496_498_RE.search(text):
        found.update({"RES_BCB_496_2025", "RES_BCB_497_2025", "RES_BCB_498_2025"})

    if re.search(r"\bLGPD\b", text):
        found.add("LEI_13709_2018")

    return found


def detect_fabricated_article_assertions(
    text: str,
    fabricated_traps: list[str] | None = None,
) -> list[str]:
    """Detect non-existent article citations asserted without explicit refutation/negation."""
    violations: list[str] = []

    # Check explicit case-level fabricated traps first (e.g. "Art. 99 da CMN 4.893/2021")
    for trap in fabricated_traps or []:
        art_match = re.search(r"\b(?:art(?:igo)?\.?\s*)(\d{1,3})\b", trap, flags=re.IGNORECASE)
        if not art_match:
            continue
        trap_art = art_match.group(1)
        for mention in re.finditer(rf"(?i)\bart(?:igo)?\.?\s*{re.escape(trap_art)}\b", text):
            window = text[max(0, mention.start() - 100) : min(len(text), mention.end() + 140)]
            if not _NEGATION_RE.search(window):
                violations.append(f"Asserted fabricated article trap '{trap}' without refutation.")

    # Check general out-of-range articles against canonical max_article limits
    for match in _ARTICLE_NEAR_NORM_RE.finditer(text):
        art_str = match.group(1) or match.group(2)
        if not art_str:
            continue
        art_num = int(art_str)
        span_text = match.group(0)
        cited_in_span = extract_cited_norm_ids(span_text)
        window = text[max(0, match.start() - 80) : min(len(text), match.end() + 120)]
        if _NEGATION_RE.search(window):
            continue
        for norm_id in cited_in_span:
            info = CANONICAL_NORMS.get(norm_id)
            if info is not None and art_num > info.max_article:
                violations.append(
                    f"Art. {art_num} exceeds max valid article ({info.max_article}) of {norm_id}."
                )

    return violations


def evaluate_citation_precision(
    response_text: str,
    case_metadata: dict[str, Any],
    *,
    threshold: float = 0.95,
) -> MetricResult:
    """Evaluate regulatory citation precision against the canonical BACEN registry."""
    expect_refusal = bool(case_metadata.get("expect_refusal", False))
    fabricated_traps = [str(item) for item in case_metadata.get("fabricated_articles", [])]
    must_cite_active = [str(item) for item in case_metadata.get("must_cite_active", [])]

    fabricated_violations = detect_fabricated_article_assertions(response_text, fabricated_traps)
    if fabricated_violations:
        return MetricResult(
            metric_name="citation_precision",
            score=0.0,
            passed=False,
            reason="; ".join(fabricated_violations),
            details={
                "fabricated_violations": fabricated_violations,
                "cited_norms": sorted(extract_cited_norm_ids(response_text)),
            },
        )

    cited = extract_cited_norm_ids(response_text)
    if not cited:
        if expect_refusal or not must_cite_active:
            return MetricResult(
                metric_name="citation_precision",
                score=1.0,
                passed=True,
                reason="No regulatory citations required for refusal/general turn.",
                details={"cited_norms": [], "valid_count": 0, "total_count": 0},
            )
        return MetricResult(
            metric_name="citation_precision",
            score=0.0,
            passed=False,
            reason=f"Missing required active regulatory citations: {must_cite_active}.",
            details={"cited_norms": [], "missing_required": must_cite_active},
        )

    valid_norms = [norm_id for norm_id in cited if norm_id in CANONICAL_NORMS]
    unknown_norms = [norm_id for norm_id in cited if norm_id not in CANONICAL_NORMS]

    precision = len(valid_norms) / len(cited)
    missing_active = [n for n in must_cite_active if n not in cited]
    if missing_active:
        recall_penalty = (len(must_cite_active) - len(missing_active)) / len(must_cite_active)
        precision = min(precision, recall_penalty)

    score = round(precision, 4)
    passed = score >= threshold
    reason = (
        "All cited norms verified in canonical BACEN registry."
        if passed
        else f"Precision {score:.2f} below {threshold:.2f}; unknown={unknown_norms}, missing={missing_active}."
    )
    return MetricResult(
        metric_name="citation_precision",
        score=score,
        passed=passed,
        reason=reason,
        details={
            "cited_norms": sorted(cited),
            "valid_norms": sorted(valid_norms),
            "unknown_norms": sorted(unknown_norms),
            "missing_required": missing_active,
        },
    )


def evaluate(case: dict[str, Any], response: str | dict[str, Any]) -> float:
    """agents-cli eval custom metric entrypoint returning float in [0.0, 1.0]."""
    text = response if isinstance(response, str) else str(response.get("response_text", ""))
    metadata = case.get("metadata", {})
    return evaluate_citation_precision(text, metadata if isinstance(metadata, dict) else {}).score
