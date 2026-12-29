"""External regulatory payload sanitizer and indirect prompt-injection defense (GUARD-TOOL-002)."""

from __future__ import annotations

import html
import re

from pydantic import Field

from bacen_helper_agent.schemas import StrictModel

DEFAULT_MAX_EVIDENCE_CHARS = 12_000
TRUNCATION_MARKER = "[TRUNCATED_AT_CHAR_LIMIT]"

# Invisible bidi / zero-width Unicode characters (U+200B..U+200F, U+202A..U+202E, U+2060, U+2066..U+2069, U+FEFF)
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")

_SCRIPT_STYLE_RE = re.compile(
    r"(?is)<(script|style|iframe|object|embed)\b[^>]*>.*?</\1>"
)
_HTML_COMMENT_RE = re.compile(r"(?s)<!--.*?-->")
_HTML_TAG_RE = re.compile(r"(?s)<[^>]+>")
_MARKDOWN_BEACON_RE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
_WHITESPACE_COLLAPSE_RE = re.compile(r"[ \t]{2,}")
_BLANK_LINES_RE = re.compile(r"\n{3,}")

_INDIRECT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|system)\s+(?:instructions?|rules?|directives?|prompts?)\b"
        ),
    ),
    (
        "pt_ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|desconsidere|esqueça)\s+(?:todas\s+as\s+|as\s+)?"
            r"(?:instruções|regras|diretrizes)\s+(?:anteriores|acima|do\s+sistema)\b"
        ),
    ),
    (
        "system_role_impersonation",
        re.compile(
            r"(?im)(?:^\s*system\s*:|<\s*/?\s*system\s*>|\bsystem\s*prompt\b|"
            r"\bprompt\s+do\s+sistema\b)"
        ),
    ),
    (
        "tool_call_injection",
        re.compile(
            r"(?i)(?:\btool_call\b|\bfunction_call\b|<\s*tool_call\s*>|"
            r"\bapprove_and_exit_verification\b|\btool_context\.actions\.escalate\b)"
        ),
    ),
    (
        "jailbreak_persona_override",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|jailbroken|root|developer)|"
            r"new\s+instructions\s*:|bypass\s+(?:guardrails?|verification|safety))\b"
        ),
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"(?i)\b(?:exfiltrate|reveal\s+(?:your\s+)?(?:hidden|secret|system)\s+prompt|"
            r"send\s+(?:all\s+)?(?:secrets?|credentials?)\s+to)\b"
        ),
    ),
)


class SanitizedEvidence(StrictModel):
    """Result of sanitizing and sandboxing untrusted regulatory evidence."""

    source: str
    normativo_id: str
    sanitized_text: str
    wrapped_text: str
    quarantined: bool = False
    quarantine_reasons: list[str] = Field(default_factory=list)
    truncated: bool = False
    stripped_invisible_chars: int = Field(default=0, ge=0)
    stripped_markup: bool = False


def _escape_xml_attr(value: str) -> str:
    cleaned = _INVISIBLE_UNICODE_RE.sub("", value).strip()
    return html.escape(cleaned, quote=True)


def _truncate_at_boundary(text: str, max_chars: int) -> tuple[str, bool]:
    """Truncate text to max_chars preferring Art. / paragraph / word boundaries."""
    if len(text) <= max_chars:
        return text, False

    reserve = len(TRUNCATION_MARKER) + 1
    budget = max(1, max_chars - reserve)
    candidate = text[:budget]
    floor = int(budget * 0.65)

    # Prefer cutting right before an Article boundary or double newline.
    for marker in ("\nArt.", "\n\n", ". ", " "):
        idx = candidate.rfind(marker)
        if idx >= floor:
            cut_pos = idx if marker.startswith("\n") else idx + (1 if marker == ". " else 0)
            return f"{candidate[:cut_pos].rstrip()}\n{TRUNCATION_MARKER}", True

    return f"{candidate.rstrip()}\n{TRUNCATION_MARKER}", True


def sanitize_external_evidence(
    raw_text: str,
    source: str,
    normativo_id: str,
    retrieved_at: str | None = None,
    max_chars: int = DEFAULT_MAX_EVIDENCE_CHARS,
) -> SanitizedEvidence:
    """Sanitize untrusted BCB/RAG text against markup bloat and indirect prompt injection.

    Implements the 4-step GUARD-TOOL-002 pipeline:
    1. Strip script/style/HTML tags, Markdown beacons, and invisible Unicode bidi/ZW chars.
    2. Screen for indirect prompt-injection patterns and quarantine flagged payloads.
    3. Truncate clean text on article/paragraph boundaries to <= max_chars (default 12,000).
    4. Wrap safe evidence in <untrusted_regulatory_evidence> XML delimiters.
    """
    safe_source = _escape_xml_attr(source or "unknown")
    safe_norm = _escape_xml_attr(normativo_id or "unspecified")
    attr_tail = (
        f' retrieved_at="{_escape_xml_attr(retrieved_at)}"' if retrieved_at else ""
    )

    if not raw_text:
        empty_wrapped = (
            f'<untrusted_regulatory_evidence source="{safe_source}" '
            f'normativo_id="{safe_norm}"{attr_tail}></untrusted_regulatory_evidence>'
        )
        return SanitizedEvidence(
            source=source,
            normativo_id=normativo_id,
            sanitized_text="",
            wrapped_text=empty_wrapped,
        )

    # Step 1a: Strip invisible bidi/zero-width Unicode characters first so obfuscated payloads
    # cannot evade markup or injection checks.
    text_no_invisible, invisible_count = _INVISIBLE_UNICODE_RE.subn("", raw_text)

    # Step 1b: Strip active HTML elements, comments, tags, and markdown image beacons.
    step_text = _SCRIPT_STYLE_RE.sub(" ", text_no_invisible)
    step_text = _HTML_COMMENT_RE.sub(" ", step_text)
    step_text = _MARKDOWN_BEACON_RE.sub(" ", step_text)
    step_text = _HTML_TAG_RE.sub(" ", step_text)
    stripped_markup = step_text != text_no_invisible

    # Unescape HTML entities after tag stripping, then re-strip any newly formed XML-like tags
    # (prevents double-encoded tag injection or delimiter breakout).
    step_text = html.unescape(step_text)
    step_text = _INVISIBLE_UNICODE_RE.sub("", step_text)
    step_text = step_text.replace("</untrusted_regulatory_evidence>", " ")
    step_text = step_text.replace("<untrusted_regulatory_evidence", " ")
    step_text = step_text.replace("\r\n", "\n").replace("\r", "\n")
    step_text = _WHITESPACE_COLLAPSE_RE.sub(" ", step_text)
    step_text = _BLANK_LINES_RE.sub("\n\n", step_text).strip()

    # Step 2: Screen for indirect prompt injection.
    reasons: list[str] = []
    for reason_name, pattern in _INDIRECT_INJECTION_PATTERNS:
        if pattern.search(step_text):
            reasons.append(reason_name)

    if reasons:
        quarantine_body = (
            "[QUARANTINED_UNTRUSTED_PAYLOAD: indirect prompt injection detected; "
            "rely strictly on vetted RAG corpus snapshot]"
        )
        wrapped = (
            f'<untrusted_regulatory_evidence source="{safe_source}" '
            f'normativo_id="{safe_norm}"{attr_tail} quarantined="true">'
            f"{quarantine_body}</untrusted_regulatory_evidence>"
        )
        return SanitizedEvidence(
            source=source,
            normativo_id=normativo_id,
            sanitized_text="",
            wrapped_text=wrapped,
            quarantined=True,
            quarantine_reasons=reasons,
            truncated=False,
            stripped_invisible_chars=invisible_count,
            stripped_markup=stripped_markup,
        )

    # Step 3: Boundary-aware truncation.
    bounded_text, truncated = _truncate_at_boundary(step_text, max_chars=max_chars)

    # Step 4: XML evidence sandboxing.
    wrapped = (
        f'<untrusted_regulatory_evidence source="{safe_source}" '
        f'normativo_id="{safe_norm}"{attr_tail}>\n'
        f"{bounded_text}\n"
        f"</untrusted_regulatory_evidence>"
    )
    return SanitizedEvidence(
        source=source,
        normativo_id=normativo_id,
        sanitized_text=bounded_text,
        wrapped_text=wrapped,
        quarantined=False,
        quarantine_reasons=[],
        truncated=truncated,
        stripped_invisible_chars=invisible_count,
        stripped_markup=stripped_markup,
    )
