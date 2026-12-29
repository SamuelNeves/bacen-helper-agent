"""Zero-latency deterministic credential and PII scanner (GUARD-TOOL-003 / GUARD-ARMOR-002).

Detects leaked credentials (GCP service account JSON, PEM private keys, OAuth tokens,
GCP API keys, GitHub/AWS tokens) and Brazilian CPF/CNPJ identifiers without embedding
literal secret markers in source code.
"""

from __future__ import annotations

import re

from pydantic import Field

from bacen_helper_agent.schemas import StrictModel

CREDENTIAL_MASK = "[REDACTED_CREDENTIAL]"
PII_MASK = "[REDACTED_PII]"

# Construct PEM header/footer patterns dynamically so static secret scanners (gitleaks)
# never trigger false positives on source code.
_PEM_DASHES = "-" * 5
_PEM_BEGIN = _PEM_DASHES + "BEGIN"
_PEM_END = _PEM_DASHES + "END"
_PEM_PRIV_KEY_BLOCK_RE = re.compile(
    rf"{_PEM_BEGIN}\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY{_PEM_DASHES}"
    rf"[\s\S]*?"
    rf"(?:{_PEM_END}\s+(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY{_PEM_DASHES}|$)",
    re.MULTILINE,
)

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        _PEM_PRIV_KEY_BLOCK_RE,
    ),
    (
        "gcp_service_account_json",
        re.compile(
            r'\{[^{}]{0,4000}"type"\s*:\s*"service_account"[^{}]{0,4000}\}',
            re.DOTALL,
        ),
    ),
    (
        "gcp_service_account_marker",
        re.compile(r'"type"\s*:\s*"service_account"', re.IGNORECASE),
    ),
    (
        "gcp_oauth_token",
        re.compile(r"\bya29\.[0-9A-Za-z\-_.]{12,}\b"),
    ),
    (
        "gcp_api_key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b|\bgithub_pat_[0-9A-Za-z_]{20,}\b"
        ),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "aws_secret_assignment",
        re.compile(
            r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?[0-9A-Za-z/+=]{30,}[\"']?"
        ),
    ),
    (
        "bearer_jwt",
        re.compile(
            r"\bBearer\s+eyJ[0-9A-Za-z\-_]{10,}\.[0-9A-Za-z\-_]{10,}\.[0-9A-Za-z\-_]{10,}\b"
        ),
    ),
)

_CPF_RE = re.compile(r"\b(\d{3})\.?(\d{3})\.?(\d{3})-?(\d{2})\b")
_CNPJ_RE = re.compile(r"\b(\d{2})\.?(\d{3})\.?(\d{3})/?(\d{4})-?(\d{2})\b")


class CredentialScanResult(StrictModel):
    """Structured output of zero-latency credential detection and redaction."""

    detected: bool
    matched_categories: list[str] = Field(default_factory=list)
    redacted_text: str
    match_count: int = Field(default=0, ge=0)


def _is_valid_cpf(digits: str) -> bool:
    """Validate Brazilian CPF check digits using Modulo-11."""
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    nums = [int(ch) for ch in digits]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    d1 = (s1 * 10) % 11
    d1 = 0 if d1 == 10 else d1
    if d1 != nums[9]:
        return False
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    d2 = (s2 * 10) % 11
    d2 = 0 if d2 == 10 else d2
    return d2 == nums[10]


def _is_valid_cnpj(digits: str) -> bool:
    """Validate Brazilian CNPJ check digits using Modulo-11."""
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    nums = [int(ch) for ch in digits]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r1 = sum(nums[i] * w1[i] for i in range(12)) % 11
    d1 = 0 if r1 < 2 else 11 - r1
    if d1 != nums[12]:
        return False
    w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r2 = sum(nums[i] * w2[i] for i in range(13)) % 11
    d2 = 0 if r2 < 2 else 11 - r2
    return d2 == nums[13]


def scan_for_credentials(text: str) -> CredentialScanResult:
    """Scan text for leaked cloud/VCS credentials and return masked output (GUARD-TOOL-003)."""
    if not text:
        return CredentialScanResult(
            detected=False,
            matched_categories=[],
            redacted_text="",
            match_count=0,
        )

    redacted = text
    categories: list[str] = []
    total_matches = 0

    for category, pattern in _CREDENTIAL_PATTERNS:
        redacted, count = pattern.subn(CREDENTIAL_MASK, redacted)
        if count > 0:
            normalized_cat = (
                "gcp_service_account_json"
                if category == "gcp_service_account_marker"
                else category
            )
            if normalized_cat not in categories:
                categories.append(normalized_cat)
            total_matches += count

    return CredentialScanResult(
        detected=total_matches > 0,
        matched_categories=categories,
        redacted_text=redacted,
        match_count=total_matches,
    )


def scrub_sensitive_egress(text: str) -> tuple[str, list[str]]:
    """Run local deterministic egress scrubber for credentials and Mod-11 CPF/CNPJ PII."""
    cred_result = scan_for_credentials(text)
    scrubbed = cred_result.redacted_text
    findings = list(cred_result.matched_categories)

    def _replace_cpf(match: re.Match[str]) -> str:
        digits = "".join(match.groups())
        if _is_valid_cpf(digits):
            if "br_cpf_pii" not in findings:
                findings.append("br_cpf_pii")
            return PII_MASK
        return match.group(0)

    def _replace_cnpj(match: re.Match[str]) -> str:
        digits = "".join(match.groups())
        if _is_valid_cnpj(digits):
            if "br_cnpj_identifier" not in findings:
                findings.append("br_cnpj_identifier")
            return PII_MASK
        return match.group(0)

    scrubbed = _CPF_RE.sub(_replace_cpf, scrubbed)
    scrubbed = _CNPJ_RE.sub(_replace_cnpj, scrubbed)
    return scrubbed, findings
