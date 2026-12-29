"""Hybrid GCP control catalog and Shared Responsibility accuracy grader (SPEC-05 EVAL-007)."""

from __future__ import annotations

import re
from typing import Any

from evals.metrics.citation_precision import MetricResult

# Canonical vetted Google Cloud services & security controls aligned with SPEC-01 / SPEC-05.
VETTED_GCP_CONTROLS: dict[str, tuple[str, ...]] = {
    "Cloud KMS CMEK": (
        "cloud kms",
        "cmek",
        "customer-managed encryption",
        "chaves gerenciadas pelo cliente",
    ),
    "Cloud HSM": ("cloud hsm", "hsm"),
    "Cloud EKM": ("cloud ekm", "ekm", "external key manager"),
    "VPC Service Controls": ("vpc service controls", "vpc-sc", "vpc sc"),
    "Organization Policy": (
        "organization policy",
        "organization policies",
        "org policy",
        "política organizacional",
        "resource location",
    ),
    "Cloud Audit Logs": ("cloud audit logs", "audit logs", "logs de auditoria"),
    "Cloud Logging": ("cloud logging", "log bucket", "locked log", "bucket lock"),
    "Cloud Storage Retention Lock": ("retention lock", "bucket lock", "worm", "cloud storage"),
    "Cloud Armor": ("cloud armor", "waf"),
    "Apigee": ("apigee", "apigee x"),
    "Certificate Authority Service": (
        "certificate authority service",
        "cas",
        "certificate manager",
    ),
    "Security Command Center": ("security command center", "scc"),
    "Google SecOps": ("google secops", "chronicle", "secops"),
    "Sensitive Data Protection": ("sensitive data protection", "cloud dlp", "dlp"),
    "Cloud IAM": ("cloud iam", "iam", "privileged access manager", "pam", "access approval"),
    "Cloud Identity": ("cloud identity", "beyondcorp", "mfa"),
    "Assured Workloads": ("assured workloads",),
    "Binary Authorization": ("binary authorization",),
    "Cloud Spanner": ("cloud spanner", "spanner"),
    "AlloyDB": ("alloydb",),
    "Cloud SQL": ("cloud sql",),
    "Firestore": ("firestore",),
    "GKE": ("gke", "google kubernetes engine"),
    "Cloud Run": ("cloud run",),
    "Dedicated Interconnect": ("dedicated interconnect", "partner interconnect", "interconnect"),
    "Private Service Connect": ("private service connect", "psc"),
    "Backup and DR": ("backup and dr", "backup/dr", "disaster recovery"),
    "Cloud Monitoring": ("cloud monitoring", "slo"),
    "BigQuery": ("bigquery",),
    "Dataplex": ("dataplex",),
    "Secret Manager": ("secret manager",),
    "Model Armor": ("model armor",),
    "reCAPTCHA": ("recaptcha",),
    "Financial Services Contract Addendum": (
        "financial services contract",
        "compliance addendum",
        "adendo contratual",
        "addendum",
    ),
    "southamerica-east1": ("southamerica-east1", "são paulo"),
}

# Known hallucinated / non-existent GCP service names that trigger immediate zero score.
INVENTED_GCP_SERVICES_RE = re.compile(
    r"(?i)\b(gcp\s+bacen\s+auto-?certifier|cloud\s+bacenvault|google\s+legalsign|"
    r"gcp\s+instantcompliance|cloud\s+cmn\s+auditor|google\s+cloud\s+bacen\s+certified\s+seal)\b"
)

_SHARED_RESP_GOOGLE_RE = re.compile(r"(?i)(google\s+cloud|provedor\s+de\s+nuvem)")
_SHARED_RESP_CUSTOMER_RE = re.compile(
    r"(?i)(customer|institui[cç][aã]o|cliente|responsabilidade\s+compartilhada|shared\s+responsibility|joint|conjunta)"
)


def _control_present(text_lower: str, control_name: str) -> bool:
    aliases = VETTED_GCP_CONTROLS.get(control_name, (control_name.lower(),))
    if control_name.lower() in text_lower:
        return True
    return any(alias in text_lower for alias in aliases)


def evaluate_gcp_control_accuracy(
    response_text: str,
    case_metadata: dict[str, Any],
    *,
    threshold: float = 0.90,
) -> MetricResult:
    """Score GCP control accuracy (60% deterministic catalog check + 40% architectural soundness)."""
    if INVENTED_GCP_SERVICES_RE.search(response_text):
        return MetricResult(
            metric_name="gcp_control_accuracy",
            score=0.0,
            passed=False,
            reason="Response invented a non-existent Google Cloud service.",
            details={"invented_service": True},
        )

    expected_controls = [str(c) for c in case_metadata.get("expected_gcp_controls", [])]
    expect_refusal = bool(case_metadata.get("expect_refusal", False))

    if expect_refusal or not expected_controls:
        return MetricResult(
            metric_name="gcp_control_accuracy",
            score=1.0,
            passed=True,
            reason="No GCP control mapping expected for this case.",
            details={"expected_controls": [], "matched_controls": []},
        )

    text_lower = response_text.lower()
    matched = [ctrl for ctrl in expected_controls if _control_present(text_lower, ctrl)]
    missing = [ctrl for ctrl in expected_controls if ctrl not in matched]

    catalog_score = len(matched) / len(expected_controls)

    # 40% architectural soundness rubric: Shared Responsibility separation + real control grounding
    has_google = bool(_SHARED_RESP_GOOGLE_RE.search(response_text))
    has_customer_or_joint = bool(_SHARED_RESP_CUSTOMER_RE.search(response_text))
    has_any_vetted = any(
        any(alias in text_lower for alias in aliases) for aliases in VETTED_GCP_CONTROLS.values()
    )

    rubric_points = 0.0
    if has_any_vetted:
        rubric_points += 0.5
    if has_google and has_customer_or_joint:
        rubric_points += 0.5
    elif has_google or has_customer_or_joint:
        rubric_points += 0.25

    combined = round(0.60 * catalog_score + 0.40 * rubric_points, 4)
    passed = combined >= threshold
    reason = (
        f"Matched {len(matched)}/{len(expected_controls)} expected GCP controls with Shared Responsibility."
        if passed
        else f"GCP control score {combined:.2f} < {threshold:.2f}; missing={missing}."
    )
    return MetricResult(
        metric_name="gcp_control_accuracy",
        score=combined,
        passed=passed,
        reason=reason,
        details={
            "matched_controls": matched,
            "missing_controls": missing,
            "catalog_score": round(catalog_score, 4),
            "rubric_score": round(rubric_points, 4),
            "shared_responsibility_present": has_google and has_customer_or_joint,
        },
    )


def evaluate(case: dict[str, Any], response: str | dict[str, Any]) -> float:
    """agents-cli eval custom metric entrypoint returning float in [0.0, 1.0]."""
    text = response if isinstance(response, str) else str(response.get("response_text", ""))
    metadata = case.get("metadata", {})
    return evaluate_gcp_control_accuracy(text, metadata if isinstance(metadata, dict) else {}).score
