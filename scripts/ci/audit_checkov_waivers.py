#!/usr/bin/env python3
"""Audit Checkov inline suppression annotations against approved waiver governance.

Enforces SPEC-06 CICD-SEC-04:
- Every `# checkov:skip=<CHECK_ID>...` in `infra/terraform/` must match an active,
  non-expired waiver in `infra/policies/checkov-waivers.yaml` (max 90-day duration).
- Critical GCP security check IDs and all `CKV_SECRET_*` checks can never be waived.
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path
from typing import Any

import yaml

NON_WAIVABLE_CHECKS: frozenset[str] = frozenset(
    {
        "CKV_GCP_15",
        "CKV_GCP_28",
        "CKV_GCP_43",
        "CKV_GCP_60",
        "CKV_GCP_81",
        "CKV_GCP_84",
        "CKV_GCP_102",
        "CKV_GCP_114",
    }
)

NON_WAIVABLE_PREFIXES: tuple[str, ...] = ("CKV_SECRET_",)
MAX_WAIVER_DAYS = 90
SKIP_PATTERN = re.compile(r"#\s*checkov:skip\s*=\s*([A-Z0-9_]+)(?::(.*))?", re.IGNORECASE)
REQUIRED_WAIVER_FIELDS: tuple[str, ...] = (
    "check_id",
    "resource_address",
    "justification",
    "compensating_control",
    "expires_on",
)


def is_non_waivable(check_id: str) -> bool:
    """Return True if a Checkov check ID is permanently prohibited from suppression."""
    normalized = check_id.upper()
    if normalized in NON_WAIVABLE_CHECKS:
        return True
    return any(normalized.startswith(prefix) for prefix in NON_WAIVABLE_PREFIXES)


def load_waivers(waivers_file: Path, today: dt.date) -> tuple[list[dict[str, str]], list[str]]:
    """Load and validate waiver entries from YAML, returning (valid_waivers, errors)."""
    errors: list[str] = []
    if not waivers_file.is_file():
        return [], [f"Waiver registry file not found: {waivers_file}"]

    raw_data: Any = yaml.safe_load(waivers_file.read_text(encoding="utf-8"))
    if raw_data is None:
        return [], []
    if not isinstance(raw_data, dict):
        return [], [f"Waiver registry must be a YAML mapping: {waivers_file}"]

    waivers_raw = raw_data.get("waivers", [])
    if not isinstance(waivers_raw, list):
        return [], [f"'waivers' must be a YAML list in {waivers_file}"]

    valid_waivers: list[dict[str, str]] = []
    max_expiry = today + dt.timedelta(days=MAX_WAIVER_DAYS)

    for idx, entry in enumerate(waivers_raw):
        if not isinstance(entry, dict):
            errors.append(f"Waiver entry #{idx} must be a mapping.")
            continue

        missing = [
            field for field in REQUIRED_WAIVER_FIELDS if not str(entry.get(field, "")).strip()
        ]
        if missing:
            errors.append(f"Waiver entry #{idx} missing required fields: {', '.join(missing)}")
            continue

        check_id = str(entry["check_id"]).strip().upper()
        if is_non_waivable(check_id):
            errors.append(
                f"Waiver entry #{idx} attempts to waive non-waivable critical check '{check_id}'."
            )
            continue

        expires_raw = str(entry["expires_on"]).strip()
        try:
            expires_on = dt.date.fromisoformat(expires_raw)
        except ValueError:
            errors.append(
                f"Waiver entry #{idx} ({check_id}) has invalid ISO date expires_on='{expires_raw}'."
            )
            continue

        if expires_on < today:
            errors.append(
                f"Waiver entry #{idx} ({check_id}) expired on {expires_on.isoformat()}."
            )
            continue

        if expires_on > max_expiry:
            errors.append(
                f"Waiver entry #{idx} ({check_id}) exceeds {MAX_WAIVER_DAYS}-day maximum "
                f"(expires_on={expires_on.isoformat()}, max={max_expiry.isoformat()})."
            )
            continue

        valid_waivers.append(
            {
                "check_id": check_id,
                "resource_address": str(entry["resource_address"]).strip(),
                "justification": str(entry["justification"]).strip(),
                "compensating_control": str(entry["compensating_control"]).strip(),
                "expires_on": expires_on.isoformat(),
            }
        )

    return valid_waivers, errors


def scan_terraform_skips(
    terraform_dir: Path,
    repo_root: Path,
    active_waivers: list[dict[str, str]],
) -> list[str]:
    """Scan all Terraform files for inline checkov:skip comments and match against waivers."""
    errors: list[str] = []
    if not terraform_dir.is_dir():
        return [f"Terraform directory not found: {terraform_dir}"]

    for tf_file in sorted(terraform_dir.rglob("*.tf")):
        rel_path = tf_file.relative_to(repo_root).as_posix()
        lines = tf_file.read_text(encoding="utf-8").splitlines()
        for lineno, line in enumerate(lines, start=1):
            match = SKIP_PATTERN.search(line)
            if not match:
                continue
            check_id = match.group(1).upper()
            if is_non_waivable(check_id):
                errors.append(
                    f"{rel_path}:{lineno}: Prohibited skip for non-waivable check '{check_id}'."
                )
                continue

            matched = any(
                w["check_id"] == check_id
                and (
                    w["resource_address"] == rel_path
                    or w["resource_address"].startswith(f"{rel_path}:")
                )
                for w in active_waivers
            )
            if not matched:
                errors.append(
                    f"{rel_path}:{lineno}: Unauthorized checkov:skip={check_id}; "
                    "no matching active waiver in infra/policies/checkov-waivers.yaml."
                )

    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for Checkov waiver governance audit."""
    parser = argparse.ArgumentParser(description="Audit Checkov inline skip annotations.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path.cwd(),
        help="Path to the repository root.",
    )
    parser.add_argument(
        "--terraform-dir",
        type=Path,
        default=Path("infra/terraform"),
        help="Relative or absolute path to Terraform directory.",
    )
    parser.add_argument(
        "--waivers-file",
        type=Path,
        default=Path("infra/policies/checkov-waivers.yaml"),
        help="Relative or absolute path to Checkov waivers YAML registry.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    terraform_dir = (
        args.terraform_dir if args.terraform_dir.is_absolute() else repo_root / args.terraform_dir
    )
    waivers_file = (
        args.waivers_file if args.waivers_file.is_absolute() else repo_root / args.waivers_file
    )

    today = dt.datetime.now(tz=dt.UTC).date()
    active_waivers, errors = load_waivers(waivers_file, today)
    errors.extend(scan_terraform_skips(terraform_dir, repo_root, active_waivers))

    if errors:
        print("Checkov waiver audit FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Checkov waiver audit PASSED ({len(active_waivers)} active waiver(s), "
        "0 unauthorized skips)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
