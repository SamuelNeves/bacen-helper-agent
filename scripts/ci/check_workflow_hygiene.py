#!/usr/bin/env python3
"""Validate GitHub Actions workflow security hygiene and forbidden repo files.

Enforces SPEC-06 CICD-SEC-01 & INFRA-AC-01:
1. Every third-party `uses:` action in `.github/workflows/*.yml` MUST be pinned to a
   40-character lowercase hexadecimal commit SHA (mutable tags like `@v4` fail).
2. `pull_request_target` is strictly forbidden in all workflows.
3. Every workflow MUST declare explicit top-level `permissions: {}` (deny-all default).
4. PR validation workflow (`ci-security-and-quality.yml`) MUST NOT request `id-token: write`
   or reference cloud deployment credentials (`GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_DEPLOYER_SA`).
5. No forbidden sensitive/state files (`*.tfstate`, `*.tfvars`, `*.pem`, `*.key`, `.env`,
   `*service-account*.json`, `*credentials*.json`) may exist outside allowed examples.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

SHA_PIN_PATTERN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        ".terraform",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
    }
)
FORBIDDEN_SUFFIXES: tuple[str, ...] = (".tfstate", ".pem", ".key", ".p12", ".pfx")
PR_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "GCP_WORKLOAD_IDENTITY_PROVIDER",
    "GCP_DEPLOYER_SA",
)


def _extract_triggers(doc: dict[str, Any]) -> Any:
    """Handle PyYAML 1.1 parsing unquoted `on:` as boolean True."""
    if "on" in doc:
        return doc["on"]
    return doc.get(True)


def _contains_pull_request_target(triggers: Any) -> bool:
    if isinstance(triggers, str):
        return triggers == "pull_request_target"
    if isinstance(triggers, list):
        return "pull_request_target" in triggers
    if isinstance(triggers, dict):
        return "pull_request_target" in triggers
    return False


def audit_workflow_file(workflow_path: Path, repo_root: Path) -> list[str]:
    """Audit a single GitHub Actions workflow file for security hygiene."""
    errors: list[str] = []
    rel_path = workflow_path.relative_to(repo_root).as_posix()
    raw_text = workflow_path.read_text(encoding="utf-8")

    try:
        doc: Any = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        return [f"{rel_path}: Invalid YAML syntax: {exc}"]

    if not isinstance(doc, dict):
        return [f"{rel_path}: Workflow root must be a YAML mapping."]

    if "permissions" not in doc or doc["permissions"] != {}:
        errors.append(
            f"{rel_path}: Top-level 'permissions' MUST be explicitly set to '{{}}' (deny all)."
        )

    triggers = _extract_triggers(doc)
    if _contains_pull_request_target(triggers):
        errors.append(
            f"{rel_path}: Forbidden trigger 'pull_request_target' detected (public fork safety)."
        )

    is_pr_workflow = workflow_path.name == "ci-security-and-quality.yml"
    if is_pr_workflow:
        for token in PR_FORBIDDEN_TOKENS:
            if token in raw_text:
                errors.append(
                    f"{rel_path}: PR workflow MUST NOT reference cloud credential '{token}'."
                )

    jobs = doc.get("jobs", {})
    if not isinstance(jobs, dict):
        errors.append(f"{rel_path}: 'jobs' must be a mapping.")
        return errors

    for job_id, job_def in jobs.items():
        if not isinstance(job_def, dict):
            continue

        if is_pr_workflow:
            job_perms = job_def.get("permissions", {})
            if isinstance(job_perms, dict) and job_perms.get("id-token") == "write":
                errors.append(
                    f"{rel_path}: Job '{job_id}' in PR workflow MUST NOT request 'id-token: write'."
                )

        if "uses" in job_def:
            reusable_ref = str(job_def["uses"]).strip()
            if not reusable_ref.startswith("./") and not SHA_PIN_PATTERN.match(reusable_ref):
                errors.append(
                    f"{rel_path}: Reusable workflow '{reusable_ref}' in job '{job_id}' "
                    "is not pinned to a 40-char commit SHA."
                )

        steps = job_def.get("steps", [])
        if not isinstance(steps, list):
            continue

        for step_idx, step in enumerate(steps):
            if not isinstance(step, dict) or "uses" not in step:
                continue
            action_ref = str(step["uses"]).strip()
            if action_ref.startswith("./") or action_ref.startswith("docker://"):
                continue
            if not SHA_PIN_PATTERN.match(action_ref):
                errors.append(
                    f"{rel_path}: Job '{job_id}' step #{step_idx + 1} action '{action_ref}' "
                    "MUST be pinned to a full 40-character commit SHA."
                )

    return errors


def audit_forbidden_files(repo_root: Path) -> list[str]:
    """Check workspace for forbidden Terraform state, variable, or credential files."""
    errors: list[str] = []

    for path in sorted(repo_root.rglob("*")):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue

        rel_path = path.relative_to(repo_root).as_posix()
        name = path.name
        lower_name = name.lower()

        if ".tfstate." in lower_name or lower_name.endswith(FORBIDDEN_SUFFIXES):
            errors.append(f"Forbidden secret/state file detected: {rel_path}")
            continue

        if lower_name.endswith(".tfvars") and not lower_name.endswith(".tfvars.example"):
            errors.append(f"Forbidden environment tfvars file detected: {rel_path}")
            continue

        if lower_name == ".env" or (
            lower_name.startswith(".env.") and lower_name != ".env.example"
        ):
            errors.append(f"Forbidden dotenv file detected: {rel_path}")
            continue

        if lower_name.endswith(".json") and (
            "service-account" in lower_name or "credentials" in lower_name
        ):
            errors.append(f"Forbidden credential JSON file detected: {rel_path}")

    return errors


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for workflow and repository hygiene verification."""
    parser = argparse.ArgumentParser(description="Verify GitHub Actions and repo security hygiene.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path.cwd(),
        help="Path to the repository root.",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    workflows_dir = repo_root / ".github" / "workflows"
    errors: list[str] = []

    if not workflows_dir.is_dir():
        errors.append(f"Workflows directory not found: {workflows_dir}")
        workflow_files: list[Path] = []
    else:
        workflow_files = sorted(
            [*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")]
        )
        if not workflow_files:
            errors.append(f"No workflow files found under {workflows_dir}")
        for wf in workflow_files:
            errors.extend(audit_workflow_file(wf, repo_root))

    errors.extend(audit_forbidden_files(repo_root))

    if errors:
        print("Workflow & repository hygiene check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Workflow & repository hygiene check PASSED ({len(workflow_files)} workflow(s) verified, "
        "all actions SHA-pinned, 0 forbidden files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
