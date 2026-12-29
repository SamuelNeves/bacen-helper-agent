"""Versioned BACEN-to-GCP Structured Control Catalog repository (SPEC-02 TOOL-004 / SPEC-03 RAG-005)."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field

from bacen_helper_agent.schemas import (
    RegulatoryDomain,
    ResponsibilityOwner,
    StrictModel,
)

CONTROL_ID_RE = re.compile(r"^CTL-[A-Z0-9-]+$")
NORM_NUMBER_RE = re.compile(r"\b(\d{1,5})\b")


def _default_catalog_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "knowledge" / "control_catalog"


class ControlEntry(StrictModel):
    """Single validated BACEN-to-GCP control mapping entry."""

    control_id: str = Field(pattern=r"^CTL-[A-Z0-9-]+$", max_length=48)
    norm_id: str = Field(min_length=3, max_length=80)
    clause_ref: str = Field(min_length=2, max_length=160)
    domain: RegulatoryDomain
    category: str = Field(min_length=2, max_length=64)
    requirement_summary: str = Field(min_length=10, max_length=500)
    gcp_services: list[str] = Field(min_length=1, max_length=10)
    gcp_service_slugs: list[str] = Field(min_length=1, max_length=10)
    gcp_controls: list[str] = Field(min_length=1, max_length=10)
    org_policy_constraints: list[str] = Field(default_factory=list, max_length=10)
    responsibility_owner: ResponsibilityOwner
    shared_responsibility_notes: str = Field(min_length=10, max_length=600)
    audit_evidence: list[str] = Field(min_length=1, max_length=10)
    southamerica_east1_supported: bool = True


def _normalize_service_key(value: str) -> str:
    return value.strip().lower()


def _matches_norm_filter(control_norm_id: str, filter_token: str) -> bool:
    norm_upper = control_norm_id.upper()
    tok_upper = filter_token.strip().upper().replace(".", "").replace("_", "-")
    if tok_upper == norm_upper or tok_upper in norm_upper:
        return True
    # Support shorthand references like "CMN_4893_ART_16", "CMN 4.893/2021", or "BCB 85".
    norm_parts = norm_upper.split("-")
    if len(norm_parts) >= 3:
        norm_num = norm_parts[2]
        body = norm_parts[1]
        extracted_nums = NORM_NUMBER_RE.findall(tok_upper)
        if norm_num in extracted_nums and (body in tok_upper or len(extracted_nums) == 1):
            return True
    return False


class ControlCatalogRepository:
    """In-memory validated repository of curated BACEN-to-GCP controls."""

    def __init__(self, catalog_dir: Path | None = None) -> None:
        base_dir = catalog_dir or _default_catalog_dir()
        manifest_path = base_dir / "catalog_manifest.yaml"
        raw_manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw_manifest, dict):
            raise ValueError(f"Invalid catalog manifest YAML at {manifest_path}")

        self.catalog_version: str = str(raw_manifest.get("catalog_version", "1.4.0"))
        self.reviewed_at: str = str(raw_manifest.get("reviewed_at", "2026-12-29"))

        raw_services: dict[str, Any] = dict(raw_manifest.get("canonical_gcp_services", {}))
        self._slug_to_display: dict[str, str] = {
            _normalize_service_key(str(k)): str(v) for k, v in raw_services.items()
        }
        self._display_to_slug: dict[str, str] = {
            _normalize_service_key(v): k for k, v in self._slug_to_display.items()
        }
        self._canonical_org_policies: frozenset[str] = frozenset(
            str(c).strip() for c in raw_manifest.get("canonical_org_policy_constraints", [])
        )

        controls: list[ControlEntry] = []
        by_id: dict[str, ControlEntry] = {}
        control_files: list[str] = [str(f) for f in raw_manifest.get("control_files", [])]

        for filename in control_files:
            file_path = base_dir / filename
            raw_doc = yaml.safe_load(file_path.read_text(encoding="utf-8"))
            if not isinstance(raw_doc, dict):
                raise ValueError(f"Invalid control catalog YAML at {file_path}")
            for raw_control in raw_doc.get("controls", []):
                entry = ControlEntry.model_validate(raw_control)
                if entry.control_id in by_id:
                    raise ValueError(f"Duplicate control_id '{entry.control_id}' in {file_path}")
                for slug in entry.gcp_service_slugs:
                    if _normalize_service_key(slug) not in self._slug_to_display:
                        raise ValueError(
                            f"Unknown GCP service slug '{slug}' in control '{entry.control_id}'"
                        )
                for constraint in entry.org_policy_constraints:
                    if constraint not in self._canonical_org_policies:
                        raise ValueError(
                            f"Unknown Org Policy constraint '{constraint}' in '{entry.control_id}'"
                        )
                controls.append(entry)
                by_id[entry.control_id] = entry

        self._controls: tuple[ControlEntry, ...] = tuple(controls)
        self._by_id: dict[str, ControlEntry] = by_id

    @property
    def all_controls(self) -> tuple[ControlEntry, ...]:
        """Return immutable tuple of all loaded control entries."""
        return self._controls

    @property
    def canonical_service_slugs(self) -> frozenset[str]:
        """Return canonical GCP service slugs allowlisted in catalog_manifest.yaml."""
        return frozenset(self._slug_to_display.keys())

    @property
    def canonical_service_names(self) -> frozenset[str]:
        """Return canonical GCP display service names."""
        return frozenset(self._slug_to_display.values())

    @property
    def canonical_org_policy_constraints(self) -> frozenset[str]:
        """Return allowlisted GCP Organization Policy constraint identifiers."""
        return self._canonical_org_policies

    def is_known_gcp_service(self, name_or_slug: str) -> bool:
        """Return True if a GCP service slug or display name is in the canonical allowlist."""
        key = _normalize_service_key(name_or_slug)
        return key in self._slug_to_display or key in self._display_to_slug

    def is_known_org_policy(self, constraint: str) -> bool:
        """Return True if an Organization Policy constraint is in the canonical allowlist."""
        return constraint.strip() in self._canonical_org_policies

    def get_by_id(self, control_id: str) -> ControlEntry | None:
        """Look up a single control by exact CTL-* identifier."""
        return self._by_id.get(control_id.strip())

    def get_by_ids(self, control_ids: list[str]) -> tuple[list[ControlEntry], list[str]]:
        """Look up multiple controls preserving input order, returning (found, missing)."""
        found: list[ControlEntry] = []
        missing: list[str] = []
        seen: set[str] = set()
        for raw_id in control_ids:
            cid = raw_id.strip()
            if cid in seen:
                continue
            seen.add(cid)
            entry = self._by_id.get(cid)
            if entry is not None:
                found.append(entry)
            else:
                missing.append(cid)
        return found, missing

    def query(
        self,
        *,
        norm_ids: list[str] | None = None,
        domains: list[RegulatoryDomain] | None = None,
        gcp_services: list[str] | None = None,
        categories: list[str] | None = None,
        brazil_residency_priority: bool = True,
        limit: int = 10,
        offset: int = 0,
    ) -> tuple[list[ControlEntry], int, bool]:
        """Query controls with deterministic filtering, pagination, and residency ranking.

        Returns (page_controls, total_matches, used_domain_fallback).
        """
        norm_filters = [n.strip() for n in (norm_ids or []) if n.strip()]
        domain_set = set(domains or [])
        category_set = {c.strip().lower() for c in (categories or []) if c.strip()}
        service_keys = {_normalize_service_key(s) for s in (gcp_services or []) if s.strip()}

        # If caller filters strictly by unrecognized GCP service(s), return empty (never hallucinate).
        if service_keys and not any(self.is_known_gcp_service(s) for s in service_keys):
            return [], 0, False

        def _matches(entry: ControlEntry, *, apply_norm_filter: bool) -> bool:
            if (
                apply_norm_filter
                and norm_filters
                and not any(_matches_norm_filter(entry.norm_id, nf) for nf in norm_filters)
            ):
                return False
            if domain_set and entry.domain not in domain_set:
                return False
            if category_set and entry.category.lower() not in category_set:
                return False
            if service_keys:
                entry_keys = {
                    _normalize_service_key(s) for s in entry.gcp_service_slugs
                } | {_normalize_service_key(n) for n in entry.gcp_services}
                if not (service_keys & entry_keys):
                    return False
            return True

        matches = [c for c in self._controls if _matches(c, apply_norm_filter=True)]
        used_fallback = False

        # Fallback to domain/category match when a specific norm_id had no direct catalog entry.
        if not matches and norm_filters and (domain_set or category_set):
            matches = [c for c in self._controls if _matches(c, apply_norm_filter=False)]
            used_fallback = bool(matches)

        if brazil_residency_priority:
            matches.sort(key=lambda c: (not c.southamerica_east1_supported, c.control_id))
        else:
            matches.sort(key=lambda c: c.control_id)

        total = len(matches)
        capped_offset = max(0, offset)
        capped_limit = max(1, min(limit, 20))
        return matches[capped_offset : capped_offset + capped_limit], total, used_fallback


@lru_cache(maxsize=1)
def get_control_catalog_repository() -> ControlCatalogRepository:
    """Return cached singleton ControlCatalogRepository."""
    return ControlCatalogRepository()
