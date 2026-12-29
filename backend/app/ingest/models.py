"""Canonical finding models and cross-scanner deduplication logic."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime


@dataclass
class RawScannerFinding:
    scanner: str  # "trivy" | "grype" | "nessus"
    asset_id: str
    cve_id: str
    package: str
    installed_version: str
    fixed_version: str | None = None
    title: str = ""
    scanner_cvss: float | None = None
    scanner_vector: str = ""
    seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class DeduplicatedFinding:
    dedupe_key: str
    asset_id: str
    cve_id: str
    package: str
    installed_version: str
    fixed_version: str | None
    title: str
    scanner_cvss: float | None
    scanner_vector: str
    reported_by: list[str]
    raw_sightings: int
    first_seen: datetime
    last_seen: datetime


def make_dedupe_key(asset_id: str, cve_id: str, package: str, installed_version: str) -> str:
    return (
        f"{asset_id.strip().lower()}::"
        f"{cve_id.strip().upper()}::"
        f"{package.strip().lower()}::"
        f"{installed_version.strip()}"
    )


def make_finding_id(scan_slug: str, dedupe_key: str) -> str:
    digest = hashlib.sha256(f"{scan_slug}::{dedupe_key}".encode()).hexdigest()[:12]
    return f"fnd-{digest}"
