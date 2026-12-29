"""Unified scanner dispatch and deterministic cross-scanner deduplication."""

from __future__ import annotations

import json
from datetime import datetime

from app.ingest.grype import parse_grype_json
from app.ingest.models import DeduplicatedFinding, RawScannerFinding, make_dedupe_key
from app.ingest.nessus_csv import parse_nessus_csv
from app.ingest.trivy import parse_trivy_json


def parse_scanner_payload(
    raw_text: str,
    scanner_format: str = "auto",
    default_asset_id: str = "uploaded-host-01",
    default_seen_at: datetime | None = None,
) -> list[RawScannerFinding]:
    fmt = scanner_format.strip().lower()
    stripped = raw_text.lstrip()

    if fmt == "auto":
        if stripped.startswith("{"):
            data = json.loads(stripped)
            if "Results" in data or "ArtifactName" in data:
                return parse_trivy_json(data, default_asset_id=default_asset_id, default_seen_at=default_seen_at)
            if "matches" in data:
                return parse_grype_json(data, default_asset_id=default_asset_id, default_seen_at=default_seen_at)
            raise ValueError("Unrecognized JSON scanner format; expected Trivy ('Results') or Grype ('matches').")
        return parse_nessus_csv(raw_text, default_seen_at=default_seen_at)

    if fmt == "trivy":
        return parse_trivy_json(json.loads(stripped), default_asset_id=default_asset_id, default_seen_at=default_seen_at)
    if fmt == "grype":
        return parse_grype_json(json.loads(stripped), default_asset_id=default_asset_id, default_seen_at=default_seen_at)
    if fmt in ("nessus", "nessus_csv", "csv"):
        return parse_nessus_csv(raw_text, default_seen_at=default_seen_at)
    raise ValueError(f"Unsupported scanner format: {scanner_format!r}")


def deduplicate_findings(raw_findings: list[RawScannerFinding]) -> list[DeduplicatedFinding]:
    """Collapse multi-scanner duplicates by `(asset_id, cve_id, package, installed_version)`."""
    buckets: dict[str, DeduplicatedFinding] = {}

    for item in raw_findings:
        key = make_dedupe_key(item.asset_id, item.cve_id, item.package, item.installed_version)
        existing = buckets.get(key)
        if existing is None:
            buckets[key] = DeduplicatedFinding(
                dedupe_key=key,
                asset_id=item.asset_id.strip(),
                cve_id=item.cve_id.strip().upper(),
                package=item.package.strip(),
                installed_version=item.installed_version.strip(),
                fixed_version=item.fixed_version,
                title=item.title,
                scanner_cvss=item.scanner_cvss,
                scanner_vector=item.scanner_vector,
                reported_by=[item.scanner],
                raw_sightings=1,
                first_seen=item.seen_at,
                last_seen=item.seen_at,
            )
        else:
            existing.raw_sightings += 1
            if item.scanner not in existing.reported_by:
                existing.reported_by.append(item.scanner)
                existing.reported_by.sort()
            if not existing.fixed_version and item.fixed_version:
                existing.fixed_version = item.fixed_version
            if not existing.title and item.title:
                existing.title = item.title
            if existing.scanner_cvss is None and item.scanner_cvss is not None:
                existing.scanner_cvss = item.scanner_cvss
            if not existing.scanner_vector and item.scanner_vector:
                existing.scanner_vector = item.scanner_vector
            if item.seen_at < existing.first_seen:
                existing.first_seen = item.seen_at
            if item.seen_at > existing.last_seen:
                existing.last_seen = item.seen_at

    return list(buckets.values())
