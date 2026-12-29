"""Anchore Grype JSON report parser."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.ingest.models import RawScannerFinding


def _parse_ts(val: str | None, fallback: datetime) -> datetime:
    if not val:
        return fallback
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return fallback


def parse_grype_json(
    payload: dict[str, Any],
    default_asset_id: str = "unassigned-grype-host",
    default_seen_at: datetime | None = None,
) -> list[RawScannerFinding]:
    descriptor = payload.get("descriptor") or {}
    seen_default = default_seen_at or _parse_ts(descriptor.get("timestamp"), datetime.now(UTC))
    source_block = payload.get("source") or {}
    target_val = source_block.get("target")
    if isinstance(target_val, dict):
        asset_hint = str(target_val.get("userInput") or default_asset_id).split(":")[0]
    elif isinstance(target_val, str) and target_val.strip():
        asset_hint = target_val.split(":")[0].strip()
    else:
        asset_hint = default_asset_id

    findings: list[RawScannerFinding] = []
    for match in payload.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        cve_id = str(vuln.get("id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            for rel in match.get("relatedVulnerabilities") or []:
                rel_id = str(rel.get("id") or "").strip().upper()
                if rel_id.startswith("CVE-"):
                    cve_id = rel_id
                    break
        pkg = str(artifact.get("name") or "").strip()
        installed = str(artifact.get("version") or "unknown").strip()
        if not cve_id.startswith("CVE-") or not pkg:
            continue

        fix_block = vuln.get("fix") or {}
        fix_versions = fix_block.get("versions") or []
        fixed_ver = str(fix_versions[0]).strip() if fix_versions else None

        cvss_score: float | None = None
        cvss_vector = ""
        for entry in vuln.get("cvss") or []:
            metrics = entry.get("metrics") or {}
            if metrics.get("baseScore") is not None:
                cvss_score = float(metrics["baseScore"])
                cvss_vector = str(entry.get("vector") or "")
                break

        asset_id = str(match.get("asset_id") or asset_hint).strip()
        seen_at = _parse_ts(match.get("observed_at"), seen_default)
        findings.append(
            RawScannerFinding(
                scanner="grype",
                asset_id=asset_id,
                cve_id=cve_id,
                package=pkg,
                installed_version=installed,
                fixed_version=fixed_ver,
                title=str(vuln.get("description") or "").strip()[:220],
                scanner_cvss=cvss_score,
                scanner_vector=cvss_vector,
                seen_at=seen_at,
            )
        )
    return findings
