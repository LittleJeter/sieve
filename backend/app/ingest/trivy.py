"""Trivy JSON report parser."""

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


def parse_trivy_json(
    payload: dict[str, Any],
    default_asset_id: str = "unassigned-trivy-host",
    default_seen_at: datetime | None = None,
) -> list[RawScannerFinding]:
    seen_default = default_seen_at or _parse_ts(payload.get("CreatedAt"), datetime.now(UTC))
    asset_hint = str(payload.get("ArtifactName") or default_asset_id).split(":")[0].strip()
    findings: list[RawScannerFinding] = []

    for result in payload.get("Results") or []:
        target_asset = str(result.get("AssetID") or asset_hint or default_asset_id).strip()
        for vuln in result.get("Vulnerabilities") or []:
            cve_id = str(vuln.get("VulnerabilityID") or "").strip().upper()
            pkg = str(vuln.get("PkgName") or "").strip()
            installed = str(vuln.get("InstalledVersion") or "unknown").strip()
            if not cve_id.startswith("CVE-") or not pkg:
                continue

            cvss_val: float | None = None
            vector_val = ""
            cvss_block = vuln.get("CVSS") or {}
            if isinstance(cvss_block, dict):
                for src in ("nvd", "ghsa", "redhat"):
                    if src in cvss_block and isinstance(cvss_block[src], dict):
                        if cvss_block[src].get("V3Score") is not None:
                            cvss_val = float(cvss_block[src]["V3Score"])
                            vector_val = str(cvss_block[src].get("V3Vector") or "")
                            break

            seen_at = _parse_ts(vuln.get("ObservedAt"), seen_default)
            fixed_ver = str(vuln.get("FixedVersion") or "").strip() or None
            findings.append(
                RawScannerFinding(
                    scanner="trivy",
                    asset_id=target_asset,
                    cve_id=cve_id,
                    package=pkg,
                    installed_version=installed,
                    fixed_version=fixed_ver,
                    title=str(vuln.get("Title") or "").strip(),
                    scanner_cvss=cvss_val,
                    scanner_vector=vector_val,
                    seen_at=seen_at,
                )
            )
    return findings
