"""Tenable Nessus CSV export parser."""

from __future__ import annotations

import csv
import io
import re
from datetime import UTC, datetime

from app.ingest.models import RawScannerFinding

PKG_INSTALLED_RE = re.compile(r"Installed(?:\s+package|\s+version)?\s*:\s*([A-Za-z0-9._+-]+?)[-_/: ]([0-9][A-Za-z0-9._+-]*)", re.I)
FIXED_VER_RE = re.compile(r"(?:Fixed|Should\s+be|Upgrade\s+to)(?:\s+version)?\s*:\s*(?:[A-Za-z0-9._+-]+?[-_/: ])?([0-9][A-Za-z0-9._+-]*)", re.I)


def _parse_ts(val: str | None, fallback: datetime) -> datetime:
    if not val:
        return fallback
    try:
        dt = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return fallback


def parse_nessus_csv(
    csv_text: str,
    default_seen_at: datetime | None = None,
) -> list[RawScannerFinding]:
    seen_default = default_seen_at or datetime.now(UTC)
    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
    findings: list[RawScannerFinding] = []

    for row in reader:
        raw_cves = str(row.get("CVE") or "").strip()
        if not raw_cves:
            continue
        cve_list = [c.strip().upper() for c in raw_cves.split(",") if c.strip().upper().startswith("CVE-")]
        if not cve_list:
            continue

        host = str(row.get("Host") or row.get("Asset") or "unassigned-nessus-host").strip()
        asset_id = host.split(".")[0] if "." in host and not host.replace(".", "").isdigit() else host

        plugin_output = str(row.get("Plugin Output") or "")
        solution = str(row.get("Solution") or "")
        pkg = str(row.get("Package") or "").strip()
        installed = str(row.get("Installed Version") or "").strip()
        fixed = str(row.get("Fixed Version") or "").strip() or None

        if not pkg or not installed:
            m_pkg = PKG_INSTALLED_RE.search(plugin_output)
            if m_pkg:
                pkg = pkg or m_pkg.group(1)
                installed = installed or m_pkg.group(2)
        if not fixed:
            m_fix = FIXED_VER_RE.search(plugin_output) or FIXED_VER_RE.search(solution)
            if m_fix:
                fixed = m_fix.group(1)

        pkg = pkg or "system-component"
        installed = installed or "unknown"

        cvss_raw = (
            row.get("CVSS v3.0 Base Score")
            or row.get("CVSS v3.1 Base Score")
            or row.get("CVSS Base Score")
            or ""
        ).strip()
        try:
            cvss_val: float | None = float(cvss_raw) if cvss_raw else None
        except ValueError:
            cvss_val = None

        seen_at = _parse_ts(row.get("First Seen") or row.get("Observed At"), seen_default)
        title = str(row.get("Name") or row.get("Synopsis") or "").strip()

        for cve_id in cve_list:
            findings.append(
                RawScannerFinding(
                    scanner="nessus",
                    asset_id=asset_id,
                    cve_id=cve_id,
                    package=pkg,
                    installed_version=installed,
                    fixed_version=fixed,
                    title=title,
                    scanner_cvss=cvss_val,
                    scanner_vector=str(row.get("CVSS v3.0 Vector") or "").strip(),
                    seen_at=seen_at,
                )
            )
    return findings
