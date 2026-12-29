"""Offline CVE enrichment against CISA KEV, FIRST EPSS, and CVSS v3.1 snapshots."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

INTEL_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class EnrichedCveContext:
    cve_id: str
    title: str
    cvss_score: float
    cvss_vector: str
    automatable: bool
    epss_score: float | None
    epss_percentile: float | None
    epss_status: str  # "scored" | "epss_unscored"
    in_kev: bool
    kev_date_added: str | None
    kev_due_date: str | None
    kev_ransomware_use: str | None


@lru_cache(maxsize=1)
def _load_kev() -> dict[str, dict]:
    raw = json.loads((INTEL_DIR / "kev_snapshot.json").read_text(encoding="utf-8"))
    return {k.upper(): v for k, v in raw.get("vulnerabilities", {}).items()}


@lru_cache(maxsize=1)
def _load_epss() -> dict[str, tuple[float, float]]:
    result: dict[str, tuple[float, float]] = {}
    with (INTEL_DIR / "epss_snapshot.csv").open(encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            cve = (row.get("cve") or "").strip().upper()
            if cve:
                result[cve] = (float(row["epss"]), float(row["percentile"]))
    return result


@lru_cache(maxsize=1)
def _load_cvss() -> dict[str, dict]:
    raw = json.loads((INTEL_DIR / "cvss_snapshot.json").read_text(encoding="utf-8"))
    return {k.upper(): v for k, v in raw.items()}


def infer_automatable_from_vector(vector: str) -> bool:
    v = vector.upper()
    return "AV:N" in v and "AC:L" in v and "PR:N" in v and "UI:N" in v


def enrich_cve(
    cve_id: str,
    scanner_title: str = "",
    scanner_cvss: float | None = None,
    scanner_vector: str = "",
) -> EnrichedCveContext:
    """Enrich a CVE deterministically from offline snapshots.

    Invariant: A CVE missing from the EPSS snapshot is marked `epss_unscored`
    (epss_score=None), NEVER coerced to 0.0% exploitation risk.
    """
    cve = cve_id.strip().upper()
    kev_map = _load_kev()
    epss_map = _load_epss()
    cvss_map = _load_cvss()

    kev_entry = kev_map.get(cve)
    cvss_entry = cvss_map.get(cve)

    cvss_score = (
        float(cvss_entry["cvss"])
        if cvss_entry and "cvss" in cvss_entry
        else (float(scanner_cvss) if scanner_cvss is not None else 7.5)
    )
    cvss_vector = (
        str(cvss_entry["vector"])
        if cvss_entry and cvss_entry.get("vector")
        else (scanner_vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L")
    )
    if cvss_entry and "automatable" in cvss_entry:
        automatable = bool(cvss_entry["automatable"])
    else:
        automatable = infer_automatable_from_vector(cvss_vector)

    title = (
        (cvss_entry.get("title") if cvss_entry else None)
        or (kev_entry.get("vulnerability_name") if kev_entry else None)
        or scanner_title
        or f"{cve} Security Vulnerability"
    )

    if cve in epss_map:
        epss_score, epss_pct = epss_map[cve]
        epss_status = "scored"
    else:
        epss_score = None
        epss_pct = None
        epss_status = "epss_unscored"

    return EnrichedCveContext(
        cve_id=cve,
        title=title,
        cvss_score=round(cvss_score, 1),
        cvss_vector=cvss_vector,
        automatable=automatable,
        epss_score=epss_score,
        epss_percentile=epss_pct,
        epss_status=epss_status,
        in_kev=kev_entry is not None,
        kev_date_added=kev_entry.get("date_added") if kev_entry else None,
        kev_due_date=kev_entry.get("due_date") if kev_entry else None,
        kev_ransomware_use=kev_entry.get("known_ransomware_use") if kev_entry else None,
    )
