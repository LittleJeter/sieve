"""Executive Markdown, Jira-importable Remediation CSV, and JSON report exporters."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @) in exported Jira CSV cells."""
    text = str(value if value is not None else "")
    if text.startswith(CSV_DANGEROUS_PREFIXES):
        return f"'{text}"
    return text


def render_markdown_executive_summary(console_data: dict[str, Any]) -> str:
    scan = console_data["active_scan"]
    funnel = {s["key"]: s["count"] for s in console_data["funnel"]}
    kpis = console_data["kpis"]
    lines = [
        f"# Sieve Executive Vulnerability & KEV Triage Brief — {scan['title']}",
        "",
        f"- **Reference Clock:** `{scan['reference_time']}`",
        f"- **Noise Reduction:** `{funnel.get('all', 0):,}` raw scanner hits → "
        f"`{funnel.get('deduped', 0):,}` deduplicated → "
        f"`{funnel.get('runtime', 0):,}` runtime-loaded → "
        f"`{funnel.get('exposed', 0):,}` exposed & exploitable → "
        f"**`{funnel.get('act', 0)}` Act Now (7-day SLA)**",
        f"- **Overdue SLA Findings:** `{kpis['overdue_count']}` | "
        f"**Active CISA KEV Sightings:** `{kpis['kev_active_count']}` | "
        f"**Dual-Control Accepted Risks:** `{kpis['accepted_count']}`",
        "",
        "## Priority Upgrade Actions (Act & Attend)",
        "",
        "| Tier | Upgrade Action | Findings Cleared | KEV Cleared | Owner Team | SLA Status |",
        "|---|---|---:|---:|---|---|",
    ]

    for col in ("Act", "Attend"):
        for card in console_data["kanban"].get(col, [])[:10]:
            lines.append(
                f"| **{col}** | {card['headline']} | {card['findings_cleared']} | "
                f"{card['kev_findings_cleared']} | {card['assigned_owner']} | `{card['sla_status']}` |"
            )

    lines.extend(
        [
            "",
            "## Governance Notes",
            "- Scores are 100% deterministic via CISA SSVC + offline KEV/EPSS snapshots (zero LLM decisions).",
            "- Unscored EPSS CVEs (`epss_unscored`) and unclassified assets (`unknown`) fail closed to conservative floors.",
            "- Findings remain open until a subsequent scanner run confirms package remediation.",
        ]
    )
    return "\n".join(lines) + "\n"


def render_jira_remediation_csv(fix_groups: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Summary",
            "Issue Type",
            "Priority",
            "SSVC Tier",
            "Package",
            "Target Fixed Version",
            "Affected Assets",
            "CVEs Cleared",
            "Findings Cleared",
            "KEV Count",
            "Owner Team",
            "Due Date",
            "SLA Status",
        ]
    )
    priority_map = {"Act": "Highest", "Attend": "High", "Track*": "Medium", "Track": "Low", "Accepted": "Lowest"}

    for fg in fix_groups:
        writer.writerow(
            [
                _safe_csv_cell(f"[Sieve {fg['ssvc_column']}] {fg['headline']}"),
                "Security Remediation",
                priority_map.get(fg["ssvc_column"], "Medium"),
                _safe_csv_cell(fg["ssvc_column"]),
                _safe_csv_cell(fg["package"]),
                _safe_csv_cell(fg["fixed_version"] or "Vendor Advisory / Virtual Patch"),
                _safe_csv_cell(", ".join(fg["assets_affected"])),
                _safe_csv_cell(", ".join(fg["cve_ids"][:8])),
                fg["findings_cleared"],
                fg["kev_findings_cleared"],
                _safe_csv_cell(fg["assigned_owner"] or ", ".join(fg["owner_teams"])),
                _safe_csv_cell(fg["earliest_due_at"][:10]),
                _safe_csv_cell(fg["sla_status"]),
            ]
        )
    return buf.getvalue()


def render_json_report(console_data: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    payload = {
        "schema_version": "sieve.report.v1",
        "scan": console_data["active_scan"],
        "funnel": console_data["funnel"],
        "kpis": console_data["kpis"],
        "findings_count": len(findings),
        "findings": findings,
    }
    return json.dumps(payload, indent=2)


def render_cyclonedx_vex_json(console_data: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Export findings as a CycloneDX 1.5 Vulnerability Exploitability eXchange (VEX) document."""
    vulns: list[dict[str, Any]] = []
    for f in findings:
        if f.get("is_accepted"):
            analysis = {
                "state": "in_triage",
                "response": ["will_not_fix"],
                "detail": f"Dual-control time-boxed risk acceptance active until {f.get('accepted_expires_at', 'expiry')}.",
            }
        elif not f.get("runtime_loaded"):
            analysis = {
                "state": "not_affected",
                "justification": "code_not_reachable",
                "response": ["can_not_fix"],
                "detail": (
                    f"Package '{f['package']}' ({f['installed_version']}) exists on disk/base-image for "
                    f"{f['hostname']} but is not loaded in any active runtime process."
                ),
            }
        elif f.get("compensating_control_cited"):
            analysis = {
                "state": "in_triage",
                "justification": "protected_at_perimeter",
                "response": ["workaround_available", "update"],
                "detail": f"Mitigated inline by verified control ({f['compensating_control_cited']}); scheduled under {f['ssvc_tier']} SLA.",
            }
        elif f.get("ssvc_tier") == "Act":
            analysis = {
                "state": "exploitable",
                "response": ["update"],
                "detail": f["why_summary"],
            }
        else:
            analysis = {
                "state": "in_triage",
                "response": ["update"],
                "detail": f["why_summary"],
            }

        ratings: list[dict[str, Any]] = [
            {
                "source": {"name": "NVD-CVSSv3.1"},
                "score": f["cvss_score"],
                "method": "CVSSv31",
                "vector": f["cvss_vector"],
            }
        ]
        if f.get("epss_score") is not None:
            ratings.append(
                {
                    "source": {"name": "FIRST-EPSS"},
                    "score": f["epss_score"],
                    "method": "other",
                }
            )

        vulns.append(
            {
                "id": f["cve_id"],
                "source": {"name": "CISA-KEV" if f["in_kev"] else "NVD"},
                "ratings": ratings,
                "analysis": analysis,
                "affects": [
                    {
                        "ref": f"pkg:generic/{f['package']}@{f['installed_version']}?host={f['hostname']}",
                    }
                ],
                "properties": [
                    {"name": "sieve:ssvc_tier", "value": f["ssvc_tier"]},
                    {"name": "sieve:epss_status", "value": f["epss_status"]},
                    {"name": "sieve:owner_team", "value": f["owner_team"]},
                ],
            }
        )

    vex_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": console_data["active_scan"]["reference_time"],
            "tools": [{"vendor": "Sieve", "name": "Sieve SSVC & VEX Exposure Engine", "version": "1.1.0"}],
            "properties": [
                {"name": "sieve:scan_slug", "value": console_data["active_scan"]["slug"]},
                {"name": "sieve:scan_title", "value": console_data["active_scan"]["title"]},
            ],
        },
        "vulnerabilities": vulns,
    }
    return json.dumps(vex_doc, indent=2)
