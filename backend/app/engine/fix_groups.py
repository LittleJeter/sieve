"""Upgrade-path fix grouper: collapses findings into ranked remediation actions."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from app.engine.sla import compute_sla_chip
from app.engine.ssvc import TIER_ORDER


@dataclass(frozen=True)
class FixGroupCard:
    fix_group_id: str
    package: str
    installed_versions: list[str]
    fixed_version: str | None
    headline: str
    ssvc_column: str  # "Act" | "Attend" | "Track*" | "Track" | "Accepted"
    findings_cleared: int
    raw_sightings_cleared: int
    kev_findings_cleared: int
    assets_affected: list[str]
    owner_teams: list[str]
    earliest_due_at: str
    sla_status: str  # "on_track" | "due_soon" | "overdue" | "accepted"
    days_remaining: float
    risk_score_removed: float
    sample_finding_id: str
    finding_ids: list[str]
    cve_ids: list[str]
    ticket_created: bool
    ticket_key: str | None
    assigned_owner: str | None


def make_fix_group_id(package: str, fixed_version: str | None) -> str:
    target = (fixed_version or "vendor-advisory").strip().lower()
    digest = hashlib.sha256(f"{package.strip().lower()}::{target}".encode()).hexdigest()[:10]
    return f"fg-{digest}"


def build_fix_groups(
    findings: list[dict],
    reference_time: datetime,
    state_lookup: dict[str, dict] | None = None,
) -> list[FixGroupCard]:
    """Group findings into actionable package upgrade cards ranked by risk removed."""
    states = state_lookup or {}
    buckets: dict[tuple[str, str], list[dict]] = {}

    for f in findings:
        column_tag = "Accepted" if f.get("is_accepted") else "Active"
        key = (f["fix_group_id"], column_tag)
        buckets.setdefault(key, []).append(f)

    cards: list[FixGroupCard] = []
    for (fg_id, column_tag), items in buckets.items():
        pkg = items[0]["package"]
        fixed_ver = items[0]["fixed_version"]
        installed_vers = sorted({i["installed_version"] for i in items})
        assets = sorted({i["asset_id"] for i in items})
        owners = sorted({i["owner_team"] for i in items})
        cves = sorted({i["cve_id"] for i in items})
        kev_count = sum(1 for i in items if i["in_kev"])
        raw_cleared = sum(int(i.get("raw_sightings", 1)) for i in items)

        if column_tag == "Accepted":
            highest_tier = "Accepted"
        else:
            highest_tier = max((i["ssvc_tier"] for i in items), key=lambda t: TIER_ORDER.get(t, 0))

        # Earliest SLA deadline governs the upgrade action
        earliest_item = min(items, key=lambda i: i["sla_due_at_dt"])
        if column_tag == "Accepted":
            sla_status = "accepted"
            days_rem = round(
                (earliest_item.get("accepted_expires_at_dt", earliest_item["sla_due_at_dt"]) - reference_time).total_seconds()
                / 86400.0,
                1,
            )
            due_iso = earliest_item.get("accepted_expires_at", earliest_item["sla_due_at"])
        else:
            chip = compute_sla_chip(
                first_seen=earliest_item["first_seen_dt"],
                due_at=earliest_item["sla_due_at_dt"],
                reference_time=reference_time,
            )
            sla_status = chip.status
            days_rem = chip.days_remaining
            due_iso = earliest_item["sla_due_at"]

        ver_str = installed_vers[0] if len(installed_vers) == 1 else f"{installed_vers[0]} (+{len(installed_vers) - 1})"
        asset_word = "asset" if len(assets) == 1 else "assets"
        finding_word = "finding" if len(items) == 1 else "findings"
        kev_suffix = f", including {kev_count} KEV" if kev_count > 0 else ""

        if fixed_ver:
            headline = (
                f"Upgrade {pkg} {ver_str} → {fixed_ver} on {len(assets)} {asset_word} "
                f"clears {len(items)} {finding_word}{kev_suffix}."
            )
        else:
            headline = (
                f"Apply vendor mitigation for {pkg} ({ver_str}) on {len(assets)} {asset_word} "
                f"({len(items)} {finding_word}{kev_suffix})."
            )

        risk_removed = round(
            sum(
                (25.0 if i["in_kev"] else 0.0)
                + (TIER_ORDER.get(i["ssvc_tier"], 1) * 8.0)
                + float(i["cvss_score"])
                + ((i["epss_score"] if i["epss_score"] is not None else 0.25) * 15.0)
                for i in items
            ),
            1,
        )

        # Pick highest-priority representative finding for the detail drawer
        rep = max(
            items,
            key=lambda i: (
                TIER_ORDER.get(i["ssvc_tier"], 0),
                1 if i["in_kev"] else 0,
                i["epss_score"] if i["epss_score"] is not None else 0.25,
                i["cvss_score"],
            ),
        )

        st = states.get(fg_id, {})
        effective_fg_id = fg_id if column_tag == "Active" else f"{fg_id}-accepted"
        cards.append(
            FixGroupCard(
                fix_group_id=effective_fg_id,
                package=pkg,
                installed_versions=installed_vers,
                fixed_version=fixed_ver,
                headline=headline,
                ssvc_column=highest_tier,
                findings_cleared=len(items),
                raw_sightings_cleared=raw_cleared,
                kev_findings_cleared=kev_count,
                assets_affected=assets,
                owner_teams=owners,
                earliest_due_at=due_iso,
                sla_status=sla_status,
                days_remaining=days_rem,
                risk_score_removed=risk_removed,
                sample_finding_id=rep["id"],
                finding_ids=[i["id"] for i in items],
                cve_ids=cves,
                ticket_created=bool(st.get("ticket_created", False)),
                ticket_key=st.get("ticket_key"),
                assigned_owner=st.get("assigned_owner") or owners[0],
            )
        )

    cards.sort(
        key=lambda c: (
            0 if c.ssvc_column == "Accepted" else TIER_ORDER.get(c.ssvc_column, 0),
            c.kev_findings_cleared,
            c.risk_score_removed,
            c.findings_cleared,
        ),
        reverse=True,
    )
    return cards
