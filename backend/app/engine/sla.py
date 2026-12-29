"""Per-tier SLA remediation clock and scan-to-scan drift calculator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.engine.ssvc import TIER_SLA_DAYS


@dataclass(frozen=True)
class SlaChip:
    status: str  # "on_track" | "due_soon" | "overdue"
    days_remaining: float
    label: str


@dataclass(frozen=True)
class DriftResult:
    from_scan: str
    to_scan: str
    new_count: int
    fixed_count: int
    regressed_count: int
    persisting_count: int
    items: list[dict]


def ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def compute_due_at(first_seen: datetime, ssvc_tier: str) -> tuple[datetime, int]:
    days = TIER_SLA_DAYS.get(ssvc_tier, 90)
    return ensure_utc(first_seen) + timedelta(days=days), days


def compute_sla_chip(first_seen: datetime, due_at: datetime, reference_time: datetime) -> SlaChip:
    fs = ensure_utc(first_seen)
    due = ensure_utc(due_at)
    ref = ensure_utc(reference_time)

    total_seconds = max((due - fs).total_seconds(), 1.0)
    remaining_seconds = (due - ref).total_seconds()
    days_rem = round(remaining_seconds / 86400.0, 1)

    if remaining_seconds < 0:
        overdue_days = abs(days_rem)
        return SlaChip(status="overdue", days_remaining=days_rem, label=f"Overdue by {overdue_days}d")
    if (remaining_seconds / total_seconds) < 0.25:
        return SlaChip(status="due_soon", days_remaining=days_rem, label=f"Due soon ({days_rem}d left)")
    return SlaChip(status="on_track", days_remaining=days_rem, label=f"{days_rem}d left")


def compute_scan_drift(
    from_scan: str,
    to_scan: str,
    from_findings: list[dict],
    to_findings: list[dict],
    prior_resolved_keys: set[str] | None = None,
) -> DriftResult:
    """Compare two scans by canonical dedupe_key (`asset_id::cve_id::package::version`).

    Invariant 5: A finding counts as Fixed ONLY when a subsequent scan stops reporting it.
    If a dedupe_key (or same asset+cve+package) reappears after being resolved in an earlier
    window, it is flagged as `regressed`.
    """
    prior_resolved = prior_resolved_keys or set()
    from_by_key = {f["dedupe_key"]: f for f in from_findings}
    to_by_key = {f["dedupe_key"]: f for f in to_findings}

    # Also track `(asset_id, cve_id, package)` so a package rollback to any vulnerable version flags regression
    prior_resolved_triples = {
        tuple(k.split("::")[:3]) for k in prior_resolved if len(k.split("::")) >= 3
    }

    items: list[dict] = []
    new_count = 0
    fixed_count = 0
    regressed_count = 0
    persisting_count = 0

    for key, f in to_by_key.items():
        triple = tuple(key.split("::")[:3])
        if key in from_by_key:
            persisting_count += 1
            items.append({**f, "drift_state": "persisting"})
        elif key in prior_resolved or triple in prior_resolved_triples:
            regressed_count += 1
            items.append({**f, "drift_state": "regressed"})
        else:
            new_count += 1
            items.append({**f, "drift_state": "new"})

    for key, f in from_by_key.items():
        if key not in to_by_key:
            fixed_count += 1
            items.append({**f, "drift_state": "fixed"})

    state_rank = {"regressed": 0, "new": 1, "fixed": 2, "persisting": 3}
    items.sort(key=lambda x: (state_rank.get(x["drift_state"], 9), -float(x.get("cvss_score", 0.0))))

    return DriftResult(
        from_scan=from_scan,
        to_scan=to_scan,
        new_count=new_count,
        fixed_count=fixed_count,
        regressed_count=regressed_count,
        persisting_count=persisting_count,
        items=items,
    )
