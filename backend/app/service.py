"""Application service layer for Sieve console queries, ingestion, drift, and governance."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.assets import DEFAULT_ASSET_INVENTORY, AssetProfile, CompensatingControl
from app.database import (
    AssetRecord,
    FindingRecord,
    FixGroupStateRecord,
    PolicyStateRecord,
    RiskExceptionRecord,
    ScanRunRecord,
)
from app.engine.fix_groups import build_fix_groups
from app.engine.policy_engine import evaluate_policies, export_policy_sigma, load_all_policies
from app.engine.risk_acceptance import (
    approve_risk_exception,
    create_risk_exception,
    is_exception_currently_active,
)
from app.engine.sla import compute_due_at, compute_scan_drift, compute_sla_chip, ensure_utc
from app.engine.ssvc import TIER_ORDER, evaluate_ssvc
from app.ingest.normalizer import parse_scanner_payload
from app.intel.enrich import enrich_cve
from app.scenarios import PRIOR_RESOLVED_KEYS, persist_findings_for_scan, seed_all_scenarios


def _get_active_scan(db: Session) -> ScanRunRecord:
    scan = db.query(ScanRunRecord).filter(ScanRunRecord.is_active.is_(True)).first()
    if not scan:
        seed_all_scenarios(db, force_reset=True)
        scan = db.query(ScanRunRecord).filter(ScanRunRecord.is_active.is_(True)).first()
    assert scan is not None
    return scan


def _load_asset_map(db: Session) -> dict[str, AssetProfile]:
    rows = db.query(AssetRecord).all()
    if not rows:
        return dict(DEFAULT_ASSET_INVENTORY)
    out: dict[str, AssetProfile] = {}
    for r in rows:
        ctrls = tuple(
            CompensatingControl(
                control_type=c["control_type"],
                rule_id=c["rule_id"],
                description=c["description"],
                covered_cves=tuple(c.get("covered_cves", ())),
            )
            for c in json.loads(r.compensating_controls_json or "[]")
        )
        out[r.asset_id] = AssetProfile(
            asset_id=r.asset_id,
            hostname=r.hostname,
            asset_group=r.asset_group,
            environment=r.environment,
            exposure=r.exposure,
            business_criticality=r.business_criticality,
            data_classification=r.data_classification,
            owner_team=r.owner_team,
            runtime_loaded_packages=frozenset(json.loads(r.runtime_packages_json or "[]")),
            compensating_controls=ctrls,
        )
    return out


def _is_exposed_and_exploitable(f: dict[str, Any]) -> bool:
    if not f["runtime_loaded"]:
        return False
    if f["effective_exposure"] != "internet_facing":
        return False
    if f["in_kev"] or f["epss_status"] == "epss_unscored":
        return True
    return (f["epss_score"] or 0.0) >= 0.05


def _matches_funnel_stage(f: dict[str, Any], stage: str) -> bool:
    if stage in ("all", "deduped", ""):
        return True
    if stage == "runtime":
        return bool(f["runtime_loaded"])
    if stage == "exposed":
        return _is_exposed_and_exploitable(f)
    if stage == "act":
        return f["ssvc_tier"] == "Act" and not f["is_accepted"]
    return True


def _serialize_finding_row(
    rec: FindingRecord,
    asset: AssetProfile | None,
    ref_time: datetime,
    active_exc_by_key: dict[str, RiskExceptionRecord],
    pending_exc_by_key: dict[str, RiskExceptionRecord],
) -> dict[str, Any]:
    fs = ensure_utc(rec.first_seen)
    due = ensure_utc(rec.sla_due_at)
    chip = compute_sla_chip(fs, due, ref_time)
    exc = active_exc_by_key.get(rec.dedupe_key)
    pending_exc = pending_exc_by_key.get(rec.dedupe_key)

    return {
        "id": rec.id,
        "scan_slug": rec.scan_slug,
        "dedupe_key": rec.dedupe_key,
        "asset_id": rec.asset_id,
        "hostname": asset.hostname if asset else rec.asset_id,
        "asset_group": asset.asset_group if asset else "unclassified",
        "environment": asset.environment if asset else "production",
        "owner_team": asset.owner_team if asset else "Unassigned — SecOps Triage",
        "business_criticality": asset.business_criticality if asset else "high",
        "data_classification": asset.data_classification if asset else "confidential",
        "cve_id": rec.cve_id,
        "title": rec.title,
        "package": rec.package,
        "installed_version": rec.installed_version,
        "fixed_version": rec.fixed_version,
        "raw_sightings": rec.raw_sightings,
        "reported_by": json.loads(rec.reported_by_json or "[]"),
        "first_seen": fs.isoformat(),
        "last_seen": ensure_utc(rec.last_seen).isoformat(),
        "first_seen_dt": fs,
        "sla_due_at": due.isoformat(),
        "sla_due_at_dt": due,
        "sla_days": rec.sla_days,
        "sla_status": "accepted" if exc else chip.status,
        "sla_label": f"Accepted ({exc.expires_in_days}d)" if exc else chip.label,
        "days_remaining": chip.days_remaining,
        "runtime_loaded": rec.runtime_loaded,
        "cvss_score": rec.cvss_score,
        "cvss_vector": rec.cvss_vector,
        "epss_score": rec.epss_score,
        "epss_percentile": rec.epss_percentile,
        "epss_status": rec.epss_status,
        "in_kev": rec.in_kev,
        "kev_date_added": rec.kev_date_added,
        "kev_due_date": rec.kev_due_date,
        "kev_ransomware_use": rec.kev_ransomware_use,
        "effective_exposure": rec.effective_exposure,
        "exposure_assumed": rec.exposure_assumed,
        "ssvc_tier": rec.ssvc_tier,
        "base_ssvc_tier": rec.base_ssvc_tier,
        "why_summary": rec.why_summary,
        "decision_path": json.loads(rec.decision_path_json or "[]"),
        "matched_policies": json.loads(rec.matched_policies_json or "[]"),
        "compensating_control_cited": rec.compensating_control_cited,
        "fix_group_id": rec.fix_group_id,
        "remediation_cli": rec.remediation_cli,
        "is_accepted": exc is not None,
        "accepted_exception_id": exc.id if exc else None,
        "accepted_expires_at": ensure_utc(exc.expires_at).isoformat() if exc else None,
        "accepted_expires_at_dt": ensure_utc(exc.expires_at) if exc else None,
        "pending_exception_id": pending_exc.id if pending_exc else None,
    }


def _strip_internal_dts(f: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in f.items() if not k.endswith("_dt")}


def get_console_view(
    db: Session,
    stage: str = "all",
    asset_group: str = "all",
    search: str = "",
    owner_team: str = "all",
) -> dict[str, Any]:
    active_scan = _get_active_scan(db)
    ref_time = ensure_utc(active_scan.reference_time)
    assets = _load_asset_map(db)

    all_scans = db.query(ScanRunRecord).order_by(ScanRunRecord.reference_time.asc()).all()
    exc_rows = db.query(RiskExceptionRecord).all()
    active_exc_by_key: dict[str, RiskExceptionRecord] = {}
    pending_exc_by_key: dict[str, RiskExceptionRecord] = {}
    for e in exc_rows:
        if e.status == "approved":
            if is_exception_currently_active(e, ref_time):
                active_exc_by_key[e.dedupe_key] = e
            else:
                e.status = "expired"
                db.commit()
        elif e.status == "pending":
            pending_exc_by_key[e.dedupe_key] = e

    rows = db.query(FindingRecord).filter(FindingRecord.scan_slug == active_scan.slug).all()
    serialized = [
        _serialize_finding_row(r, assets.get(r.asset_id), ref_time, active_exc_by_key, pending_exc_by_key)
        for r in rows
    ]

    # Filter by asset_group first so funnel and team strip reflect chosen asset scope
    asset_scoped = [
        f for f in serialized if asset_group in ("all", "") or f["asset_group"] == asset_group
    ]

    # Build Owner-Team SLA Scorecard across asset_scoped findings (before owner_team filter so pills remain clickable)
    team_buckets: dict[str, dict[str, Any]] = {}
    for f in asset_scoped:
        t = f["owner_team"]
        b = team_buckets.setdefault(
            t,
            {"team": t, "act": 0, "attend": 0, "overdue": 0, "kev": 0, "total_active": 0},
        )
        if not f["is_accepted"]:
            b["total_active"] += 1
            if f["ssvc_tier"] == "Act":
                b["act"] += 1
            elif f["ssvc_tier"] == "Attend":
                b["attend"] += 1
            if f["sla_status"] == "overdue":
                b["overdue"] += 1
            if f["in_kev"]:
                b["kev"] += 1

    team_sla = sorted(
        team_buckets.values(),
        key=lambda x: (x["overdue"], x["act"], x["attend"], x["total_active"]),
        reverse=True,
    )

    # Apply optional owner_team filter
    group_scoped = [
        f for f in asset_scoped if owner_team in ("all", "") or f["owner_team"] == owner_team
    ]

    # Build 3 deterministic 1-click "Why CVSS Lies" Spotlight Contrast Pills
    spotlights: list[dict[str, Any]] = []
    act_example = next(
        (f for f in group_scoped if f["ssvc_tier"] == "Act" and f["sla_status"] == "overdue"),
        next((f for f in group_scoped if f["ssvc_tier"] == "Act"), None),
    )
    if act_example:
        spotlights.append(
            {
                "finding_id": act_example["id"],
                "tier": "Act",
                "tag": f"{act_example['cve_id']} · CVSS {act_example['cvss_score']}",
                "label": f"Edge KEV ({act_example['package']}), no WAF → Act (7d)",
            }
        )
    waf_example = next(
        (f for f in group_scoped if f["compensating_control_cited"]),
        next((f for f in group_scoped if f["epss_status"] == "epss_unscored"), None),
    )
    if waf_example:
        spotlights.append(
            {
                "finding_id": waf_example["id"],
                "tier": "Attend",
                "tag": f"{waf_example['cve_id']} · CVSS {waf_example['cvss_score']}",
                "label": (
                    f"KEV behind WAF ({waf_example['package']}) → Attend (30d)"
                    if waf_example["compensating_control_cited"]
                    else f"EPSS unscored ({waf_example['package']}) → Conservative Attend"
                ),
            }
        )
    paper_crit = next(
        (
            f
            for f in sorted(group_scoped, key=lambda i: (-i["cvss_score"], i["epss_score"] or 1.0))
            if f["ssvc_tier"] == "Track" and f["cvss_score"] >= 9.0
        ),
        None,
    )
    if paper_crit:
        epss_pct = round((paper_crit["epss_score"] or 0.0) * 100, 2)
        spotlights.append(
            {
                "finding_id": paper_crit["id"],
                "tier": "Track",
                "tag": f"{paper_crit['cve_id']} · CVSS {paper_crit['cvss_score']}",
                "label": f"CVSS {paper_crit['cvss_score']}, {epss_pct}% EPSS, dormant → Track",
            }
        )

    raw_total = sum(int(f["raw_sightings"]) for f in group_scoped)
    deduped_total = len(group_scoped)
    runtime_total = sum(1 for f in group_scoped if f["runtime_loaded"])
    exposed_total = sum(1 for f in group_scoped if _is_exposed_and_exploitable(f))
    act_total = sum(1 for f in group_scoped if f["ssvc_tier"] == "Act" and not f["is_accepted"])

    funnel = [
        {
            "key": "all",
            "label": "All Scanner Hits",
            "sublabel": "Trivy + Grype + Nessus rows",
            "count": raw_total,
        },
        {
            "key": "deduped",
            "label": "Deduplicated",
            "sublabel": "Unique asset × CVE × package",
            "count": deduped_total,
        },
        {
            "key": "runtime",
            "label": "Runtime-Loaded",
            "sublabel": "Active in running process",
            "count": runtime_total,
        },
        {
            "key": "exposed",
            "label": "Exposed & Exploitable",
            "sublabel": "Edge + KEV / elevated EPSS",
            "count": exposed_total,
        },
        {
            "key": "act",
            "label": "Act Now",
            "sublabel": "7-day mandatory fix SLA",
            "count": act_total,
        },
    ]

    q = search.strip().lower()
    stage_filtered = [
        f
        for f in group_scoped
        if _matches_funnel_stage(f, stage)
        and (
            not q
            or q in f["cve_id"].lower()
            or q in f["package"].lower()
            or q in f["asset_id"].lower()
            or q in f["hostname"].lower()
            or q in f["owner_team"].lower()
            or q in f["title"].lower()
        )
    ]

    # Build fix groups across stage-filtered findings
    fg_states = {
        r.fix_group_id: {
            "ticket_created": r.ticket_created,
            "ticket_key": r.ticket_key,
            "assigned_owner": r.assigned_owner,
        }
        for r in db.query(FixGroupStateRecord).all()
    }
    fix_cards = build_fix_groups(stage_filtered, reference_time=ref_time, state_lookup=fg_states)

    kanban: dict[str, list[dict[str, Any]]] = {
        "Act": [],
        "Attend": [],
        "Track*": [],
        "Accepted": [],
    }
    for c in fix_cards:
        col = "Track*" if c.ssvc_column in ("Track*", "Track") else c.ssvc_column
        kanban.setdefault(col, []).append(c.__dict__)

    # Risk scatter points (cap dormant low-risk background dots to keep SVG snappy while keeping 100% of Act/Attend/Track*/KEV/unscored)
    priority_dots: list[dict[str, Any]] = []
    dormant_dots: list[dict[str, Any]] = []
    for f in stage_filtered:
        pt = {
            "id": f["id"],
            "cve_id": f["cve_id"],
            "package": f["package"],
            "asset_id": f["asset_id"],
            "hostname": f["hostname"],
            "cvss_score": f["cvss_score"],
            # Plot unscored EPSS at conservative 0.32 marker with visual unscored flag
            "epss_plot_y": f["epss_score"] if f["epss_score"] is not None else 0.32,
            "epss_score": f["epss_score"],
            "epss_status": f["epss_status"],
            "in_kev": f["in_kev"],
            "effective_exposure": f["effective_exposure"],
            "runtime_loaded": f["runtime_loaded"],
            "ssvc_tier": f["ssvc_tier"],
            "is_accepted": f["is_accepted"],
            "why_summary": f["why_summary"],
        }
        if f["ssvc_tier"] in ("Act", "Attend", "Track*") or f["in_kev"] or f["epss_status"] == "epss_unscored":
            priority_dots.append(pt)
        else:
            dormant_dots.append(pt)

    scatter_points = priority_dots + dormant_dots[:140]

    overdue_count = sum(
        1 for f in group_scoped if not f["is_accepted"] and f["sla_status"] == "overdue"
    )
    kev_active_count = sum(1 for f in group_scoped if f["in_kev"] and not f["is_accepted"])
    accepted_count = sum(1 for f in group_scoped if f["is_accepted"])
    noise_reduction_pct = (
        round((1.0 - (act_total / raw_total)) * 100.0, 1) if raw_total > 0 else 0.0
    )

    pending_exceptions = [
        {
            "id": e.id,
            "finding_id": e.finding_id,
            "dedupe_key": e.dedupe_key,
            "requester": e.requester,
            "justification": e.justification,
            "compensating_note": e.compensating_note,
            "expires_in_days": e.expires_in_days,
            "requested_at": ensure_utc(e.requested_at).isoformat(),
            "expires_at": ensure_utc(e.expires_at).isoformat(),
            "status": e.status,
        }
        for e in exc_rows
        if e.status == "pending"
    ]

    sorted_for_table = sorted(
        stage_filtered,
        key=lambda i: (
            0 if i["is_accepted"] else TIER_ORDER.get(i["ssvc_tier"], 0),
            1 if i["in_kev"] else 0,
            i["epss_score"] if i["epss_score"] is not None else 0.25,
            i["cvss_score"],
        ),
        reverse=True,
    )
    findings_table = [
        {
            "id": i["id"],
            "cve_id": i["cve_id"],
            "title": i["title"],
            "package": i["package"],
            "installed_version": i["installed_version"],
            "fixed_version": i["fixed_version"],
            "asset_id": i["asset_id"],
            "hostname": i["hostname"],
            "owner_team": i["owner_team"],
            "effective_exposure": i["effective_exposure"],
            "exposure_assumed": i["exposure_assumed"],
            "runtime_loaded": i["runtime_loaded"],
            "cvss_score": i["cvss_score"],
            "epss_score": i["epss_score"],
            "epss_status": i["epss_status"],
            "in_kev": i["in_kev"],
            "ssvc_tier": i["ssvc_tier"],
            "is_accepted": i["is_accepted"],
            "sla_status": i["sla_status"],
            "sla_label": i["sla_label"],
            "days_remaining": i["days_remaining"],
            "compensating_control_cited": i["compensating_control_cited"],
            "reported_by": i["reported_by"],
        }
        for i in sorted_for_table[:150]
    ]

    return {
        "active_scan": {
            "slug": active_scan.slug,
            "title": active_scan.title,
            "description": active_scan.description,
            "reference_time": ref_time.isoformat(),
            "raw_findings_count": active_scan.raw_findings_count,
            "deduped_findings_count": active_scan.deduped_findings_count,
        },
        "available_scans": [
            {
                "slug": s.slug,
                "title": s.title,
                "is_active": s.is_active,
                "raw_findings_count": s.raw_findings_count,
                "deduped_findings_count": s.deduped_findings_count,
            }
            for s in all_scans
        ],
        "asset_groups": ["all", "edge-payments", "corporate-edge", "data-platform", "internal-compute"],
        "selected_stage": stage,
        "selected_asset_group": asset_group,
        "selected_owner_team": owner_team,
        "funnel": funnel,
        "kpis": {
            "noise_reduction_pct": noise_reduction_pct,
            "overdue_count": overdue_count,
            "kev_active_count": kev_active_count,
            "accepted_count": accepted_count,
            "pending_exceptions_count": len(pending_exceptions),
            "upgrade_actions_count": len(fix_cards),
        },
        "team_sla": team_sla,
        "spotlights": spotlights,
        "scatter": scatter_points,
        "kanban": kanban,
        "findings_table": findings_table,
        "pending_exceptions": pending_exceptions,
        "filtered_findings_count": len(stage_filtered),
    }


def get_finding_detail(db: Session, finding_id: str) -> dict[str, Any] | None:
    rec = db.get(FindingRecord, finding_id)
    if not rec:
        return None
    scan = db.get(ScanRunRecord, rec.scan_slug) or _get_active_scan(db)
    ref_time = ensure_utc(scan.reference_time)
    assets = _load_asset_map(db)

    exc_rows = db.query(RiskExceptionRecord).filter(RiskExceptionRecord.dedupe_key == rec.dedupe_key).all()
    active_exc: dict[str, RiskExceptionRecord] = {}
    pending_exc: dict[str, RiskExceptionRecord] = {}
    history_exc: list[dict[str, Any]] = []
    for e in exc_rows:
        if e.status == "approved" and is_exception_currently_active(e, ref_time):
            active_exc[e.dedupe_key] = e
        elif e.status == "pending":
            pending_exc[e.dedupe_key] = e
        history_exc.append(
            {
                "id": e.id,
                "requester": e.requester,
                "approver": e.approver,
                "justification": e.justification,
                "compensating_note": e.compensating_note,
                "expires_in_days": e.expires_in_days,
                "status": (
                    "expired"
                    if e.status == "approved" and not is_exception_currently_active(e, ref_time)
                    else e.status
                ),
                "expires_at": ensure_utc(e.expires_at).isoformat(),
            }
        )

    detail = _strip_internal_dts(
        _serialize_finding_row(rec, assets.get(rec.asset_id), ref_time, active_exc, pending_exc)
    )

    # Sibling assets sharing the same fix_group_id in this scan
    siblings = (
        db.query(FindingRecord)
        .filter(
            FindingRecord.scan_slug == rec.scan_slug,
            FindingRecord.fix_group_id == rec.fix_group_id,
        )
        .all()
    )
    affected_assets = sorted(
        {
            (
                s.asset_id,
                assets[s.asset_id].hostname if s.asset_id in assets else s.asset_id,
                s.effective_exposure,
                s.ssvc_tier,
            )
            for s in siblings
        }
    )

    # Analyst playbook guidance tailored to SSVC tier
    if detail["ssvc_tier"] == "Act":
        playbook = {
            "headline": f"Emergency 7-Day Remediation — {detail['package']} → {detail['fixed_version'] or 'Virtual Patch'}",
            "steps": [
                f"Deploy `{detail['package']}` `{detail['fixed_version'] or 'vendor hotfix'}` to `{detail['hostname']}` ({detail['owner_team']}).",
                "Trigger immediate post-deploy Trivy/Grype verification scan — Sieve closes findings ONLY when absent from a new scan.",
                "If emergency change freeze blocks deploy >24h, enable edge WAF virtual patch rule to downgrade exposure while patch stages.",
            ],
            "avoid_mistake": "Do not close the vulnerability solely because a Jira ticket was opened, and do not attempt risk acceptance on internet-facing CISA KEV findings.",
        }
    elif detail["compensating_control_cited"]:
        playbook = {
            "headline": "Controlled Edge Exposure — Patch Within 30-Day Attend Window",
            "steps": [
                f"Verify compensating control remains in block mode: `{detail['compensating_control_cited']}`.",
                f"Upgrade `{detail['package']}` to `{detail['fixed_version'] or 'patched release'}` during standard release window.",
            ],
            "avoid_mistake": "Never delete or suppress a finding just because a WAF rule is active — compensating controls reduce urgency, not underlying code debt.",
        }
    else:
        playbook = {
            "headline": f"Scheduled Backlog Hygiene ({detail['ssvc_tier']} — {detail['sla_days']}d SLA)",
            "steps": [
                f"Bundle `{detail['package']}` upgrade into next scheduled container image or OS maintenance cycle.",
                "Request a time-boxed dual-control risk exception (1–180 days) only if upstream vendor fix is unavailable.",
            ],
            "avoid_mistake": "Avoid burning emergency sprint capacity on low-EPSS internal or non-runtime dependencies ahead of Act/Attend items.",
        }

    detail["sibling_findings_in_fix_group"] = len(siblings)
    detail["affected_assets"] = [
        {"asset_id": a[0], "hostname": a[1], "effective_exposure": a[2], "ssvc_tier": a[3]}
        for a in affected_assets
    ]
    detail["exceptions"] = history_exc
    detail["analyst_playbook"] = playbook
    detail["can_request_exception"] = not (detail["in_kev"] and detail["effective_exposure"] == "internet_facing")
    return detail


def activate_scan(db: Session, slug: str) -> dict[str, Any]:
    target = db.get(ScanRunRecord, slug)
    if not target:
        raise KeyError(f"Scan '{slug}' not found.")
    for s in db.query(ScanRunRecord).all():
        s.is_active = s.slug == slug
    db.commit()
    return get_console_view(db)


def ingest_custom_scan(
    db: Session,
    raw_text: str,
    scanner_format: str,
    scan_title: str,
    default_asset_id: str,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    parsed = parse_scanner_payload(
        raw_text=raw_text,
        scanner_format=scanner_format,
        default_asset_id=default_asset_id,
        default_seen_at=now,
    )
    if not parsed:
        raise ValueError("No valid CVE vulnerability records were found in the submitted scanner payload.")

    slug_base = re.sub(r"[^a-z0-9]+", "_", scan_title.strip().lower()).strip("_") or "uploaded_scan"
    slug = f"{slug_base}_{now.strftime('%H%M%S')}"
    prev_active = _get_active_scan(db)
    assets = _load_asset_map(db)
    enabled_policies = {r.policy_id: r.enabled for r in db.query(PolicyStateRecord).all()}

    raw_cnt, dedup_cnt = persist_findings_for_scan(
        db=db,
        scan_slug=slug,
        raw_findings=parsed,
        reference_time=now,
        asset_lookup=assets,
        enabled_policies=enabled_policies,
    )

    for s in db.query(ScanRunRecord).all():
        s.is_active = False

    db.add(
        ScanRunRecord(
            slug=slug,
            title=scan_title.strip(),
            description=f"Custom ingested {scanner_format} report ({raw_cnt} raw rows → {dedup_cnt} deduplicated).",
            reference_time=now,
            raw_findings_count=raw_cnt,
            deduped_findings_count=dedup_cnt,
            is_active=True,
            previous_scan_slug=prev_active.slug,
        )
    )
    db.commit()
    return get_console_view(db)


def get_drift_comparison(db: Session, from_slug: str, to_slug: str) -> dict[str, Any]:
    from_scan = db.get(ScanRunRecord, from_slug)
    to_scan = db.get(ScanRunRecord, to_slug)
    if not from_scan or not to_scan:
        raise KeyError("Both `from` and `to` scan slugs must exist.")

    assets = _load_asset_map(db)
    from_rows = db.query(FindingRecord).filter(FindingRecord.scan_slug == from_slug).all()
    to_rows = db.query(FindingRecord).filter(FindingRecord.scan_slug == to_slug).all()

    from_ser = [
        _strip_internal_dts(_serialize_finding_row(r, assets.get(r.asset_id), ensure_utc(from_scan.reference_time), {}, {}))
        for r in from_rows
    ]
    to_ser = [
        _strip_internal_dts(_serialize_finding_row(r, assets.get(r.asset_id), ensure_utc(to_scan.reference_time), {}, {}))
        for r in to_rows
    ]

    drift = compute_scan_drift(
        from_scan=from_slug,
        to_scan=to_slug,
        from_findings=from_ser,
        to_findings=to_ser,
        prior_resolved_keys=PRIOR_RESOLVED_KEYS,
    )
    return {
        "from_scan": {"slug": from_scan.slug, "title": from_scan.title},
        "to_scan": {"slug": to_scan.slug, "title": to_scan.title},
        "summary": {
            "new": drift.new_count,
            "fixed": drift.fixed_count,
            "regressed": drift.regressed_count,
            "persisting": drift.persisting_count,
        },
        "items": drift.items[:120],
    }


def update_fix_group_ticket(
    db: Session,
    fix_group_id: str,
    ticket_created: bool,
    ticket_key: str | None,
    assigned_owner: str | None,
) -> dict[str, Any]:
    clean_id = fix_group_id.removesuffix("-accepted")
    st = db.get(FixGroupStateRecord, clean_id)
    if st is None:
        st = FixGroupStateRecord(
            fix_group_id=clean_id,
            ticket_created=ticket_created,
            ticket_key=ticket_key,
            assigned_owner=assigned_owner,
            updated_at=datetime.now(UTC),
        )
        db.add(st)
    else:
        st.ticket_created = ticket_created
        if ticket_key is not None:
            st.ticket_key = ticket_key
        if assigned_owner is not None:
            st.assigned_owner = assigned_owner
        st.updated_at = datetime.now(UTC)
    db.commit()
    return {
        "fix_group_id": clean_id,
        "ticket_created": st.ticket_created,
        "ticket_key": st.ticket_key,
        "assigned_owner": st.assigned_owner,
        "note": "Ticket metadata saved. Underlying findings remain open until a subsequent scan verifies remediation.",
    }


def submit_exception(
    db: Session,
    finding_id: str,
    requester_identity: str,
    justification: str,
    compensating_note: str,
    expires_in_days: int,
) -> dict[str, Any]:
    finding = db.get(FindingRecord, finding_id)
    if not finding:
        raise KeyError(f"Finding '{finding_id}' not found.")
    scan = db.get(ScanRunRecord, finding.scan_slug) or _get_active_scan(db)
    exc = create_risk_exception(
        finding=finding,
        requester=requester_identity,
        justification=justification,
        compensating_note=compensating_note,
        expires_in_days=expires_in_days,
        reference_time=ensure_utc(scan.reference_time),
    )
    db.add(exc)
    db.commit()
    return {
        "id": exc.id,
        "finding_id": exc.finding_id,
        "requester": exc.requester,
        "status": exc.status,
        "expires_in_days": exc.expires_in_days,
        "expires_at": ensure_utc(exc.expires_at).isoformat(),
    }


def approve_exception_by_id(
    db: Session,
    exception_id: str,
    approver_identity: str,
) -> dict[str, Any]:
    exc = db.get(RiskExceptionRecord, exception_id)
    if not exc:
        raise KeyError(f"Risk exception '{exception_id}' not found.")
    active_scan = _get_active_scan(db)
    approve_risk_exception(
        record=exc,
        approver_identity=approver_identity,
        reference_time=ensure_utc(active_scan.reference_time),
    )
    db.commit()
    return {
        "id": exc.id,
        "finding_id": exc.finding_id,
        "requester": exc.requester,
        "approver": exc.approver,
        "status": exc.status,
        "expires_at": ensure_utc(exc.expires_at).isoformat(),
    }


def revoke_exception_by_id(db: Session, exception_id: str) -> dict[str, Any]:
    exc = db.get(RiskExceptionRecord, exception_id)
    if not exc:
        raise KeyError(f"Risk exception '{exception_id}' not found.")
    db.delete(exc)
    db.commit()
    return {"revoked": exception_id}


def list_policies_with_state(db: Session) -> list[dict[str, Any]]:
    states = {r.policy_id: r.enabled for r in db.query(PolicyStateRecord).all()}
    active_scan = _get_active_scan(db)
    rows = db.query(FindingRecord).filter(FindingRecord.scan_slug == active_scan.slug).all()
    hit_counts: dict[str, int] = {}
    for r in rows:
        for pid in json.loads(r.matched_policies_json or "[]"):
            hit_counts[pid] = hit_counts.get(pid, 0) + 1

    out: list[dict[str, Any]] = []
    for p in load_all_policies():
        out.append(
            {
                "id": p.id,
                "name": p.name,
                "status": p.status,
                "enabled": states.get(p.id, True),
                "ssvc_outcome": p.ssvc_outcome,
                "sla_days": p.sla_days,
                "mitre_tactic": p.mitre_tactic,
                "mitre_technique": p.mitre_technique,
                "description": p.description,
                "conditions": p.conditions,
                "recommended_action": p.recommended_action,
                "active_scan_matches": hit_counts.get(p.id, 0),
                "raw_yaml": p.raw_yaml,
                "sigma_yaml": export_policy_sigma(p),
            }
        )
    return out


def toggle_policy_state(db: Session, policy_id: str, enabled: bool) -> dict[str, Any]:
    known = {p.id for p in load_all_policies()}
    if policy_id not in known:
        raise KeyError(f"Policy '{policy_id}' not found.")
    rec = db.get(PolicyStateRecord, policy_id)
    if rec is None:
        rec = PolicyStateRecord(policy_id=policy_id, enabled=enabled)
        db.add(rec)
    else:
        rec.enabled = enabled
    db.commit()
    return {"policy_id": policy_id, "enabled": rec.enabled}


def _recompute_findings_for_asset(db: Session, asset_id: str) -> None:
    """Deterministically re-evaluate SSVC, SLA, and YAML policies for an asset without losing history."""
    assets = _load_asset_map(db)
    asset = assets.get(asset_id)
    if not asset:
        return
    enabled_policies = {r.policy_id: r.enabled for r in db.query(PolicyStateRecord).all()}
    scans_by_slug = {s.slug: ensure_utc(s.reference_time) for s in db.query(ScanRunRecord).all()}

    rows = db.query(FindingRecord).filter(FindingRecord.asset_id == asset_id).all()
    for rec in rows:
        ref_time = scans_by_slug.get(rec.scan_slug, datetime.now(UTC))
        cve_ctx = enrich_cve(
            cve_id=rec.cve_id,
            scanner_title=rec.title,
            scanner_cvss=rec.cvss_score,
            scanner_vector=rec.cvss_vector,
        )
        decision = evaluate_ssvc(
            cve=cve_ctx,
            asset=asset,
            package=rec.package,
            installed_version=rec.installed_version,
            fixed_version=rec.fixed_version,
        )
        due_at, sla_days = compute_due_at(ensure_utc(rec.first_seen), decision.ssvc_tier)
        sla_chip = compute_sla_chip(ensure_utc(rec.first_seen), due_at, ref_time)
        reported_by = json.loads(rec.reported_by_json or "[]")

        pol_ctx = {
            "in_kev": cve_ctx.in_kev,
            "kev_ransomware_use": cve_ctx.kev_ransomware_use,
            "effective_exposure": asset.effective_exposure,
            "exposure_assumed": asset.exposure_assumed,
            "has_compensating_control": decision.compensating_control_cited is not None,
            "runtime_loaded": decision.runtime_loaded,
            "epss_score": cve_ctx.epss_score,
            "epss_status": cve_ctx.epss_status,
            "cvss_score": cve_ctx.cvss_score,
            "automatable": cve_ctx.automatable,
            "mission_critical_or_pci": (
                asset.business_criticality == "mission_critical"
                or asset.data_classification == "pci_pii"
            ),
            "scanner_count": len(reported_by),
            "is_overdue": sla_chip.status == "overdue",
            "ssvc_tier": decision.ssvc_tier,
        }
        rec.runtime_loaded = decision.runtime_loaded
        rec.effective_exposure = asset.effective_exposure
        rec.exposure_assumed = asset.exposure_assumed
        rec.ssvc_tier = decision.ssvc_tier
        rec.base_ssvc_tier = decision.base_ssvc_tier
        rec.why_summary = decision.why_summary
        rec.decision_path_json = json.dumps([s.__dict__ for s in decision.decision_path])
        rec.matched_policies_json = json.dumps(evaluate_policies(pol_ctx, enabled_map=enabled_policies))
        rec.compensating_control_cited = decision.compensating_control_cited
        rec.sla_due_at = due_at
        rec.sla_days = sla_days
        rec.remediation_cli = decision.remediation_cli


def list_assets_inventory(db: Session) -> list[dict[str, Any]]:
    active_scan = _get_active_scan(db)
    assets = _load_asset_map(db)
    rows = db.query(FindingRecord).filter(FindingRecord.scan_slug == active_scan.slug).all()

    by_asset: dict[str, list[FindingRecord]] = {}
    for r in rows:
        by_asset.setdefault(r.asset_id, []).append(r)

    out: list[dict[str, Any]] = []
    for asset_id, profile in assets.items():
        f_list = by_asset.get(asset_id, [])
        act_c = sum(1 for r in f_list if r.ssvc_tier == "Act")
        attend_c = sum(1 for r in f_list if r.ssvc_tier == "Attend")
        kev_cves = sorted({r.cve_id for r in f_list if r.in_kev})
        top_cves = sorted({r.cve_id for r in f_list if r.ssvc_tier in ("Act", "Attend")})
        runtime_c = sum(1 for r in f_list if r.runtime_loaded)
        dormant_c = len(f_list) - runtime_c
        out.append(
            {
                "asset_id": profile.asset_id,
                "hostname": profile.hostname,
                "asset_group": profile.asset_group,
                "environment": profile.environment,
                "exposure": profile.exposure,
                "effective_exposure": profile.effective_exposure,
                "exposure_assumed": profile.exposure_assumed,
                "business_criticality": profile.business_criticality,
                "data_classification": profile.data_classification,
                "owner_team": profile.owner_team,
                "runtime_loaded_packages": sorted(profile.runtime_loaded_packages),
                "compensating_controls": [
                    {
                        "control_type": c.control_type,
                        "rule_id": c.rule_id,
                        "description": c.description,
                        "covered_cves": list(c.covered_cves),
                    }
                    for c in profile.compensating_controls
                ],
                "metrics": {
                    "total_findings": len(f_list),
                    "runtime_findings": runtime_c,
                    "dormant_findings": dormant_c,
                    "act_count": act_c,
                    "attend_count": attend_c,
                    "kev_cves": kev_cves,
                    "priority_cves": top_cves[:6],
                },
            }
        )

    out.sort(
        key=lambda a: (
            1 if a["exposure_assumed"] else 0,
            a["metrics"]["act_count"],
            a["metrics"]["attend_count"],
            a["metrics"]["total_findings"],
        ),
        reverse=True,
    )
    return out


def update_asset_exposure_posture(
    db: Session,
    asset_id: str,
    exposure: str,
) -> dict[str, Any]:
    rec = db.get(AssetRecord, asset_id)
    if not rec:
        raise KeyError(f"Asset '{asset_id}' not found.")
    rec.exposure = exposure
    db.flush()
    _recompute_findings_for_asset(db, asset_id)
    db.commit()
    return next(a for a in list_assets_inventory(db) if a["asset_id"] == asset_id)


def add_asset_compensating_control(
    db: Session,
    asset_id: str,
    control_type: str,
    rule_id: str,
    description: str,
    covered_cves: list[str],
) -> dict[str, Any]:
    rec = db.get(AssetRecord, asset_id)
    if not rec:
        raise KeyError(f"Asset '{asset_id}' not found.")
    existing = json.loads(rec.compensating_controls_json or "[]")
    clean_cves = sorted({c.strip().upper() for c in covered_cves if c.strip()})
    existing = [c for c in existing if c.get("rule_id") != rule_id]
    existing.append(
        {
            "control_type": control_type,
            "rule_id": rule_id.strip(),
            "description": description.strip(),
            "covered_cves": clean_cves,
        }
    )
    rec.compensating_controls_json = json.dumps(existing)
    db.flush()
    _recompute_findings_for_asset(db, asset_id)
    db.commit()
    return next(a for a in list_assets_inventory(db) if a["asset_id"] == asset_id)


def remove_asset_compensating_control(
    db: Session,
    asset_id: str,
    rule_id: str,
) -> dict[str, Any]:
    rec = db.get(AssetRecord, asset_id)
    if not rec:
        raise KeyError(f"Asset '{asset_id}' not found.")
    existing = json.loads(rec.compensating_controls_json or "[]")
    updated = [c for c in existing if c.get("rule_id") != rule_id]
    if len(updated) == len(existing):
        raise KeyError(f"Compensating control '{rule_id}' not found on '{asset_id}'.")
    rec.compensating_controls_json = json.dumps(updated)
    db.flush()
    _recompute_findings_for_asset(db, asset_id)
    db.commit()
    return next(a for a in list_assets_inventory(db) if a["asset_id"] == asset_id)
