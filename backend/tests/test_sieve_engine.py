"""Comprehensive unit and API verification tests for Sieve's deterministic vulnerability engine."""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

os.environ["SIEVE_DATABASE_URL"] = "sqlite:////tmp/sieve_test_engine.db"

from app.database import Base, RiskExceptionRecord, SessionLocal, engine
from app.engine.validate_policies import validate_all
from app.ingest.normalizer import deduplicate_findings, parse_scanner_payload
from app.intel.enrich import enrich_cve
from app.main import create_app
from app.scenarios import seed_all_scenarios
from app.security import rate_limiter


@pytest.fixture(autouse=True)
def reset_test_db():
    rate_limiter.reset()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_all_scenarios(db, force_reset=True)
    yield


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


def test_all_10_yaml_policies_pass_fixtures_and_sigma_export():
    assert validate_all() == 0


def test_multi_scanner_trivy_grype_nessus_deduplication():
    trivy_doc = json.dumps(
        {
            "ArtifactName": "pay-api-prod-01:latest",
            "Results": [
                {
                    "Target": "pom.xml",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-44228",
                            "PkgName": "log4j-core",
                            "InstalledVersion": "2.14.1",
                            "FixedVersion": "2.17.1",
                            "Title": "Log4Shell RCE",
                        }
                    ],
                }
            ],
        }
    )
    grype_doc = json.dumps(
        {
            "source": {"target": "pay-api-prod-01"},
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-2021-44228",
                        "fix": {"versions": ["2.17.1"]},
                    },
                    "artifact": {"name": "log4j-core", "version": "2.14.1"},
                }
            ],
        }
    )
    nessus_csv = (
        "CVE,Risk,Host,Name,Plugin Output,Solution,CVSS v3.0 Base Score\n"
        "CVE-2021-44228,Critical,pay-api-prod-01.acme-fin.io,Apache Log4j RCE,"
        "Installed package : log4j-core-2.14.1,Upgrade to : 2.17.1,10.0\n"
    )

    r1 = parse_scanner_payload(trivy_doc, scanner_format="auto")
    r2 = parse_scanner_payload(grype_doc, scanner_format="auto")
    r3 = parse_scanner_payload(nessus_csv, scanner_format="auto")
    assert len(r1) == 1 and len(r2) == 1 and len(r3) == 1

    deduped = deduplicate_findings(r1 + r2 + r3)
    assert len(deduped) == 1
    assert deduped[0].raw_sightings == 3
    assert deduped[0].reported_by == ["grype", "nessus", "trivy"]
    assert deduped[0].fixed_version == "2.17.1"


def test_epss_unscored_invariant_never_defaults_to_zero(client: TestClient):
    ctx = enrich_cve("CVE-2024-47195", scanner_cvss=8.6)
    assert ctx.epss_status == "epss_unscored"
    assert ctx.epss_score is None

    resp = client.get("/api/v1/console?search=CVE-2024-47195")
    assert resp.status_code == 200
    pts = resp.json()["scatter"]
    assert len(pts) == 1
    # Must land in Attend on unclassified asset treated as internet-facing, NEVER Track
    assert pts[0]["epss_status"] == "epss_unscored"
    assert pts[0]["ssvc_tier"] == "Attend"
    assert pts[0]["effective_exposure"] == "internet_facing"


def test_quarter_close_funnel_ssvc_showcase_and_log4j_fix_group(client: TestClient):
    resp = client.get("/api/v1/console")
    assert resp.status_code == 200
    body = resp.json()

    funnel = {item["key"]: item["count"] for item in body["funnel"]}
    assert funnel["all"] == 1240
    assert funnel["deduped"] == 612
    assert funnel["runtime"] == 188
    assert funnel["exposed"] == 41
    assert funnel["act"] == 7

    # Log4j upgrade action clears 14 findings across 3 assets
    all_cards = (
        body["kanban"]["Act"]
        + body["kanban"]["Attend"]
        + body["kanban"]["Track*"]
    )
    log4j_card = next(c for c in all_cards if c["package"] == "log4j-core")
    assert log4j_card["findings_cleared"] == 14
    assert len(log4j_card["assets_affected"]) == 3
    assert log4j_card["fixed_version"] == "2.17.1"
    assert log4j_card["ssvc_column"] == "Act"

    # Citrix Bleed is Act and flagged overdue
    citrix_card = next(c for c in body["kanban"]["Act"] if c["package"] == "netscaler-adc")
    assert citrix_card["sla_status"] == "overdue"

    # Confluence KEV behind WAF CF-WAF-942190 downgrades to Attend (never deleted, cites WAF control)
    conf_card = next(c for c in body["kanban"]["Attend"] if c["package"] == "confluence-server")
    detail = client.get(f"/api/v1/findings/{conf_card['sample_finding_id']}").json()
    assert detail["ssvc_tier"] == "Attend"
    assert detail["base_ssvc_tier"] == "Act"
    assert "CF-WAF-942190" in (detail["compensating_control_cited"] or "")

    # Unreachable CVSS 9.8 OpenSSL on internal batch-etl-04 lands in Track
    openssl_resp = client.get("/api/v1/console?search=CVE-2022-0778").json()
    pt = next(p for p in openssl_resp["scatter"] if p["asset_id"] == "batch-etl-04")
    assert pt["cvss_score"] == 9.8
    assert pt["ssvc_tier"] == "Track"
    assert pt["runtime_loaded"] is False


def test_marking_ticket_created_does_not_close_finding_and_drift_tracks_scan_closure(client: TestClient):
    console = client.get("/api/v1/console").json()
    log4j_card = next(c for c in console["kanban"]["Act"] if c["package"] == "log4j-core")

    patch_resp = client.patch(
        f"/api/v1/fix-groups/{log4j_card['fix_group_id']}",
        json={"ticket_created": True, "ticket_key": "SEC-1042"},
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert patch_resp.status_code == 200

    # Invariant 5: Finding is STILL open and in Act after marking Jira ticket created
    after_ticket = client.get("/api/v1/console").json()
    funnel = {s["key"]: s["count"] for s in after_ticket["funnel"]}
    assert funnel["act"] == 7

    # Drift between quarter_close_scan and after_patch_tuesday shows Fixed, Regressed, New, Persisting
    drift = client.get("/api/v1/drift?from=quarter_close_scan&to=after_patch_tuesday").json()
    assert drift["summary"]["fixed"] == 15  # 14 log4j-core + 1 moveit-transfer
    assert drift["summary"]["regressed"] == 1  # portal-web-01 curl 8.3.0 rollback
    assert drift["summary"]["new"] == 2
    assert drift["summary"]["persisting"] > 500


def test_risk_acceptance_dual_control_kev_block_and_auto_expiry(client: TestClient):
    console = client.get("/api/v1/console").json()
    citrix_card = next(c for c in console["kanban"]["Act"] if c["package"] == "netscaler-adc")

    # 1. Hard block: KEV on internet-facing asset cannot be risk-accepted
    kev_block = client.post(
        "/api/v1/exceptions",
        json={
            "finding_id": citrix_card["sample_finding_id"],
            "justification": "Attempting to defer Citrix Bleed patch on VPN appliance.",
            "expires_in_days": 14,
        },
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert kev_block.status_code == 400
    assert "CISA KEV" in kev_block.json()["detail"]

    # 2. Valid internal finding exception request by Maya -> self-approval by Maya must fail
    internal_resp = client.get("/api/v1/console?search=batch-etl-04").json()
    internal_fid = internal_resp["scatter"][0]["id"]
    created = client.post(
        "/api/v1/exceptions",
        json={
            "finding_id": internal_fid,
            "justification": "Isolated internal ETL worker scheduled for Q1 container rebuild.",
            "compensating_note": "No external ingress.",
            "expires_in_days": 30,
        },
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert created.status_code == 201
    exc_id = created.json()["id"]

    # Maya tries to approve her own request (even passing Derek's email in body!) -> rejected!
    self_approve = client.post(
        f"/api/v1/exceptions/{exc_id}/approve",
        json={"approver": "derek.lin@acme-fin.io"},
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert self_approve.status_code in (400, 403)

    # Derek (approver role, different user) approves -> succeeds
    approved = client.post(
        f"/api/v1/exceptions/{exc_id}/approve",
        headers={"X-API-Key": "sieve-dev-approver-key"},
    )
    assert approved.status_code == 200
    assert approved.json()["approver"] == "derek.lin@acme-fin.io"

    # Verify finding shows as accepted
    det = client.get(f"/api/v1/findings/{internal_fid}").json()
    assert det["is_accepted"] is True

    # 3. Expire the exception -> finding automatically reappears as unaccepted
    with SessionLocal() as db:
        rec = db.get(RiskExceptionRecord, exc_id)
        assert rec is not None
        rec.expires_at = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC) - timedelta(days=1)
        db.commit()

    det_after_expiry = client.get(f"/api/v1/findings/{internal_fid}").json()
    assert det_after_expiry["is_accepted"] is False


def test_clean_baseline_produces_zero_act_findings_and_exports_work(client: TestClient):
    act_resp = client.post(
        "/api/v1/scans/clean_baseline/activate",
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert act_resp.status_code == 200
    funnel = {s["key"]: s["count"] for s in act_resp.json()["funnel"]}
    assert funnel["act"] == 0

    # Switch back and test Markdown, Jira CSV, and JSON exports
    client.post(
        "/api/v1/scans/quarter_close_scan/activate",
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )

    md_resp = client.get("/api/v1/export?format=markdown")
    assert md_resp.status_code == 200
    assert "Sieve Executive Vulnerability & KEV Triage Brief" in md_resp.text

    csv_resp = client.get("/api/v1/export?format=jira_csv")
    assert csv_resp.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
    assert len(rows) > 10
    assert "Summary" in rows[0] and "SSVC Tier" in rows[0]

    json_resp = client.get("/api/v1/export?format=json")
    assert json_resp.status_code == 200
    assert json_resp.json()["schema_version"] == "sieve.report.v1"

    vex_resp = client.get("/api/v1/export?format=cyclonedx_vex")
    assert vex_resp.status_code == 200
    vex = vex_resp.json()
    assert vex["bomFormat"] == "CycloneDX"
    assert vex["specVersion"] == "1.5"
    states = {v["analysis"]["state"] for v in vex["vulnerabilities"]}
    justifications = {v["analysis"].get("justification") for v in vex["vulnerabilities"]}
    assert "exploitable" in states
    assert "not_affected" in states
    assert "code_not_reachable" in justifications
    assert "protected_at_perimeter" in justifications


def test_team_sla_filter_spotlights_and_what_if_virtual_patching(client: TestClient):
    base = client.get("/api/v1/console").json()
    assert len(base["team_sla"]) >= 6
    assert len(base["spotlights"]) == 3
    assert len(base["findings_table"]) > 50

    # Filter by owner_team=Payments Core -> 4 Act findings (2 on pay-api-prod-01, 2 on pay-api-prod-02)
    scoped = client.get("/api/v1/console", params={"owner_team": "Payments Core"}).json()
    scoped_funnel = {s["key"]: s["count"] for s in scoped["funnel"]}
    assert scoped_funnel["act"] == 4
    # Team strip keeps full org team counts so user can switch teams cleanly
    assert len(scoped["team_sla"]) == len(base["team_sla"])

    # Remove CF-WAF-942190 on docs-confluence-01 -> Confluence KEV escalates Attend -> Act (7 -> 8)
    rem = client.delete(
        "/api/v1/assets/docs-confluence-01/controls/CF-WAF-942190",
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert rem.status_code == 200
    after_rem = {s["key"]: s["count"] for s in client.get("/api/v1/console").json()["funnel"]}
    assert after_rem["deduped"] == 612  # Never deletes findings
    assert after_rem["act"] == 8

    # Simulate WAF virtual patch on edge-vpn-gw-01 (Citrix Bleed) -> downgrades Act -> Attend (8 -> 7)
    add = client.post(
        "/api/v1/assets/edge-vpn-gw-01/controls",
        json={
            "control_type": "waf_virtual_patch",
            "rule_id": "SIM-WAF-CITRIX",
            "description": "Block Citrix Bleed session header overflow at edge proxy",
            "covered_cves": ["CVE-2023-4966"],
        },
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert add.status_code == 201
    after_add = {s["key"]: s["count"] for s in client.get("/api/v1/console").json()["funnel"]}
    assert after_add["act"] == 7

    # Reclassify shadow-webhook-relay from unknown -> internal -> clears exposure_assumed
    reclass = client.patch(
        "/api/v1/assets/shadow-webhook-relay/exposure",
        json={"exposure": "internal"},
        headers={"X-API-Key": "sieve-dev-analyst-key"},
    )
    assert reclass.status_code == 200
    assert reclass.json()["exposure_assumed"] is False
    assert reclass.json()["effective_exposure"] == "internal"
