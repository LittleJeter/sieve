"""Negative abuse-case regression tests from the post-build AppSec audit of Sieve."""

from __future__ import annotations

import importlib
import os

import pytest
from fastapi.testclient import TestClient

os.environ["SIEVE_DATABASE_URL"] = "sqlite:////tmp/sieve_test_appsec.db"

from app.database import Base, SessionLocal, engine
from app.engine.ssvc import build_remediation_cli
from app.exporters import _safe_csv_cell
from app.main import create_app
from app.scenarios import seed_all_scenarios
from app.security import rate_limiter

ANALYST = {"X-API-Key": "sieve-dev-analyst-key"}
APPROVER = {"X-API-Key": "sieve-dev-approver-key"}
VIEWER = {"X-API-Key": "sieve-dev-viewer-key"}


@pytest.fixture(autouse=True)
def fresh_db(monkeypatch):
    monkeypatch.delenv("SIEVE_ENV", raising=False)
    monkeypatch.delenv("SIEVE_API_KEYS_JSON", raising=False)
    monkeypatch.delenv("SIEVE_REQUIRE_AUTH", raising=False)
    rate_limiter.reset()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_all_scenarios(db, force_reset=True)
    yield


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app())


@pytest.fixture()
def strict_client(monkeypatch) -> TestClient:
    """Client with the loopback demo bypass disabled, as in a shared deployment."""
    monkeypatch.setenv("SIEVE_REQUIRE_AUTH", "true")
    return TestClient(create_app())


def _internal_finding_id(client: TestClient) -> str:
    return client.get("/api/v1/console?search=batch-etl-04").json()["scatter"][0]["id"]


def test_mutations_require_auth_and_correct_role(strict_client: TestClient):
    assert strict_client.post("/api/v1/reset").status_code == 401
    assert strict_client.post("/api/v1/reset", headers={"X-API-Key": "wrong"}).status_code == 401
    assert strict_client.post("/api/v1/reset", headers=ANALYST).status_code == 403
    assert strict_client.post("/api/v1/scans/clean_baseline/activate", headers=VIEWER).status_code == 403
    assert (
        strict_client.patch("/api/v1/policies/SV-POL-001/toggle", json={"enabled": False}, headers=ANALYST).status_code
        == 403
    )


def test_requester_is_server_bound_and_self_approval_blocked(strict_client: TestClient):
    fid = _internal_finding_id(strict_client)
    created = strict_client.post(
        "/api/v1/exceptions",
        json={
            "finding_id": fid,
            "justification": "Internal batch worker, rebuilt next quarter.",
            "expires_in_days": 30,
            "requester": "derek.lin@acme-fin.io",  # spoof attempt
        },
        headers=ANALYST,
    )
    assert created.status_code == 201
    # Requester comes from the API key, not the body
    assert created.json()["requester"] == "maya.patel@acme-fin.io"

    # Analyst role cannot approve at all
    exc_id = created.json()["id"]
    assert strict_client.post(f"/api/v1/exceptions/{exc_id}/approve", headers=ANALYST).status_code == 403


def test_approver_cannot_approve_own_request_even_with_spoofed_body(strict_client: TestClient):
    fid = _internal_finding_id(strict_client)
    created = strict_client.post(
        "/api/v1/exceptions",
        json={"finding_id": fid, "justification": "Approver filing their own exception.", "expires_in_days": 10},
        headers=APPROVER,
    )
    exc_id = created.json()["id"]
    resp = strict_client.post(
        f"/api/v1/exceptions/{exc_id}/approve",
        json={"approver": "someone.else@acme-fin.io"},
        headers=APPROVER,
    )
    assert resp.status_code == 400
    assert "Dual-control" in resp.json()["detail"]


@pytest.mark.parametrize("days", [-1, 0, 181, 9999])
def test_out_of_range_expiry_rejected(client: TestClient, days: int):
    fid = _internal_finding_id(client)
    resp = client.post(
        "/api/v1/exceptions",
        json={"finding_id": fid, "justification": "Trying an invalid expiry window.", "expires_in_days": days},
        headers=ANALYST,
    )
    assert resp.status_code == 422


def test_oversized_payloads_return_413(client: TestClient, monkeypatch):
    monkeypatch.setenv("SIEVE_MAX_UPLOAD_BYTES", "2048")
    big = "x" * 5000
    resp = client.post(
        "/api/v1/ingest",
        json={"raw_text": big, "scan_title": "Too big"},
        headers=ANALYST,
    )
    assert resp.status_code == 413

    up = client.post(
        "/api/v1/ingest/upload",
        files={"file": ("scan.json", b"{" + b" " * 6000 + b"}", "application/json")},
        headers={**ANALYST, "Content-Length": "100"},
    )
    assert up.status_code == 413


def test_write_burst_is_rate_limited(client: TestClient, monkeypatch):
    monkeypatch.setenv("SIEVE_WRITE_RATE_LIMIT_PER_MIN", "5")
    codes = [
        client.patch("/api/v1/fix-groups/fg-test", json={"ticket_created": True}, headers=ANALYST).status_code
        for _ in range(8)
    ]
    assert 429 in codes
    blocked = client.patch("/api/v1/fix-groups/fg-test", json={"ticket_created": True}, headers=ANALYST)
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


@pytest.mark.parametrize("path", ["/.env", "/.git/HEAD", "/.aws/credentials", "/api/v1/..%2f..%2fetc/passwd"])
def test_dotfiles_and_traversal_return_404(client: TestClient, path: str):
    assert client.get(path).status_code == 404


def test_security_headers_present(client: TestClient):
    resp = client.get("/api/v1/health")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]


def test_sql_and_script_payloads_stay_inert(client: TestClient):
    resp = client.get("/api/v1/console", params={"search": "' OR 1=1 --"})
    assert resp.status_code == 200
    assert resp.json()["filtered_findings_count"] == 0

    xss = client.post(
        "/api/v1/ingest",
        json={
            "raw_text": (
                "CVE,Host,Name,Package,Installed Version\n"
                "CVE-2023-0286,<script>alert(1)</script>,<img src=x onerror=alert(1)>,openssl,3.0.1\n"
            ),
            "scanner_format": "nessus",
            "scan_title": "XSS probe",
        },
        headers=ANALYST,
    )
    assert xss.status_code == 200
    # Stored as plain text; the React UI renders it as text nodes, never HTML
    assert any("<script>" in p["asset_id"] for p in xss.json()["scatter"])


def test_shell_metacharacters_are_quoted_in_remediation_cli():
    cli = build_remediation_cli("evil.host; rm -rf /", "pkg$(id)", "1.0", "2.0`whoami`")
    assert "'evil.host; rm -rf /'" in cli
    assert "'pkg$(id)'" in cli
    assert "'2.0`whoami`'" in cli


def test_csv_formula_injection_neutralized():
    assert _safe_csv_cell("=HYPERLINK(\"http://evil\")").startswith("'=")
    assert _safe_csv_cell("@SUM(A1)").startswith("'@")
    assert _safe_csv_cell("log4j-core") == "log4j-core"


def test_asset_what_if_routes_enforce_rbac_and_strict_input_validation(strict_client: TestClient):
    # Anonymous and viewer role blocked from mutating asset exposure or WAF controls
    assert (
        strict_client.patch(
            "/api/v1/assets/shadow-webhook-relay/exposure",
            json={"exposure": "internal"},
        ).status_code
        == 401
    )
    assert (
        strict_client.patch(
            "/api/v1/assets/shadow-webhook-relay/exposure",
            json={"exposure": "internal"},
            headers=VIEWER,
        ).status_code
        == 403
    )
    assert (
        strict_client.delete(
            "/api/v1/assets/docs-confluence-01/controls/CF-WAF-942190",
            headers=VIEWER,
        ).status_code
        == 403
    )

    # Invalid enum, shell metacharacters in rule_id, and malformed CVE IDs fail closed with 422
    assert (
        strict_client.patch(
            "/api/v1/assets/shadow-webhook-relay/exposure",
            json={"exposure": "public_dmz_bypass"},
            headers=ANALYST,
        ).status_code
        == 422
    )
    assert (
        strict_client.post(
            "/api/v1/assets/edge-vpn-gw-01/controls",
            json={
                "control_type": "waf_virtual_patch",
                "rule_id": "BAD; rm -rf /",
                "description": "Attempting shell metacharacters in WAF rule ID",
                "covered_cves": ["CVE-2023-4966"],
            },
            headers=ANALYST,
        ).status_code
        == 422
    )
    assert (
        strict_client.post(
            "/api/v1/assets/edge-vpn-gw-01/controls",
            json={
                "control_type": "waf_virtual_patch",
                "rule_id": "VALID-RULE-01",
                "description": "Invalid CVE identifier test payload",
                "covered_cves": ["NOT-A-CVE"],
            },
            headers=ANALYST,
        ).status_code
        == 422
    )


def test_production_requires_keys_and_hides_docs(monkeypatch):
    monkeypatch.setenv("SIEVE_ENV", "production")
    monkeypatch.delenv("SIEVE_API_KEYS_JSON", raising=False)
    import app.main as main_mod

    with pytest.raises(RuntimeError):
        importlib.reload(main_mod)

    monkeypatch.setenv(
        "SIEVE_API_KEYS_JSON", '{"prod-key-123": {"identity": "ops@acme-fin.io", "role": "admin"}}'
    )
    main_mod = importlib.reload(main_mod)
    prod_client = TestClient(main_mod.create_app())
    assert prod_client.get("/docs").status_code == 404
    assert prod_client.get("/openapi.json").status_code == 404
    # No loopback bypass in production
    assert prod_client.post("/api/v1/reset").status_code == 401

    monkeypatch.delenv("SIEVE_ENV", raising=False)
    monkeypatch.delenv("SIEVE_API_KEYS_JSON", raising=False)
    importlib.reload(main_mod)
