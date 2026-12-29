# Auditing My Own Vibe-Coded App: Security Holes Found & How We Fixed Them (`Sieve`)

> *"You can build an app in one weekend with AI. Someone can break it in 5 minutes, just by changing a number in the URL."*

## The 30-Second Plain-English Summary

1. **What we tested right after building Sieve:** Immediately after building Sieve's multi-scanner vulnerability normalizer, CISA SSVC decision engine, and React 19 UI, we ran our `post-build-appsec-audit` workflow against every state-changing API route, upload parser, CSV exporter, and SPA static fallback.
2. **What we hardened & caught:**
   - Bound every mutation (`POST /exceptions`, `POST /exceptions/{id}/approve`, `PATCH /fix-groups/{id}`, `POST /ingest`, `PATCH /policies/{id}/toggle`, `POST /reset`) to server-verified `X-API-Key` RBAC identities (`viewer`, `analyst`, `approver`, `admin`) using `secrets.compare_digest` — ignoring spoofed `"requester"` or `"approver"` emails in client JSON bodies.
   - Added CSV formula-injection neutralization (`=`, `+`, `-`, `@` prefix escaping) to the Jira remediation ticket exporter (`render_jira_remediation_csv`), `shlex.quote()` on every synthesized remediation CLI command, `2 MB` chunked upload limits (`413`), sliding-window write rate limiting (`429`), strict `Content-Security-Policy`, and hidden dotfile (`/.env`, `/.git/HEAD`) `404` blocking.
   - **Real bug caught by `test_appsec_hardening.py`:** When `frontend/dist` was present and `SIEVE_ENV=production` disabled FastAPI's `/docs` and `/openapi.json`, the catch-all SPA fallback route (`/{full_path:path}`) intercepted `/docs` and `/openapi.json` and returned `200 OK` (`index.html`) instead of `404 Not Found`! Guarding reserved prefixes (`api/`, `docs`, `redoc`, `openapi.json`) in `serve_spa` closed the leak immediately.
3. **How we proved it works:** **`27/27` `pytest` tests passing** (`8` deterministic SSVC/dedupe/drift/VEX/What-If governance tests + `19` negative AppSec abuse-case tests), **`10/10` YAML policy +/- fixture validations**, **`0` Ruff errors**, and **`0` static AppSec smells** from `scan_appsec_smells.py`.

---

## Executive Audit Scorecard

| Attack Vector Tested ("What if an attacker just…") | Post-Build Status | Concrete Sieve Surface | v2 Enforcement & Verification |
|---|---|---|---|
| **1. Forges another user's email to self-approve a risk exception** | **HARDENED & TESTED** | `POST /api/v1/exceptions` & `POST /api/v1/exceptions/{id}/approve` | Server binds `requester` and `approver` exclusively to verified `X-API-Key` caller identity; self-approval returns `400`/`403` even if JSON body spoofs another email. |
| **2. Requests risk acceptance on an internet-facing CISA KEV vuln** | **HARDENED & TESTED** | `engine/risk_acceptance.py` (`validate_exception_request`) | Hard governance block (`400 Bad Request`) whenever `in_kev=True` and `effective_exposure="internet_facing"`. |
| **3. Sends `-1` or `9999` expiry days** | **HARDENED & TESTED** | `ExceptionCreateRequest.expires_in_days` | Strict Pydantic `Field(..., ge=1, le=180)` + domain validation fails closed with `422`. |
| **4. Injects Excel/Sheets formulas into Jira CSV export** | **HARDENED & TESTED** | `GET /api/v1/export?format=jira_csv` (`exporters.py`) | `_safe_csv_cell()` prefixes `=`, `+`, `-`, `@`, `\t`, `\r` cells with `'` so malicious package/host strings cannot execute spreadsheet formulas. |
| **5. Injects shell metacharacters in hostnames or versions** | **HARDENED & TESTED** | `engine/ssvc.py` (`build_remediation_cli`) | Every CLI token (`hostname`, `package`, `installed_version`, `fixed_version`) is escaped via `shlex.quote()`. |
| **6. Uploads a multi-gigabyte scanner dump or floods write routes** | **HARDENED & TESTED** | `POST /api/v1/ingest` & `/api/v1/ingest/upload` | Chunked `read_upload_bounded()` aborts mid-stream with `413` above `SIEVE_MAX_UPLOAD_BYTES`; `SlidingWindowRateLimiter` throttles floods with `429` + `Retry-After`. |
| **7. Probes `/.env`, `/.git/HEAD`, or `/docs` in production** | **CAUGHT & FIXED** | `AppSecHardeningMiddleware`, `nginx.conf`, and `serve_spa` in `main.py` | Dotfiles/traversal return `404`; fixed `serve_spa` catch-all so `/docs` and `/openapi.json` return `404` (not `200` SPA HTML) when `SIEVE_ENV=production`. |
| **8. Tells an AI to ignore instructions (Prompt Injection)** | **SAFE BY DESIGN** | `engine/ssvc.py`, `policy_engine.py`, `fix_groups.py` | 100% deterministic Python SSVC decision tree and YAML policies — zero LLMs in vulnerability scoring or governance. |

---

## Before & After Code Fixes

### 1. Catch-All SPA Route Masking Disabled `/docs` in Production (Caught by `pytest`)
```python
# BEFORE (Subtle post-build bug when frontend/dist exists):
# Even with docs_url=None in production, /{full_path:path} matched "/docs" and returned 200 (index.html)!
@application.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str) -> FileResponse:
    ...
    return FileResponse(resolved_dist / "index.html")

# AFTER (Hardened in backend/app/main.py):
reserved_prefixes = ("api/", "docs", "redoc", "openapi.json")

@application.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str) -> FileResponse:
    if full_path == "api" or full_path.startswith(reserved_prefixes):
        raise HTTPException(status_code=404, detail="Not found")
    ...
```

### 2. Server-Bound Dual Control (Ignoring Spoofed Body Emails)
```python
# BEFORE (Classic vibe-coded prototype pattern):
# approver = payload.approver  <-- attacker sends {"approver": "boss@acme-fin.io"}

# AFTER (Hardened in backend/app/main.py & engine/risk_acceptance.py):
@application.post("/api/v1/exceptions/{exception_id}/approve")
def post_approve_exception(
    exception_id: str,
    db: DbSession,
    caller: ApproverCaller,  # Verified via secrets.compare_digest(x_api_key, expected_key)
    _payload: ExceptionApproveRequest | None = None,
) -> dict[str, Any]:
    return approve_exception_by_id(
        db=db,
        exception_id=exception_id,
        approver_identity=caller.identity,  # Rejects if caller.identity == record.requester
    )
```

### 3. Spreadsheet Formula-Injection Defense on Jira CSV Export
```python
# AFTER (backend/app/exporters.py):
CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

def _safe_csv_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    if text.startswith(CSV_DANGEROUS_PREFIXES):
        return f"'{text}"
    return text
```

---

## Automated Security Regression Checklist (`backend/tests/test_appsec_hardening.py`)

- [x] Unauthenticated (`401`) and insufficient-role (`403`) write/reset/policy-toggle requests fail closed
- [x] Exception `requester` is bound to `X-API-Key` identity even when body spoofs another user
- [x] Approver cannot approve their own exception (`400` Dual-Control violation) even with spoofed body email
- [x] Out-of-range expiry windows (`-1`, `0`, `181`, `9999` days) fail closed with `422`
- [x] Oversized JSON paste and multipart uploads abort with `413 Payload Too Large`
- [x] Write bursts above threshold return `429 Too Many Requests` with `Retry-After`
- [x] `/.env`, `/.git/HEAD`, `/.aws/credentials`, and `..%2f` path traversal probes return `404`
- [x] `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` present on responses
- [x] SQLi (`' OR 1=1 --`), stored XSS (`<script>alert(1)</script>`), shell metacharacters, and CSV formulas (`=HYPERLINK(...)`) remain inert
- [x] `SIEVE_ENV=production` refuses startup without `SIEVE_API_KEYS_JSON`, disables loopback demo bypass, and returns `404` on `/docs` and `/openapi.json`
- [x] Asset exposure & virtual-patch What-If endpoints (`PATCH /assets/{id}/exposure`, `POST/DELETE /assets/{id}/controls`) enforce `analyst+` RBAC (`401`/`403`) and strict regex/enum bounds (`422` on shell metacharacters or malformed CVE IDs)

---

## What Has Not Been Exercised (Honest Production Boundaries)

- **Single-node demo keys vs. OIDC/JWKS multi-tenancy:** Sieve maps static API keys from `SIEVE_API_KEYS_JSON` to roles (`viewer`, `analyst`, `approver`, `admin`). A multi-tenant SaaS deployment requires short-lived OIDC/OAuth2 JWTs (Okta/Entra ID) and row-level tenant isolation in PostgreSQL.
- **In-memory vs. distributed rate limiting:** `SlidingWindowRateLimiter` tracks per-IP burst windows in process memory; horizontally scaled Gunicorn/Kubernetes replicas need a shared Redis token bucket.
- **Curated offline snapshots vs. scheduled CISA/FIRST feed sync:** Bundled `kev_snapshot.json` and `epss_snapshot.csv` guarantee deterministic, offline-reproducible tests and demos; production deployments require a daily signed cron sync from CISA KEV and FIRST.org EPSS APIs.
