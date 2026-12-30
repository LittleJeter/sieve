# Sieve — Vulnerability, CISA KEV & SSVC Exposure Console

[![CI](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/LittleJeter/sieve/actions/workflows/ci.yml)

> *"The scanner says we have 1,240 findings. Which 7 do we actually fix this week, who owns each upgrade, and why?"*

**Sieve** is a deterministic Vulnerability Management & CISA KEV Exposure Console built for Security Analysts and Vulnerability Management teams. It ingests raw **Trivy JSON**, **Grype JSON**, and **Tenable Nessus CSV** reports, collapses cross-scanner duplicates, enriches every CVE offline against **CISA KEV**, **FIRST EPSS**, and **CVSS v3.1**, and grades real-world urgency through the **4-step CISA SSVC Decision Tree** (`Act` 7d / `Attend` 30d / `Track*` 90d / `Track` 180d) — with zero LLMs in the scoring or governance path.

---

## Core Engineering Capabilities

1. **Multi-Scanner Normalization & Cross-Scanner Dedupe (`backend/app/ingest/`)**
   - Parses **Trivy JSON**, **Grype JSON**, and **Nessus CSV** into a canonical finding model keyed by `(asset_id, cve_id, package, installed_version)`.
   - Preserves multi-scanner corroboration (`reported_by: ["grype", "nessus", "trivy"]`), earliest `first_seen`, latest `last_seen`, and raw sighting counts (`1,240` raw hits → `612` deduplicated findings in the default Q4 snapshot).
2. **Conservative Offline Threat & Asset Context (`backend/app/intel/`, `backend/app/assets.py`)**
   - Joins bundled offline snapshots for **CISA KEV** (date added, federal due date, ransomware linkage), **FIRST EPSS** (30-day exploitation probability + percentile), and **CVSS v3.1** (vector + network automatability).
   - **Fail-Closed Missing-Data Invariants:**
     - A CVE missing from EPSS is flagged `epss_unscored` (`epss_score = None`) and held at a conservative PoC floor — **never** treated as `0.0%` safe.
     - An asset with `exposure = "unknown"` is treated as `internet_facing` until classified in inventory.
3. **Explainable CISA SSVC Decision Tree & Compensating Controls (`backend/app/engine/ssvc.py`)**
   - Evaluates **Exploitation → Exposure & Runtime Reachability → Automatable → Mission Impact** into `Act` (7d), `Attend` (30d), `Track*` (90d), or `Track` (180d) with a plain-English rationale on every finding.
   - **Downgrade, Never Delete:** Verified compensating controls (such as Cloudflare WAF virtual patch `CF-WAF-942190` in front of Confluence `CVE-2023-22527`) step urgency down one tier (`Act` → `Attend`) while keeping the vulnerability visible and citing the exact control ID.
4. **Upgrade-Path Fix Grouping (`backend/app/engine/fix_groups.py`)**
   - Collapses individual CVE rows into ranked **Upgrade Actions** (e.g., *"Upgrade `log4j-core` 2.14.1 → 2.17.1 on 3 assets clears 14 findings, including 6 KEV"*).
5. **SLA Deadlines & Scan-to-Scan Drift (`backend/app/engine/sla.py`)**
   - Computes per-tier deadlines from `first_seen` (`on_track`, `due_soon` at `<25%` window left, `overdue`).
   - Compares consecutive scans (`quarter_close_scan` → `after_patch_tuesday`) into **Regressed**, **New**, **Fixed**, and **Persisting**. Marking a Jira ticket created **never** closes a finding — closure requires scan-verified absence.
6. **Dual-Control Expiring Risk Acceptance (`backend/app/engine/risk_acceptance.py`)**
   - Requires a `1–180` day expiry and **dual control** (`approver != requester`, enforced via server-bound credentials).
   - Hard-blocks risk acceptance on **CISA KEV findings on internet-facing assets**, and automatically resurfaces findings when an exception expires.
7. **10 YAML Prioritization Policies-as-Code (`backend/app/engine/policies/`)**
   - `SV-POL-001` through `SV-POL-010` with MITRE ATT&CK mappings, Sigma YAML export, and positive/negative test fixtures (`python -m app.engine.validate_policies`).
8. **Asset What-If Virtual Patch Simulator, Team SLA Scorecard & CycloneDX 1.5 VEX Export (`backend/app/service.py`, `exporters.py`)**
   - **Assets & Controls Explorer:** Inspect all 14 hosts, reclassify `unknown` shadow assets, or simulate adding/removing **edge WAF virtual patches** (`Act ↔ Attend` recalculates live without deleting findings).
   - **Owner-Team SLA Scorecard, 1-Click Triage Contrasts, & Kanban ↔ Sortable CVE Table Toggle.**
   - **Exports:** **CycloneDX 1.5 VEX JSON** (`exploitable`, `protected_at_perimeter`, `not_affected: code_not_reachable`), **Markdown Executive Summary**, **Jira Remediation CSV** (formula-injection hardened), and **JSON Findings Report**.

---

## Application Security & Post-Build Hardening

Immediately after building Sieve, we ran our post-build AppSec abuse-case audit (`post-build-appsec-audit` skill). Full findings, `Before`/`After` code fixes (including a subtle SPA catch-all route bug caught by `pytest`), and production boundaries are documented in **[SECURITY_AUDIT.md](./SECURITY_AUDIT.md)**:

- **Constant-Time API-Key RBAC & Server-Bound Dual Control:** All write routes enforce `viewer` / `analyst` / `approver` / `admin` roles via `secrets.compare_digest`, ignoring client-supplied identity fields.
- **Bounded Uploads (`413`), Sliding-Window Rate Limits (`429`), & Strict Pydantic Bounds (`422`).**
- **Output Escaping:** `shlex.quote()` on remediation CLI strings, CSV formula neutralization (`=`, `+`, `-`, `@`), parameterized SQLAlchemy 2.0 queries, and React auto-escaped text nodes under strict `Content-Security-Policy`.
- **Production Hardening:** Non-root container user (`uid 10001`), hidden dotfile `404` blocking (`/.env`, `/.git`), startup secret enforcement, and `/docs` + `/openapi.json` disabled when `SIEVE_ENV=production`.
- **Verified by Automated Tests:** **`27/27` `pytest` tests** (`tests/test_sieve_engine.py` + `tests/test_appsec_hardening.py`), **`10/10` YAML policy fixture checks**, and **`0` Ruff lint errors**.

---

## Quick Start

### Option A — Docker Compose (PostgreSQL + API `:8040` + Nginx UI `:3040`)
```bash
docker compose up --build
# UI:  http://127.0.0.1:3040
# API: http://127.0.0.1:8040/api/v1/health
```

### Option B — Local Python + Vite Bundle (`http://127.0.0.1:8040`)
```bash
cd frontend && npm install && npm run build
cd ../backend && python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check app tests
.venv/bin/python -m app.engine.validate_policies
.venv/bin/pytest -v
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8040
```

---

## What Has Not Been Exercised

- Bundled `kev_snapshot.json` and `epss_snapshot.csv` are curated offline snapshots for deterministic testing; production use requires a scheduled daily sync from CISA and FIRST.org.
- Authentication uses static header keys (`SIEVE_API_KEYS_JSON`) rather than multi-tenant OIDC/JWKS tokens, and rate limiting is per-process memory rather than Redis-backed.
