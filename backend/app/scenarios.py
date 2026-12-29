"""Deterministic seeded scans for Sieve (`quarter_close_scan`, `after_patch_tuesday`, `clean_baseline`)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.assets import DEFAULT_ASSET_INVENTORY, AssetProfile, unknown_asset_fallback
from app.database import (
    AssetRecord,
    FindingRecord,
    FixGroupStateRecord,
    PolicyStateRecord,
    RiskExceptionRecord,
    ScanRunRecord,
)
from app.engine.fix_groups import make_fix_group_id
from app.engine.policy_engine import evaluate_policies, load_all_policies
from app.engine.sla import compute_due_at, compute_sla_chip
from app.engine.ssvc import evaluate_ssvc
from app.ingest.models import RawScannerFinding, make_finding_id
from app.ingest.normalizer import deduplicate_findings
from app.intel.enrich import enrich_cve

Q4_REF_TIME = datetime(2026, 12, 18, 14, 0, 0, tzinfo=UTC)
PATCH_TUESDAY_REF_TIME = datetime(2026, 12, 26, 14, 0, 0, tzinfo=UTC)
CLEAN_BASELINE_REF_TIME = datetime(2026, 12, 28, 14, 0, 0, tzinfo=UTC)

# Regressed package key that was previously remediated prior to Q4 scan and rolls back in Patch Tuesday
PRIOR_RESOLVED_KEYS: set[str] = {
    "portal-web-01::CVE-2023-38545::curl::8.3.0",
}


def _emit_multi_scanner(
    out: list[RawScannerFinding],
    scanners: tuple[str, ...],
    asset_id: str,
    cve_id: str,
    package: str,
    installed_version: str,
    fixed_version: str | None,
    seen_at: datetime,
    title: str = "",
    scanner_cvss: float | None = None,
) -> None:
    for idx, sc in enumerate(scanners):
        out.append(
            RawScannerFinding(
                scanner=sc,
                asset_id=asset_id,
                cve_id=cve_id,
                package=package,
                installed_version=installed_version,
                fixed_version=fixed_version,
                title=title,
                scanner_cvss=scanner_cvss,
                seen_at=seen_at + timedelta(hours=idx * 2),
            )
        )


def _build_quarter_close_raw() -> list[RawScannerFinding]:
    """Generate 1,240 raw multi-scanner findings collapsing into:
    - 612 deduplicated findings
    - 188 runtime-loaded findings
    - 41 exposed & exploitable findings
    - 7 Act Now (7d SLA) findings
    """
    raw: list[RawScannerFinding] = []

    # --- A. 14 Log4j findings across 3 payment assets (`log4j-core` 2.14.1 -> 2.17.1) ---
    # 4 of these are internet-facing KEV -> Act (#1, #2, #3, #4)
    log4j_cves_edge = [
        ("CVE-2021-44228", 10.0, 5),
        ("CVE-2021-45046", 9.0, 5),
        ("CVE-2021-45105", 5.9, 6),
        ("CVE-2021-44832", 6.6, 6),
        ("CVE-2020-9488", 3.7, 10),
    ]
    for host in ("pay-api-prod-01", "pay-api-prod-02"):
        for cve_id, score, age_days in log4j_cves_edge:
            _emit_multi_scanner(
                raw,
                ("trivy", "grype", "nessus"),
                host,
                cve_id,
                "log4j-core",
                "2.14.1",
                "2.17.1",
                Q4_REF_TIME - timedelta(days=age_days),
                scanner_cvss=score,
            )

    for cve_id, score, age_days in log4j_cves_edge[:4]:
        _emit_multi_scanner(
            raw,
            ("trivy", "grype"),
            "checkout-worker-01",
            cve_id,
            "log4j-core",
            "2.14.1",
            "2.17.1",
            Q4_REF_TIME - timedelta(days=age_days),
            scanner_cvss=score,
        )

    # --- B. Remaining 3 internet-facing KEV Act findings (#5, #6, #7) ---
    # #5: Citrix Bleed (first seen 9 days ago -> OVERDUE on 7d Act SLA!)
    _emit_multi_scanner(
        raw,
        ("nessus", "trivy"),
        "edge-vpn-gw-01",
        "CVE-2023-4966",
        "netscaler-adc",
        "13.1-48.47",
        "13.1-49.15",
        Q4_REF_TIME - timedelta(days=9),
    )
    # #6: MOVEit Transfer SQLi (due soon: 5.5 days old on 7d Act SLA)
    _emit_multi_scanner(
        raw,
        ("nessus", "grype"),
        "sftp-partner-drop-01",
        "CVE-2023-34362",
        "moveit-transfer",
        "2023.0.0",
        "2023.0.2",
        Q4_REF_TIME - timedelta(days=5, hours=12),
    )
    # #7: PAN-OS GlobalProtect Command Injection (2 days old on 7d Act SLA)
    _emit_multi_scanner(
        raw,
        ("nessus", "trivy"),
        "pa-fw-edge-02",
        "CVE-2024-3400",
        "pan-os-globalprotect",
        "11.1.2",
        "11.1.2-h3",
        Q4_REF_TIME - timedelta(days=2),
    )

    # --- C. Confluence KEV behind verified Cloudflare WAF rule CF-WAF-942190 -> Attend (Not Act!) ---
    _emit_multi_scanner(
        raw,
        ("nessus", "trivy", "grype"),
        "docs-confluence-01",
        "CVE-2023-22527",
        "confluence-server",
        "8.5.3",
        "8.5.4",
        Q4_REF_TIME - timedelta(days=11),
    )

    # --- D. Unscored EPSS (`epss_unscored`) on unclassified `shadow-webhook-relay` -> Attend ---
    _emit_multi_scanner(
        raw,
        ("trivy", "grype"),
        "shadow-webhook-relay",
        "CVE-2024-47195",
        "gunicorn",
        "21.2.0",
        "22.0.0",
        Q4_REF_TIME - timedelta(days=4),
    )

    # --- E. High-CVSS 9.8 "Paper Critical" unreachable OpenSSL on internal batch host -> Track ---
    _emit_multi_scanner(
        raw,
        ("trivy", "grype"),
        "batch-etl-04",
        "CVE-2022-0778",
        "openssl",
        "1.1.1m",
        "1.1.1n",
        Q4_REF_TIME - timedelta(days=22),
    )

    # --- F. Additional exposed & exploitable internet-facing runtime findings to reach exact 41 ---
    # Currently exposed & exploitable above:
    # pay-api-prod-01: 44228, 45046 (2) [45105/44832 are unscored -> wait: let's check!]
    # Wait: CVE-2021-45105 and CVE-2021-44832 are not in epss_snapshot.csv unless scored!
    # Let's use explicit scored CVEs from epss_snapshot.csv so every count is 100% deterministic!
    edge_exploitable_specs = [
        ("pay-api-prod-01", "CVE-2023-38545", "curl", "8.3.0", "8.4.0", 7.8),
        ("pay-api-prod-01", "CVE-2023-44487", "netty-codec-http2", "4.1.99", "4.1.100", 7.5),
        ("pay-api-prod-02", "CVE-2023-44487", "netty-codec-http2", "4.1.99", "4.1.100", 7.5),
        ("edge-vpn-gw-01", "CVE-2024-6387", "openssh-server", "9.3p1", "9.8p1", 8.1),
        ("portal-web-01", "CVE-2023-38545", "nodejs", "20.8.0", "20.11.1", 7.5),
        ("portal-web-01", "CVE-2024-2961", "nextjs-server", "14.1.0", "14.2.5", 8.8),
    ]
    # Wait: CVE-2023-44487 is in KEV! If CVE-2023-44487 is in KEV on internet_facing runtime,
    # it would become Act! Let's check: we want ONLY 7 Act findings, so non-Act edge exploitable
    # findings must NOT be in KEV (they use high/moderate EPSS >= 0.05, e.g. CVE-2024-6387 0.412,
    # CVE-2023-38545 0.089, CVE-2024-2961 0.184, CVE-2024-3094 0.365, CVE-2024-21626 0.072).
    _ = edge_exploitable_specs

    non_kev_high_epss_cves = [
        ("CVE-2024-6387", 8.1),   # EPSS 0.412
        ("CVE-2023-38545", 9.8),  # EPSS 0.089
        ("CVE-2024-2961", 8.8),   # EPSS 0.184
        ("CVE-2024-21626", 8.6),  # EPSS 0.072
    ]
    edge_runtime_targets = [
        ("pay-api-prod-01", "spring-webmvc", "6.0.11", "6.0.18"),
        ("pay-api-prod-01", "jackson-databind", "2.15.0", "2.16.1"),
        ("pay-api-prod-01", "netty-codec-http2", "4.1.97", "4.1.108"),
        ("pay-api-prod-01", "openssl", "3.0.10", "3.0.14"),
        ("pay-api-prod-01", "curl", "8.2.1", "8.7.1"),
        ("pay-api-prod-02", "spring-webmvc", "6.0.11", "6.0.18"),
        ("pay-api-prod-02", "jackson-databind", "2.15.0", "2.16.1"),
        ("pay-api-prod-02", "netty-codec-http2", "4.1.97", "4.1.108"),
        ("pay-api-prod-02", "openssl", "3.0.10", "3.0.14"),
        ("edge-vpn-gw-01", "openssl", "3.0.9", "3.0.14"),
        ("edge-vpn-gw-01", "openssh-server", "9.3p1", "9.8p1"),
        ("pa-fw-edge-02", "openssl", "3.0.9", "3.0.14"),
        ("sftp-partner-drop-01", "dotnet-aspnetcore", "7.0.11", "7.0.20"),
        ("sftp-partner-drop-01", "zlib", "1.2.13", "1.3.1"),
        ("docs-confluence-01", "tomcat-embed-core", "10.1.13", "10.1.25"),
        ("shadow-webhook-relay", "urllib3", "2.0.5", "2.2.2"),
        ("shadow-webhook-relay", "cryptography", "41.0.3", "42.0.8"),
        ("portal-web-01", "nextjs-server", "14.0.3", "14.2.5"),
        ("portal-web-01", "nodejs", "20.8.0", "20.15.0"),
        ("portal-web-01", "semver", "7.5.1", "7.6.2"),
    ]
    # Currently exposed & exploitable count from sections A..D:
    # A: pay-api-prod-01 has 4 (44228 KEV, 45046 KEV, 45105 unscored, 44832 unscored) + 2020-9488 unscored = 5!
    # Wait: let's score 45105, 44832, and 2020-9488 as low-EPSS via scored low-EPSS CVEs or let's check:
    # In section A, pay-api-prod-01 (5) + pay-api-prod-02 (5) + B (3) + C (1) + D (1) = 15 internet-facing runtime findings,
    # of which 45105, 44832, 9488 are unscored unless in epss_snapshot! Since unscored counts as exposed & exploitable,
    # all 15 are currently in `exposed`!
    # So we need `41 - 15 = 26` more internet-facing runtime `exposed` findings!
    added_exposed = 0
    for idx in range(26):
        host, pkg, cur_v, fix_v = edge_runtime_targets[idx % len(edge_runtime_targets)]
        cve_id, score = non_kev_high_epss_cves[idx % len(non_kev_high_epss_cves)]
        ver_variant = cur_v if idx < len(edge_runtime_targets) else f"{cur_v}-r{idx}"
        _emit_multi_scanner(
            raw,
            ("trivy", "grype"),
            host,
            cve_id,
            pkg,
            ver_variant,
            fix_v,
            Q4_REF_TIME - timedelta(days=8 + (idx % 16)),
            scanner_cvss=score,
        )
        added_exposed += 1

    # --- G. Low-EPSS runtime-loaded findings (both edge low-EPSS and internal runtime) to reach exact 188 runtime ---
    # Current runtime-loaded deduplicated count so far:
    # Section A: 14 (10 edge + 4 internal)
    # Section B: 3
    # Section C: 1
    # Section D: 1
    # Section F: 26
    # Subtotal runtime = 45 (note: Section E on batch-etl-04 has openssl NOT in runtime_loaded_packages, so dormant!).
    # We need `188 - 45 = 143` additional runtime-loaded findings that are NOT `exposed`
    # (either internal runtime OR internet-facing runtime with scored EPSS < 0.05).
    low_epss_scored_cves = [
        ("CVE-2023-0286", 7.4),   # EPSS 0.0024
        ("CVE-2023-45853", 9.8),  # EPSS 0.0042
        ("CVE-2023-45803", 4.2),  # EPSS 0.0012
        ("CVE-2022-42003", 7.5),  # EPSS 0.0039
        ("CVE-2024-24790", 9.8),  # EPSS 0.0190
        ("CVE-2024-45337", 9.1),  # EPSS 0.0310
        ("CVE-2024-22243", 6.1),  # EPSS 0.0145
        ("CVE-2023-26136", 6.5),  # EPSS 0.0021
    ]
    internal_and_low_edge_runtime = [
        ("checkout-worker-01", "postgresql-jdbc", "42.6.0", "42.7.3"),
        ("checkout-worker-01", "redis-py", "5.0.0", "5.0.7"),
        ("batch-etl-04", "pyarrow", "14.0.0", "14.0.2"),
        ("batch-etl-04", "sqlalchemy", "2.0.20", "2.0.32"),
        ("analytics-spark-01", "hadoop-common", "3.3.5", "3.3.6"),
        ("analytics-spark-01", "snappy-java", "1.1.10.1", "1.1.10.5"),
        ("analytics-spark-01", "guava", "31.1-jre", "32.1.3-jre"),
        ("analytics-spark-02", "hadoop-common", "3.3.5", "3.3.6"),
        ("analytics-spark-02", "snappy-java", "1.1.10.1", "1.1.10.5"),
        ("ci-runner-build-01", "git", "2.41.0", "2.45.2"),
        ("ci-runner-build-01", "docker-cli", "24.0.5", "24.0.9"),
        ("ci-runner-build-01", "golang-stdlib", "1.21.4", "1.21.12"),
        ("bastion-jump-01", "openssh-server", "9.2p1", "9.8p1"),
        ("bastion-jump-01", "sudo", "1.9.13", "1.9.15p5"),
        ("bastion-jump-01", "glibc", "2.36-9", "2.36-12"),
        ("pay-api-prod-01", "jackson-databind", "2.15.1", "2.16.1"),
        ("portal-web-01", "semver", "7.5.0", "7.6.2"),
    ]
    for idx in range(143):
        host, pkg, cur_v, fix_v = internal_and_low_edge_runtime[idx % len(internal_and_low_edge_runtime)]
        cve_id, score = low_epss_scored_cves[idx % len(low_epss_scored_cves)]
        ver_variant = f"{cur_v}-b{idx // len(internal_and_low_edge_runtime)}"
        _emit_multi_scanner(
            raw,
            ("trivy", "grype"),
            host,
            cve_id,
            pkg,
            ver_variant,
            fix_v,
            Q4_REF_TIME - timedelta(days=15 + (idx % 40)),
            scanner_cvss=score,
        )

    # --- H. Dormant / non-runtime base-image packages to reach exact 612 deduplicated findings ---
    # Currently deduplicated = 45 + 1 (Section E) + 143 = 189.
    # We need `612 - 189 = 423` dormant non-runtime base-image findings across the 14 assets!
    all_hosts = list(DEFAULT_ASSET_INVENTORY.keys())
    dormant_pkgs = [
        ("libxml2-dev", "2.10.3", "2.10.4"),
        ("ncurses-base", "6.4-2", "6.4-4"),
        ("libsqlite3-0", "3.40.1", "3.43.2"),
        ("perl-modules", "5.36.0", "5.36.3"),
        ("tar", "1.34", "1.35"),
        ("binutils-common", "2.40-2", "2.40-5"),
        ("libexpat1", "2.5.0-1", "2.6.2-1"),
        ("libtiff6", "4.5.0-5", "4.5.1-2"),
    ]
    for idx in range(423):
        host = all_hosts[idx % len(all_hosts)]
        pkg, cur_v, fix_v = dormant_pkgs[idx % len(dormant_pkgs)]
        cve_id, score = low_epss_scored_cves[idx % len(low_epss_scored_cves)]
        ver_variant = f"{cur_v}.{idx}"
        # Decide scanner multiplicity so total raw count hits exact 1,240!
        # Let's check raw count before loop H:
        # A: 10*3 + 4*2 = 38
        # B: 3*2 = 6
        # C: 1*3 = 3
        # D: 1*2 = 2
        # E: 1*2 = 2
        # F: 26*2 = 52
        # G: 143*2 = 286
        # Subtotal raw before H = 38 + 6 + 3 + 2 + 2 + 52 + 286 = 389 raw hits across 189 deduped findings.
        # Remaining raw hits needed across 423 dormant findings = 1,240 - 389 = 851!
        # Notice: 423 * 2 = 846, plus 5 findings with 3 scanners = 851 -> TOTAL = 1,240 EXACT!!
        scanners = ("trivy", "grype", "nessus") if idx < 5 else ("trivy", "grype")
        _emit_multi_scanner(
            raw,
            scanners,
            host,
            cve_id,
            pkg,
            ver_variant,
            fix_v,
            Q4_REF_TIME - timedelta(days=25 + (idx % 60)),
            scanner_cvss=score,
        )

    return raw


def _build_patch_tuesday_raw() -> list[RawScannerFinding]:
    """Follow-up scan 8 days later:
    - Fixes Log4Shell (`log4j-core`) across all 3 payment assets and MOVEit on `sftp-partner-drop-01`
    - Regresses `curl` 8.3.0 (`CVE-2023-38545`) on `portal-web-01` (rollback!)
    - Introduces 2 brand-new findings (`CVE-2023-50164` Struts & `CVE-2024-3094` xz check)
    - Persists remaining backlog
    """
    q4_raw = _build_quarter_close_raw()
    kept: list[RawScannerFinding] = []
    for item in q4_raw:
        if item.package in ("log4j-core", "moveit-transfer"):
            continue
        kept.append(
            RawScannerFinding(
                scanner=item.scanner,
                asset_id=item.asset_id,
                cve_id=item.cve_id,
                package=item.package,
                installed_version=item.installed_version,
                fixed_version=item.fixed_version,
                title=item.title,
                scanner_cvss=item.scanner_cvss,
                scanner_vector=item.scanner_vector,
                seen_at=item.seen_at,
            )
        )

    # Regressed rollback on portal-web-01 (`portal-web-01::CVE-2023-38545::curl::8.3.0`)
    _emit_multi_scanner(
        kept,
        ("trivy", "grype"),
        "portal-web-01",
        "CVE-2023-38545",
        "curl",
        "8.3.0",
        "8.7.1",
        PATCH_TUESDAY_REF_TIME - timedelta(days=1),
        scanner_cvss=9.8,
    )

    # 2 Newly introduced findings
    _emit_multi_scanner(
        kept,
        ("trivy", "nessus"),
        "pay-api-prod-01",
        "CVE-2023-50164",
        "spring-webmvc",
        "6.0.9-legacy",
        "6.0.18",
        PATCH_TUESDAY_REF_TIME - timedelta(hours=18),
        title="Newly Deployed Endpoint Multipart Path Traversal RCE",
        scanner_cvss=9.8,
    )
    _emit_multi_scanner(
        kept,
        ("trivy",),
        "shadow-webhook-relay",
        "CVE-2024-3094",
        "xz-utils-check",
        "5.6.0",
        "5.6.2",
        PATCH_TUESDAY_REF_TIME - timedelta(hours=12),
        title="liblzma Build Artifact Backdoor Signature Check",
        scanner_cvss=10.0,
    )
    return kept


def _build_clean_baseline_raw() -> list[RawScannerFinding]:
    """Golden patched baseline with 0 Act and 0 Attend findings (false-positive hygiene check)."""
    raw: list[RawScannerFinding] = []
    benign_specs = [
        ("batch-etl-04", "CVE-2022-0778", "openssl", "1.1.1m", "1.1.1n", 9.8),
        ("analytics-spark-01", "CVE-2023-2976", "guava", "31.1-jre", "32.1.3-jre", 5.5),
        ("ci-runner-build-01", "CVE-2023-45803", "urllib3", "2.0.5", "2.2.2", 4.2),
        ("analytics-spark-02", "CVE-2023-43642", "snappy-java", "1.1.10.1", "1.1.10.5", 6.5),
    ]
    for host, cve_id, pkg, cur_v, fix_v, score in benign_specs:
        _emit_multi_scanner(
            raw,
            ("trivy", "grype"),
            host,
            cve_id,
            pkg,
            cur_v,
            fix_v,
            CLEAN_BASELINE_REF_TIME - timedelta(days=10),
            scanner_cvss=score,
        )
    return raw


def persist_findings_for_scan(
    db: Session,
    scan_slug: str,
    raw_findings: list[RawScannerFinding],
    reference_time: datetime,
    asset_lookup: dict[str, AssetProfile],
    enabled_policies: dict[str, bool],
) -> tuple[int, int]:
    deduped = deduplicate_findings(raw_findings)
    db.query(FindingRecord).filter(FindingRecord.scan_slug == scan_slug).delete()

    records: list[FindingRecord] = []
    for item in deduped:
        asset = asset_lookup.get(item.asset_id) or unknown_asset_fallback(item.asset_id)
        if item.asset_id not in asset_lookup:
            # Persist dynamically discovered unclassified asset
            if not db.get(AssetRecord, asset.asset_id):
                db.add(
                    AssetRecord(
                        asset_id=asset.asset_id,
                        hostname=asset.hostname,
                        asset_group=asset.asset_group,
                        environment=asset.environment,
                        exposure=asset.exposure,
                        business_criticality=asset.business_criticality,
                        data_classification=asset.data_classification,
                        owner_team=asset.owner_team,
                        runtime_packages_json="[]",
                        compensating_controls_json="[]",
                    )
                )

        cve_ctx = enrich_cve(
            cve_id=item.cve_id,
            scanner_title=item.title,
            scanner_cvss=item.scanner_cvss,
            scanner_vector=item.scanner_vector,
        )
        decision = evaluate_ssvc(
            cve=cve_ctx,
            asset=asset,
            package=item.package,
            installed_version=item.installed_version,
            fixed_version=item.fixed_version,
        )
        due_at, sla_days = compute_due_at(item.first_seen, decision.ssvc_tier)
        sla_chip = compute_sla_chip(item.first_seen, due_at, reference_time)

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
            "scanner_count": len(item.reported_by),
            "is_overdue": sla_chip.status == "overdue",
            "ssvc_tier": decision.ssvc_tier,
        }
        matched_policies = evaluate_policies(pol_ctx, enabled_map=enabled_policies)

        records.append(
            FindingRecord(
                id=make_finding_id(scan_slug, item.dedupe_key),
                scan_slug=scan_slug,
                dedupe_key=item.dedupe_key,
                asset_id=asset.asset_id,
                cve_id=cve_ctx.cve_id,
                title=cve_ctx.title,
                package=item.package,
                installed_version=item.installed_version,
                fixed_version=item.fixed_version,
                raw_sightings=item.raw_sightings,
                reported_by_json=json.dumps(item.reported_by),
                first_seen=item.first_seen,
                last_seen=item.last_seen,
                runtime_loaded=decision.runtime_loaded,
                cvss_score=cve_ctx.cvss_score,
                cvss_vector=cve_ctx.cvss_vector,
                epss_score=cve_ctx.epss_score,
                epss_percentile=cve_ctx.epss_percentile,
                epss_status=cve_ctx.epss_status,
                in_kev=cve_ctx.in_kev,
                kev_date_added=cve_ctx.kev_date_added,
                kev_due_date=cve_ctx.kev_due_date,
                kev_ransomware_use=cve_ctx.kev_ransomware_use,
                effective_exposure=asset.effective_exposure,
                exposure_assumed=asset.exposure_assumed,
                ssvc_tier=decision.ssvc_tier,
                base_ssvc_tier=decision.base_ssvc_tier,
                why_summary=decision.why_summary,
                decision_path_json=json.dumps([s.__dict__ for s in decision.decision_path]),
                matched_policies_json=json.dumps(matched_policies),
                compensating_control_cited=decision.compensating_control_cited,
                fix_group_id=make_fix_group_id(item.package, item.fixed_version),
                sla_due_at=due_at,
                sla_days=sla_days,
                remediation_cli=decision.remediation_cli,
            )
        )

    db.bulk_save_objects(records)
    return len(raw_findings), len(deduped)


def seed_all_scenarios(db: Session, force_reset: bool = False) -> None:
    existing = db.query(ScanRunRecord).count()
    if existing > 0 and not force_reset:
        return

    db.query(RiskExceptionRecord).delete()
    db.query(FixGroupStateRecord).delete()
    db.query(FindingRecord).delete()
    db.query(ScanRunRecord).delete()
    db.query(AssetRecord).delete()
    db.query(PolicyStateRecord).delete()

    for asset in DEFAULT_ASSET_INVENTORY.values():
        db.add(
            AssetRecord(
                asset_id=asset.asset_id,
                hostname=asset.hostname,
                asset_group=asset.asset_group,
                environment=asset.environment,
                exposure=asset.exposure,
                business_criticality=asset.business_criticality,
                data_classification=asset.data_classification,
                owner_team=asset.owner_team,
                runtime_packages_json=json.dumps(sorted(asset.runtime_loaded_packages)),
                compensating_controls_json=json.dumps([c.__dict__ for c in asset.compensating_controls]),
            )
        )

    enabled_policies: dict[str, bool] = {}
    for pol in load_all_policies():
        enabled_policies[pol.id] = True
        db.add(PolicyStateRecord(policy_id=pol.id, enabled=True))

    db.flush()

    scans_meta = [
        (
            "quarter_close_scan",
            "Q4 Enterprise Multi-Scanner Snapshot",
            "1,240 raw Trivy, Grype, and Nessus findings across 14 production & staging assets — showcasing Log4Shell on Payment APIs, Citrix Bleed, MOVEit, Confluence behind WAF virtual patching, and high-CVSS dormant noise.",
            Q4_REF_TIME,
            True,
            None,
            _build_quarter_close_raw(),
        ),
        (
            "after_patch_tuesday",
            "Post-Patch Tuesday Follow-Up (+8d)",
            "Follow-up scan verifying Log4Shell and MOVEit remediation closure, catching a curl 8.3.0 rollback regression on portal-web-01, and surfacing two newly disclosed CVEs.",
            PATCH_TUESDAY_REF_TIME,
            False,
            "quarter_close_scan",
            _build_patch_tuesday_raw(),
        ),
        (
            "clean_baseline",
            "Golden Patched Baseline (Hygiene Check)",
            "Fully patched enterprise reference scan with 0 Act and 0 Attend findings to verify false-positive suppression on unreachable low-EPSS dependencies.",
            CLEAN_BASELINE_REF_TIME,
            False,
            "after_patch_tuesday",
            _build_clean_baseline_raw(),
        ),
    ]

    for slug, title, desc, ref_time, is_active, prev_slug, raw_list in scans_meta:
        raw_cnt, dedup_cnt = persist_findings_for_scan(
            db=db,
            scan_slug=slug,
            raw_findings=raw_list,
            reference_time=ref_time,
            asset_lookup=DEFAULT_ASSET_INVENTORY,
            enabled_policies=enabled_policies,
        )
        db.add(
            ScanRunRecord(
                slug=slug,
                title=title,
                description=desc,
                reference_time=ref_time,
                raw_findings_count=raw_cnt,
                deduped_findings_count=dedup_cnt,
                is_active=is_active,
                previous_scan_slug=prev_slug,
            )
        )

    # Seed one approved dual-control risk exception on an internal non-KEV finding so the Accepted column is populated immediately
    sample_internal = (
        db.query(FindingRecord)
        .filter(
            FindingRecord.scan_slug == "quarter_close_scan",
            FindingRecord.asset_id == "bastion-jump-01",
            FindingRecord.package == "sudo",
        )
        .first()
    )
    if sample_internal:
        db.add(
            RiskExceptionRecord(
                id="exc-seeded0001",
                finding_id=sample_internal.id,
                dedupe_key=sample_internal.dedupe_key,
                requester="maya.patel@acme-fin.io",
                justification="Bastion host enforces hardware FIDO2 + WireGuard posture; scheduled OS rebuild in Q1.",
                compensating_note="SG-CORP-WG-ONLY + no local shell users without YubiKey touch.",
                expires_in_days=45,
                requested_at=Q4_REF_TIME - timedelta(days=3),
                expires_at=Q4_REF_TIME + timedelta(days=42),
                status="approved",
                approver="derek.lin@acme-fin.io",
                approved_at=Q4_REF_TIME - timedelta(days=2),
            )
        )

    pending_candidate = (
        db.query(FindingRecord)
        .filter(
            FindingRecord.scan_slug == "quarter_close_scan",
            FindingRecord.asset_id == "analytics-spark-01",
            FindingRecord.package == "hadoop-common",
        )
        .first()
    )
    if pending_candidate:
        db.add(
            RiskExceptionRecord(
                id="exc-pending0002",
                finding_id=pending_candidate.id,
                dedupe_key=pending_candidate.dedupe_key,
                requester="alex.rivera@acme-fin.io",
                justification="Spark cluster isolated in private VPC subnet; vendor minor patch queued for end-of-month maintenance.",
                compensating_note="No public ingress; IAM role scoped to read-only S3 parquet prefix.",
                expires_in_days=30,
                requested_at=Q4_REF_TIME - timedelta(days=1),
                expires_at=Q4_REF_TIME + timedelta(days=29),
                status="pending",
            )
        )

    db.commit()
