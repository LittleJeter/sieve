"""Asset exposure context and inventory invariants for Sieve."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CompensatingControl:
    control_type: str  # "waf_virtual_patch" | "network_segmentation" | "feature_disabled"
    rule_id: str
    description: str
    covered_cves: tuple[str, ...] = ()


@dataclass(frozen=True)
class AssetProfile:
    asset_id: str
    hostname: str
    asset_group: str  # "edge-payments" | "corporate-edge" | "data-platform" | "internal-compute"
    environment: str  # "production" | "staging"
    exposure: str  # "internet_facing" | "internal" | "unknown"
    business_criticality: str  # "mission_critical" | "high" | "medium" | "low"
    data_classification: str  # "pci_pii" | "confidential" | "internal"
    owner_team: str
    runtime_loaded_packages: frozenset[str] = field(default_factory=frozenset)
    compensating_controls: tuple[CompensatingControl, ...] = ()

    @property
    def effective_exposure(self) -> str:
        """Invariant: Unknown exposure is NEVER treated as safe/internal."""
        if self.exposure in ("internet_facing", "unknown"):
            return "internet_facing"
        return "internal"

    @property
    def exposure_assumed(self) -> bool:
        return self.exposure == "unknown"

    def is_package_runtime_loaded(self, package: str) -> bool:
        if not self.runtime_loaded_packages:
            return True
        return package.lower() in self.runtime_loaded_packages

    def matching_control_for_cve(self, cve_id: str) -> CompensatingControl | None:
        upper = cve_id.upper()
        for ctrl in self.compensating_controls:
            if not ctrl.covered_cves or upper in ctrl.covered_cves:
                return ctrl
        return None


def unknown_asset_fallback(asset_id: str) -> AssetProfile:
    """Unclassified assets default to internet-facing + high criticality until inventoried."""
    return AssetProfile(
        asset_id=asset_id,
        hostname=asset_id,
        asset_group="unclassified",
        environment="production",
        exposure="unknown",
        business_criticality="high",
        data_classification="confidential",
        owner_team="Unassigned — SecOps Triage",
        runtime_loaded_packages=frozenset(),
        compensating_controls=(),
    )


DEFAULT_ASSET_INVENTORY: dict[str, AssetProfile] = {
    p.asset_id: p
    for p in [
        AssetProfile(
            asset_id="pay-api-prod-01",
            hostname="pay-api-prod-01.acme-fin.io",
            asset_group="edge-payments",
            environment="production",
            exposure="internet_facing",
            business_criticality="mission_critical",
            data_classification="pci_pii",
            owner_team="Payments Core",
            runtime_loaded_packages=frozenset(
                {"log4j-core", "spring-webmvc", "jackson-databind", "netty-codec-http2", "openssl", "curl"}
            ),
        ),
        AssetProfile(
            asset_id="pay-api-prod-02",
            hostname="pay-api-prod-02.acme-fin.io",
            asset_group="edge-payments",
            environment="production",
            exposure="internet_facing",
            business_criticality="mission_critical",
            data_classification="pci_pii",
            owner_team="Payments Core",
            runtime_loaded_packages=frozenset(
                {"log4j-core", "spring-webmvc", "jackson-databind", "netty-codec-http2", "openssl"}
            ),
        ),
        AssetProfile(
            asset_id="checkout-worker-01",
            hostname="checkout-worker-01.acme-fin.io",
            asset_group="edge-payments",
            environment="production",
            exposure="internal",
            business_criticality="high",
            data_classification="pci_pii",
            owner_team="Payments Core",
            runtime_loaded_packages=frozenset({"log4j-core", "postgresql-jdbc", "redis-py"}),
        ),
        AssetProfile(
            asset_id="edge-vpn-gw-01",
            hostname="vpn.acme-fin.io",
            asset_group="corporate-edge",
            environment="production",
            exposure="internet_facing",
            business_criticality="mission_critical",
            data_classification="confidential",
            owner_team="Network & Perimeter",
            runtime_loaded_packages=frozenset({"netscaler-adc", "openssl", "openssh-server"}),
        ),
        AssetProfile(
            asset_id="pa-fw-edge-02",
            hostname="fw-edge-02.acme-fin.io",
            asset_group="corporate-edge",
            environment="production",
            exposure="internet_facing",
            business_criticality="mission_critical",
            data_classification="confidential",
            owner_team="Network & Perimeter",
            runtime_loaded_packages=frozenset({"pan-os-globalprotect", "openssl"}),
        ),
        AssetProfile(
            asset_id="sftp-partner-drop-01",
            hostname="files.acme-fin.io",
            asset_group="corporate-edge",
            environment="production",
            exposure="internet_facing",
            business_criticality="high",
            data_classification="pci_pii",
            owner_team="B2B Integrations",
            runtime_loaded_packages=frozenset({"moveit-transfer", "dotnet-aspnetcore", "zlib"}),
        ),
        AssetProfile(
            asset_id="docs-confluence-01",
            hostname="wiki.acme-fin.io",
            asset_group="corporate-edge",
            environment="production",
            exposure="internet_facing",
            business_criticality="high",
            data_classification="confidential",
            owner_team="IT Collaboration",
            runtime_loaded_packages=frozenset({"confluence-server", "tomcat-embed-core", "libwebp"}),
            compensating_controls=(
                CompensatingControl(
                    control_type="waf_virtual_patch",
                    rule_id="CF-WAF-942190",
                    description="Cloudflare WAF blocks /template/aui/text-inline.vm OGNL injection payloads at edge",
                    covered_cves=("CVE-2023-22527",),
                ),
            ),
        ),
        AssetProfile(
            asset_id="shadow-webhook-relay",
            hostname="relay-untracked-09.acme-fin.io",
            asset_group="corporate-edge",
            environment="production",
            exposure="unknown",
            business_criticality="high",
            data_classification="confidential",
            owner_team="Platform SRE",
            runtime_loaded_packages=frozenset({"urllib3", "cryptography", "gunicorn", "xz-utils-check"}),
        ),
        AssetProfile(
            asset_id="batch-etl-04",
            hostname="batch-etl-04.corp.internal",
            asset_group="data-platform",
            environment="production",
            exposure="internal",
            business_criticality="medium",
            data_classification="internal",
            owner_team="Data Engineering",
            runtime_loaded_packages=frozenset({"pyarrow", "sqlalchemy"}),
        ),
        AssetProfile(
            asset_id="analytics-spark-01",
            hostname="analytics-spark-01.corp.internal",
            asset_group="data-platform",
            environment="production",
            exposure="internal",
            business_criticality="medium",
            data_classification="confidential",
            owner_team="Data Engineering",
            runtime_loaded_packages=frozenset({"hadoop-common", "snappy-java", "guava"}),
        ),
        AssetProfile(
            asset_id="analytics-spark-02",
            hostname="analytics-spark-02.corp.internal",
            asset_group="data-platform",
            environment="production",
            exposure="internal",
            business_criticality="medium",
            data_classification="confidential",
            owner_team="Data Engineering",
            runtime_loaded_packages=frozenset({"hadoop-common", "snappy-java"}),
        ),
        AssetProfile(
            asset_id="portal-web-01",
            hostname="portal.acme-fin.io",
            asset_group="edge-payments",
            environment="production",
            exposure="internet_facing",
            business_criticality="high",
            data_classification="pci_pii",
            owner_team="Customer Web",
            runtime_loaded_packages=frozenset({"nextjs-server", "libwebp", "nodejs", "semver"}),
        ),
        AssetProfile(
            asset_id="ci-runner-build-01",
            hostname="ci-runner-01.corp.internal",
            asset_group="internal-compute",
            environment="staging",
            exposure="internal",
            business_criticality="low",
            data_classification="internal",
            owner_team="Developer Productivity",
            runtime_loaded_packages=frozenset({"git", "docker-cli", "golang-stdlib"}),
        ),
        AssetProfile(
            asset_id="bastion-jump-01",
            hostname="bastion-01.corp.internal",
            asset_group="internal-compute",
            environment="production",
            exposure="internal",
            business_criticality="high",
            data_classification="confidential",
            owner_team="Platform SRE",
            runtime_loaded_packages=frozenset({"openssh-server", "sudo", "glibc"}),
            compensating_controls=(
                CompensatingControl(
                    control_type="network_segmentation",
                    rule_id="SG-CORP-WG-ONLY",
                    description="Reachable strictly over WireGuard mTLS device-posture tunnel",
                    covered_cves=("CVE-2024-6387",),
                ),
            ),
        ),
    ]
}
