"""CISA SSVC (Stakeholder-Specific Vulnerability Categorization) deterministic decision tree."""

from __future__ import annotations

import shlex
from dataclasses import dataclass

from app.assets import AssetProfile
from app.intel.enrich import EnrichedCveContext

TIER_ORDER: dict[str, int] = {"Act": 4, "Attend": 3, "Track*": 2, "Track": 1}
TIER_SLA_DAYS: dict[str, int] = {"Act": 7, "Attend": 30, "Track*": 90, "Track": 180}


@dataclass(frozen=True)
class SsvcStep:
    step: str
    value: str
    detail: str


@dataclass(frozen=True)
class SsvcDecision:
    ssvc_tier: str  # "Act" | "Attend" | "Track*" | "Track"
    base_ssvc_tier: str
    sla_days: int
    exploitation_state: str
    exposure_state: str
    automatable_state: str
    mission_impact_state: str
    runtime_loaded: bool
    compensating_control_cited: str | None
    why_summary: str
    decision_path: list[SsvcStep]
    remediation_cli: str


def _compute_tree_tier(
    exploitation: str,
    exposure: str,
    automatable: str,
    mission_impact: str,
    runtime_loaded: bool,
) -> str:
    if exploitation == "active":
        if exposure == "open":
            return "Act" if runtime_loaded else "Attend"
        if exposure == "controlled":
            return "Attend"
        # internal / small exposure with active KEV
        if not runtime_loaded:
            return "Track*"
        return "Attend" if mission_impact in ("very_high", "high") else "Track*"

    if exploitation in ("poc", "unscored_conservative"):
        if not runtime_loaded:
            return "Track*" if exposure == "open" and mission_impact == "very_high" else "Track"
        if exposure == "open":
            if automatable == "yes" and mission_impact in ("very_high", "high"):
                return "Attend"
            return "Attend" if mission_impact == "very_high" else "Track*"
        if exposure == "controlled":
            return "Track*" if mission_impact in ("very_high", "high") else "Track"
        return "Track*" if (automatable == "yes" and mission_impact == "very_high") else "Track"

    # exploitation == "none" (low EPSS, not in KEV)
    if not runtime_loaded:
        return "Track"
    if exposure == "open" and automatable == "yes" and mission_impact == "very_high":
        return "Track*"
    return "Track"


def build_remediation_cli(
    hostname: str,
    package: str,
    installed_version: str,
    fixed_version: str | None,
) -> str:
    """Synthesize a shell-safe remediation snippet using shlex.quote on every token."""
    q_host = shlex.quote(hostname)
    q_pkg = shlex.quote(package)
    if fixed_version:
        q_fix = shlex.quote(fixed_version)
        return f"sieve-patch --host {q_host} --package {q_pkg} --target-version {q_fix} --verify-sbom"
    q_cur = shlex.quote(installed_version)
    return f"sieve-mitigate --host {q_host} --package {q_pkg} --current-version {q_cur} --apply-virtual-patch"


def evaluate_ssvc(
    cve: EnrichedCveContext,
    asset: AssetProfile,
    package: str,
    installed_version: str,
    fixed_version: str | None,
) -> SsvcDecision:
    """Grade a finding deterministically through the 4-step CISA SSVC decision tree."""
    # Step 1: Exploitation
    if cve.in_kev:
        exploitation = "active"
        ransom_note = (
            "ransomware-linked" if cve.kev_ransomware_use == "Known" else "active exploitation cataloged"
        )
        exp_detail = f"Listed in CISA KEV ({ransom_note}; added {cve.kev_date_added})."
    elif cve.epss_status == "epss_unscored":
        # Invariant 2: Missing EPSS never lowers risk to 'none'
        exploitation = "unscored_conservative" if cve.cvss_score >= 7.0 else "none"
        exp_detail = (
            "No EPSS score published yet (`epss_unscored`); graded conservatively as PoC-equivalent "
            "instead of 0% exploitation probability."
        )
    elif (cve.epss_score or 0.0) >= 0.15 or (cve.epss_percentile or 0.0) >= 0.95:
        exploitation = "poc"
        pct = round((cve.epss_score or 0.0) * 100, 1)
        exp_detail = f"Elevated 30-day exploit probability (EPSS {pct}%, {round((cve.epss_percentile or 0.0) * 100, 1)}th percentile)."
    else:
        exploitation = "none"
        pct = round((cve.epss_score or 0.0) * 100, 2)
        exp_detail = f"No known active exploitation and low 30-day EPSS ({pct}%)."

    # Step 2: Exposure & Compensating Controls
    eff_exp = asset.effective_exposure
    matching_ctrl = asset.matching_control_for_cve(cve.cve_id)
    runtime_loaded = asset.is_package_runtime_loaded(package)

    # Evaluate base tier without compensating control to record transparent downgrade
    uncontrolled_exposure = "open" if eff_exp == "internet_facing" else "small"
    if eff_exp == "internet_facing":
        if matching_ctrl is not None:
            exposure = "controlled"
            ctrl_cite = f"{matching_ctrl.rule_id} ({matching_ctrl.control_type}): {matching_ctrl.description}"
            exposure_detail = (
                f"Internet-facing asset protected by verified control {matching_ctrl.rule_id} — "
                "downgraded one tier without hiding finding."
            )
        else:
            exposure = "open"
            ctrl_cite = None
            if asset.exposure_assumed:
                exposure_detail = (
                    "Asset exposure is unclassified (`unknown`) — treated as internet-facing until inventoried."
                )
            else:
                exposure_detail = f"Directly internet-facing `{asset.hostname}` with no CVE-specific WAF/segmentation rule."
    else:
        exposure = "small"
        ctrl_cite = (
            f"{matching_ctrl.rule_id} ({matching_ctrl.control_type}): {matching_ctrl.description}"
            if matching_ctrl
            else None
        )
        exposure_detail = f"Internal network placement (`{asset.hostname}`)."

    if not runtime_loaded:
        exposure_detail += f" Package `{package}` is present on disk/image but NOT loaded at runtime."

    # Step 3: Automatable
    automatable = "yes" if cve.automatable else "no"
    auto_detail = (
        "Network-reachable without authentication or user interaction (`AV:N/AC:L/PR:N/UI:N`)."
        if cve.automatable
        else f"Requires preconditions, privileges, or interaction (`{cve.cvss_vector}`)."
    )

    # Step 4: Mission & Data Impact
    if asset.business_criticality == "mission_critical" or asset.data_classification == "pci_pii":
        mission_impact = "very_high"
        impact_detail = f"Mission-critical / regulated data (`{asset.business_criticality}`, `{asset.data_classification}`)."
    elif asset.business_criticality == "high" or asset.data_classification == "confidential":
        mission_impact = "high"
        impact_detail = f"High business impact (`{asset.business_criticality}`, `{asset.data_classification}`)."
    else:
        mission_impact = "medium_low"
        impact_detail = f"Standard internal workload (`{asset.business_criticality}`, `{asset.data_classification}`)."

    base_tier = _compute_tree_tier(
        exploitation=exploitation,
        exposure=uncontrolled_exposure,
        automatable=automatable,
        mission_impact=mission_impact,
        runtime_loaded=runtime_loaded,
    )
    final_tier = _compute_tree_tier(
        exploitation=exploitation,
        exposure=exposure,
        automatable=automatable,
        mission_impact=mission_impact,
        runtime_loaded=runtime_loaded,
    )
    sla_days = TIER_SLA_DAYS[final_tier]

    # Build plain-English 1-liner explaining WHY
    reasons: list[str] = []
    if cve.in_kev:
        reasons.append("On CISA KEV" + (" (ransomware-linked)" if cve.kev_ransomware_use == "Known" else ""))
    elif cve.epss_status == "epss_unscored":
        reasons.append("EPSS unscored (held at conservative PoC floor)")
    elif exploitation == "poc":
        reasons.append(f"High EPSS ({round((cve.epss_score or 0.0) * 100, 1)}%)")
    else:
        reasons.append(f"Low EPSS ({round((cve.epss_score or 0.0) * 100, 2)}%) despite CVSS {cve.cvss_score}")

    if asset.exposure_assumed:
        reasons.append("unclassified asset treated as internet-facing")
    elif eff_exp == "internet_facing":
        reasons.append(f"internet-facing ({asset.owner_team})")
    else:
        reasons.append(f"internal ({asset.owner_team})")

    if not runtime_loaded:
        reasons.append("package not loaded at runtime")
    if matching_ctrl:
        reasons.append(f"mitigated by {matching_ctrl.rule_id}")
    elif eff_exp == "internet_facing" and cve.in_kev:
        reasons.append("no WAF virtual patch")

    why_summary = f"{', '.join(reasons)} → {final_tier} within {sla_days} days."

    steps = [
        SsvcStep(step="1. Exploitation", value=exploitation.upper(), detail=exp_detail),
        SsvcStep(
            step="2. Exposure & Runtime",
            value=f"{exposure.upper()} · {'RUNTIME' if runtime_loaded else 'DORMANT'}",
            detail=exposure_detail,
        ),
        SsvcStep(step="3. Automatable", value=automatable.upper(), detail=auto_detail),
        SsvcStep(step="4. Mission Impact", value=mission_impact.upper(), detail=impact_detail),
    ]

    return SsvcDecision(
        ssvc_tier=final_tier,
        base_ssvc_tier=base_tier,
        sla_days=sla_days,
        exploitation_state=exploitation,
        exposure_state=exposure,
        automatable_state=automatable,
        mission_impact_state=mission_impact,
        runtime_loaded=runtime_loaded,
        compensating_control_cited=ctrl_cite,
        why_summary=why_summary,
        decision_path=steps,
        remediation_cli=build_remediation_cli(
            hostname=asset.hostname,
            package=package,
            installed_version=installed_version,
            fixed_version=fixed_version,
        ),
    )
