export interface FunnelStage {
  key: string;
  label: string;
  sublabel: string;
  count: number;
}

export interface ScatterPoint {
  id: string;
  cve_id: string;
  package: string;
  asset_id: string;
  hostname: string;
  cvss_score: number;
  epss_plot_y: number;
  epss_score: number | null;
  epss_status: "scored" | "epss_unscored";
  in_kev: boolean;
  effective_exposure: string;
  runtime_loaded: boolean;
  ssvc_tier: "Act" | "Attend" | "Track*" | "Track";
  is_accepted: boolean;
  why_summary: string;
}

export interface FixGroupCardData {
  fix_group_id: string;
  package: string;
  installed_versions: string[];
  fixed_version: string | null;
  headline: string;
  ssvc_column: string;
  findings_cleared: number;
  raw_sightings_cleared: number;
  kev_findings_cleared: number;
  assets_affected: string[];
  owner_teams: string[];
  earliest_due_at: string;
  sla_status: "on_track" | "due_soon" | "overdue" | "accepted";
  days_remaining: number;
  risk_score_removed: number;
  sample_finding_id: string;
  finding_ids: string[];
  cve_ids: string[];
  ticket_created: boolean;
  ticket_key: string | null;
  assigned_owner: string | null;
}

export interface TeamSlaRow {
  team: string;
  act: number;
  attend: number;
  overdue: number;
  kev: number;
  total_active: number;
}

export interface SpotlightContrast {
  finding_id: string;
  tier: "Act" | "Attend" | "Track";
  tag: string;
  label: string;
}

export interface FindingTableRow {
  id: string;
  cve_id: string;
  title: string;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  asset_id: string;
  hostname: string;
  owner_team: string;
  effective_exposure: string;
  exposure_assumed: boolean;
  runtime_loaded: boolean;
  cvss_score: number;
  epss_score: number | null;
  epss_status: string;
  in_kev: boolean;
  ssvc_tier: "Act" | "Attend" | "Track*" | "Track";
  is_accepted: boolean;
  sla_status: string;
  sla_label: string;
  days_remaining: number;
  compensating_control_cited: string | null;
  reported_by: string[];
}

export interface PendingException {
  id: string;
  finding_id: string;
  dedupe_key: string;
  requester: string;
  justification: string;
  compensating_note: string;
  expires_in_days: number;
  requested_at: string;
  expires_at: string;
  status: string;
}

export interface ConsolePayload {
  active_scan: {
    slug: string;
    title: string;
    description: string;
    reference_time: string;
    raw_findings_count: number;
    deduped_findings_count: number;
  };
  available_scans: Array<{
    slug: string;
    title: string;
    is_active: boolean;
    raw_findings_count: number;
    deduped_findings_count: number;
  }>;
  asset_groups: string[];
  selected_stage: string;
  selected_asset_group: string;
  selected_owner_team: string;
  funnel: FunnelStage[];
  kpis: {
    noise_reduction_pct: number;
    overdue_count: number;
    kev_active_count: number;
    accepted_count: number;
    pending_exceptions_count: number;
    upgrade_actions_count: number;
  };
  team_sla: TeamSlaRow[];
  spotlights: SpotlightContrast[];
  scatter: ScatterPoint[];
  kanban: {
    Act: FixGroupCardData[];
    Attend: FixGroupCardData[];
    "Track*": FixGroupCardData[];
    Accepted: FixGroupCardData[];
  };
  findings_table: FindingTableRow[];
  pending_exceptions: PendingException[];
  filtered_findings_count: number;
}

export interface AssetInventoryItem {
  asset_id: string;
  hostname: string;
  asset_group: string;
  environment: string;
  exposure: "internet_facing" | "internal" | "unknown";
  effective_exposure: "internet_facing" | "internal";
  exposure_assumed: boolean;
  business_criticality: string;
  data_classification: string;
  owner_team: string;
  runtime_loaded_packages: string[];
  compensating_controls: Array<{
    control_type: string;
    rule_id: string;
    description: string;
    covered_cves: string[];
  }>;
  metrics: {
    total_findings: number;
    runtime_findings: number;
    dormant_findings: number;
    act_count: number;
    attend_count: number;
    kev_cves: string[];
    priority_cves: string[];
  };
}

export interface FindingDetail {
  id: string;
  asset_id: string;
  hostname: string;
  asset_group: string;
  environment: string;
  owner_team: string;
  business_criticality: string;
  data_classification: string;
  cve_id: string;
  title: string;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  raw_sightings: number;
  reported_by: string[];
  first_seen: string;
  sla_due_at: string;
  sla_days: number;
  sla_status: string;
  sla_label: string;
  runtime_loaded: boolean;
  cvss_score: number;
  cvss_vector: string;
  epss_score: number | null;
  epss_percentile: number | null;
  epss_status: string;
  in_kev: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  kev_ransomware_use: string | null;
  effective_exposure: string;
  exposure_assumed: boolean;
  ssvc_tier: string;
  base_ssvc_tier: string;
  why_summary: string;
  decision_path: Array<{ step: string; value: string; detail: string }>;
  matched_policies: string[];
  compensating_control_cited: string | null;
  fix_group_id: string;
  remediation_cli: string;
  is_accepted: boolean;
  can_request_exception: boolean;
  sibling_findings_in_fix_group: number;
  affected_assets: Array<{
    asset_id: string;
    hostname: string;
    effective_exposure: string;
    ssvc_tier: string;
  }>;
  exceptions: Array<{
    id: string;
    requester: string;
    approver: string | null;
    justification: string;
    compensating_note: string;
    expires_in_days: number;
    status: string;
    expires_at: string;
  }>;
  analyst_playbook: {
    headline: string;
    steps: string[];
    avoid_mistake: string;
  };
}

export interface DriftPayload {
  from_scan: { slug: string; title: string };
  to_scan: { slug: string; title: string };
  summary: {
    new: number;
    fixed: number;
    regressed: number;
    persisting: number;
  };
  items: Array<{
    id: string;
    cve_id: string;
    package: string;
    installed_version: string;
    fixed_version: string | null;
    asset_id: string;
    hostname: string;
    cvss_score: number;
    epss_score: number | null;
    in_kev: boolean;
    ssvc_tier: string;
    drift_state: "new" | "fixed" | "regressed" | "persisting";
    why_summary: string;
  }>;
}

export interface PolicyItem {
  id: string;
  name: string;
  status: string;
  enabled: boolean;
  ssvc_outcome: string;
  sla_days: number;
  mitre_tactic: string;
  mitre_technique: string;
  description: string;
  conditions: Record<string, unknown>;
  recommended_action: string;
  active_scan_matches: number;
  raw_yaml: string;
  sigma_yaml: string;
}
