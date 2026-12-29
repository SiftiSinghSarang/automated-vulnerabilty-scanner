export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export type FindingStatus = 'Open' | 'Acknowledged' | 'Resolved' | 'False Positive';

export interface Finding {
  id: number;
  finding_uid: string;
  assessment_id: number;
  asset_id: number;
  asset_target?: string | null;
  title: string;
  category: string;
  module: string;
  severity: SeverityLevel;
  confidence: string;
  finding_classification: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  internal_risk_score: number;
  cve_id: string | null;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  references: string[];
  status: FindingStatus;
  discovered_at: string;
}

export interface AssessmentListItem {
  id: number;
  asset_id: number;
  target: string;
  assessment_types: string[];
  status: string;
  started_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  summary: {
    total_findings?: number;
    severity_counts?: Record<string, number>;
    overall_risk_score?: number;
    overall_risk_rating?: string;
    resolved_ip?: string;
  };
  findings_count: number;
}

export interface AssessmentDetail extends AssessmentListItem {
  authorization_confirmed: boolean;
  error_message: string | null;
  findings: Finding[];
}

export interface DashboardOverview {
  total_assets: number;
  total_assessments: number;
  total_findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  informational_findings: number;
  overall_risk_score: number;
  overall_risk_rating: string;
  severity_distribution: Array<{ name: string; value: number; color: string }>;
  historical_trend: Array<{
    label: string;
    risk_score: number;
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  }>;
  recent_assessments: AssessmentListItem[];
  top_issues: Array<{
    title: string;
    severity: SeverityLevel;
    module: string;
    occurrences: number;
  }>;
}

export interface VulnerabilityIntelItem {
  cve_id: string;
  description: string;
  published_date: string | null;
  last_modified_date: string | null;
  cvss_score: number | null;
  cvss_version: string | null;
  severity: SeverityLevel;
  references: string[];
  source: 'nvd_live' | 'local_cache' | 'demo_fixture' | string;
  cached_at?: string | null;
}

export interface VulnerabilitySearchResult {
  query: string;
  total_results: number;
  source_summary: string;
  notice: string;
  items: VulnerabilityIntelItem[];
}

export interface SoftwareCveMatchItem {
  cve_id: string;
  severity: SeverityLevel;
  cvss_score: number | null;
  cvss_version: string | null;
  confidence: 'Medium' | 'Low' | string;
  match_reason: string;
  verification_status: string;
  description: string;
  published_date: string | null;
  references: string[];
  source: string;
}

export interface SoftwareCveMatchResult {
  product: string;
  version: string;
  normalized_query: string;
  source_summary: string;
  disclaimer: string;
  total_matches: number;
  matches: SoftwareCveMatchItem[];
}

export interface CloudAssessmentResult {
  id: number;
  assessment_id: number | null;
  filename: string;
  account_label: string;
  total_checks: number;
  passed_checks: number;
  failed_checks: number;
  findings_summary: {
    total_findings?: number;
    severity_counts?: Record<string, number>;
    overall_risk_score?: number;
    overall_risk_rating?: string;
  };
  created_at: string;
  findings: Finding[];
}

export interface CloudSampleInfo {
  filename: string;
  label: string;
  description: string;
}

export interface GeneratedReport {
  id: number;
  report_uid: string;
  assessment_id: number | null;
  title: string;
  format: 'pdf' | 'csv' | 'json';
  file_size_bytes: number;
  created_at: string;
  download_url: string;
}

export interface AssessmentComparison {
  baseline: AssessmentListItem;
  current: AssessmentListItem;
  severity_delta: Record<string, number>;
  new_findings: string[];
  resolved_findings: string[];
  persisting_findings: string[];
}

export interface AssetItem {
  id: number;
  name: string;
  target_uri: string;
  asset_type: string;
  environment: string;
}

export interface PassiveDnsRecord {
  record_type: string;
  name: string;
  value: string;
  ttl: number | null;
}

export interface PassiveCertRecord {
  common_name: string;
  issuer_name: string;
  not_before: string | null;
  not_after: string | null;
  san_count: number;
  is_wildcard: boolean;
}

export interface PassiveObservation {
  observation_id: string;
  title: string;
  category: string;
  classification: string;
  severity: SeverityLevel;
  summary: string;
  evidence: string;
  recommendation: string;
}

export interface PassiveAnalysisResult {
  id: number;
  domain: string;
  provenance: string;
  disclaimer: string;
  dns_records: Record<string, PassiveDnsRecord[]>;
  certificate_summary: {
    total_ct_records_sampled?: number;
    distinct_issuers?: Array<{ issuer: string; count: number }>;
    observed_subdomains_sample?: string[];
    observed_subdomains_count?: number;
    wildcard_certs_observed?: number;
    recent_certificates?: PassiveCertRecord[];
  };
  observations: PassiveObservation[];
  vulnerability_context: VulnerabilityIntelItem[];
  analyzed_at: string;
}

export interface AdPasswordPolicy {
  min_pwd_length: number | null;
  pwd_history_length: number | null;
  max_pwd_age_days: number | null;
  lockout_threshold: number | null;
}

export interface AdComputerAsset {
  sam_account_name: string;
  dns_hostname: string;
  operating_system: string;
  os_version: string;
  is_domain_controller: boolean;
  fsmo_roles: string[];
  uac_flags: string[];
  unconstrained_delegation: boolean;
  last_logon: string;
  dn: string;
}

export interface AdUserAsset {
  sam_account_name: string;
  cn: string;
  title: string;
  mail: string;
  enabled: boolean;
  is_privileged: boolean;
  is_service_account: boolean;
  is_inactive: boolean;
  inactive_days: number | null;
  admin_count: number;
  spns: string[];
  groups: string[];
  uac_flags: string[];
  last_logon: string;
  pwd_last_set: string;
  dn: string;
}

export interface AdGroupAsset {
  name: string;
  dn: string;
  privilege_tier: string;
  admin_count: number;
  member_count: number;
  members: string[];
  description: string;
}

export interface AdOuItem {
  name: string;
  dn: string;
  description: string;
}

export interface AdOuTreeNode {
  name: string;
  dn: string;
  description: string;
  user_count: number;
  computer_count: number;
  group_count: number;
  users: string[];
  computers: string[];
  groups: string[];
  children: AdOuTreeNode[];
}

export interface AdGpoItem {
  guid: string;
  display_name: string;
  sysvol_path: string;
  version: number;
  flags: number;
  description: string;
  dn: string;
}

export interface AdTrustItem {
  partner: string;
  direction: string;
  trust_type: string;
  attributes: string;
  description: string;
  dn: string;
}

export interface AdAuditRequest {
  host: string;
  port: number;
  base_dn: string;
  authorization_confirmed: boolean;
  inactive_days_threshold: number;
  use_demo_fixture: boolean;
}

export interface AdAuditResult {
  id: number;
  assessment_id: number | null;
  target_host: string;
  target_port: number;
  base_dn: string;
  provenance: string;
  authorization_confirmed: boolean;
  password_policy: AdPasswordPolicy;
  domain_controllers: AdComputerAsset[];
  users: AdUserAsset[];
  computers: AdComputerAsset[];
  groups: AdGroupAsset[];
  organizational_units: AdOuItem[];
  ou_tree: AdOuTreeNode;
  gpos: AdGpoItem[];
  trusts: AdTrustItem[];
  summary: {
    total_findings?: number;
    severity_counts?: Record<SeverityLevel, number>;
    overall_risk_score?: number;
    overall_risk_rating?: SeverityLevel;
    ad_counts?: {
      domain_controllers: number;
      users: number;
      computers: number;
      groups: number;
      organizational_units: number;
      gpos: number;
      trusts: number;
      privileged_accounts: number;
      service_accounts: number;
      inactive_accounts: number;
    };
  };
  findings: Finding[];
  duration_ms: number;
  created_at: string;
}

export interface NmapPortResult {
  port: number;
  protocol: string;
  state: 'open' | 'closed' | 'filtered' | string;
  reason: string;
  service: string;
  product: string;
  version: string;
  extrainfo: string;
  risk_level: SeverityLevel;
  security_concern: string;
  remediation: string;
  cve_candidates?: SoftwareCveMatchItem[];
}

export interface NmapReconResult {
  id: number;
  target: string;
  resolved_ip: string;
  authorization_confirmed: boolean;
  status: string;
  nmap_version: string | null;
  ports_scanned: number[];
  port_results: NmapPortResult[];
  summary: {
    total_ports?: number;
    open_count?: number;
    closed_count?: number;
    filtered_count?: number;
    versions_identified?: number;
    cve_candidates_count?: number;
    cve_disclaimer?: string;
  };
  duration_ms: number;
  error_message: string | null;
  created_at: string;
}

export interface SubdomainEntry {
  subdomain: string;
  status: 'verified_current' | 'historical_or_unresolved' | string;
  is_wildcard: boolean;
  dns_a: string[];
  dns_aaaa: string[];
  dns_cname: string[];
  issuers: string[];
  first_seen: string | null;
  last_seen: string | null;
  cert_count: number;
}

export interface DomainTreeNode {
  name: string;
  full_domain: string;
  status: string;
  dns_summary: string;
  children: DomainTreeNode[];
}

export interface SubdomainDiscoveryResult {
  id: number;
  root_domain: string;
  provenance: string;
  disclaimer: string;
  total_ct_entries: number;
  unique_subdomains: number;
  verified_count: number;
  historical_count: number;
  subdomains: SubdomainEntry[];
  domain_tree: DomainTreeNode;
  created_at: string;
}

export interface EndpointOsControl {
  name: string;
  status: string;
  state: 'pass' | 'fail' | 'unknown' | 'not_applicable' | string;
  detail: string;
}

export interface EndpointChecklistItem {
  control: string;
  status: string;
  state: 'pass' | 'fail' | 'unknown' | 'not_applicable' | string;
  description: string;
}

export interface EndpointPolicyEvaluation {
  control_key: string;
  label: string;
  enforced: boolean;
  observed_status: string;
  state: 'pass' | 'fail' | 'unknown' | 'not_applicable' | 'waived' | string;
  underlying_state: string;
  description: string;
}

export interface EndpointRiskFactor {
  factor: string;
  severity: string;
  points: number;
  detail: string;
}

export interface ExplainableRiskFactorBreakdown {
  factor_key: string;
  label: string;
  configured_weight_pct: number;
  effective_weight_pct: number;
  status: 'pass' | 'fail' | 'unknown' | 'not_applicable' | 'waived' | string;
  contribution_points: number;
  severity: string;
  evidence: string;
  description: string;
}

export interface EndpointRiskBreakdown {
  normalized_score: number;
  risk_level: string;
  confirmed_risk_points: number;
  unknown_risk_points: number;
  applicable_weight_sum: number;
  unknown_penalty_ratio: number;
  not_applicable_count: number;
  waived_count: number;
  unknown_count: number;
  fail_count: number;
  pass_count: number;
  experimental_model_notice: string;
  profile_name: string;
  factors: ExplainableRiskFactorBreakdown[];
}

export interface EndpointSecurityEvent {
  event_id: string;
  endpoint_id: string;
  hostname: string;
  department: string;
  operating_system: string;
  severity: string;
  title: string;
  detail: string;
  timestamp: string;
}

export interface EndpointDevice {
  endpoint_id: string;
  hostname: string;
  operating_system: 'Windows' | 'macOS' | 'Linux' | string;
  os_version: string;
  device_category: string;
  assigned_employee: string;
  department: string;
  online_status: 'Online' | 'Offline' | string;
  last_checkin: string;
  days_inactive: number;
  is_inactive: boolean;
  antivirus_status: string;
  firewall_status: string;
  disk_encryption_status: string;
  patch_status: string;
  screen_lock_status: string;
  auto_update_status: string;
  removable_media_policy: string;
  gatekeeper_status: string;
  admin_privilege: string;
  simulated_environment: boolean;
  compliance_percentage: number;
  policy_compliance_percentage?: number;
  policy_violations?: number;
  applicable_checks: number;
  passed_checks: number;
  unknown_checks: number;
  compliance_status: 'Compliant' | 'Partially Compliant' | 'Non-Compliant' | string;
  protection_status: 'Protected' | 'At Risk' | 'Critical Exposure' | string;
  risk_score: number;
  risk_level: 'Critical' | 'High' | 'Medium' | 'Low' | 'Minimal' | string;
  baseline_risk_score?: number | null;
  baseline_compliance_percentage?: number | null;
  baseline_policy_violations?: number | null;
  is_simulated_remediated?: boolean;
  remediated_fields?: string[];
  os_controls: EndpointOsControl[];
  compliance_checklist: EndpointChecklistItem[];
  policy_evaluations?: EndpointPolicyEvaluation[];
  risk_factors: EndpointRiskFactor[];
  risk_breakdown?: EndpointRiskBreakdown | null;
  recommendations: string[];
  recent_events: EndpointSecurityEvent[];
}

export interface EndpointListResponse {
  simulated_label: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: EndpointDevice[];
}

export interface EndpointOverviewData {
  simulated_label: string;
  total_endpoints: number;
  compliant_devices: number;
  partially_compliant_devices: number;
  non_compliant_devices: number;
  high_risk_endpoints: number;
  antivirus_coverage_pct: number;
  firewall_coverage_pct: number;
  disk_encryption_coverage_pct: number;
  patch_compliance_pct: number;
  inactive_devices: number;
  overall_security_score: number;
  os_distribution: Array<{ name: string; value: number; color: string }>;
  risk_distribution: Array<{ level: string; count: number; color: string }>;
  compliance_trend_30d: Array<{ date: string; compliant_pct: number; avg_compliance_pct: number }>;
  department_comparison: Array<{
    department: string;
    device_count: number;
    avg_compliance_pct: number;
    avg_risk_score: number;
    high_risk_count: number;
  }>;
  recent_events: EndpointSecurityEvent[];
  attention_devices: EndpointDevice[];
}

export interface PolicyProfile {
  profile_id: string;
  profile_name: string;
  description: string;
  inactive_threshold_days: number;
  compliance_pass_threshold: number;
  treat_unknown_as_risk: boolean;
  unknown_penalty_ratio: number;
  controls: Record<string, boolean>;
  weights: Record<string, number>;
}

export interface PolicyControlCatalogItem {
  key: string;
  label: string;
  field: string;
  description: string;
}

export interface PolicyWeightCatalogItem {
  key: string;
  label: string;
  default_weight: number;
  description: string;
}

export interface FleetSummaryMetrics {
  total_endpoints: number;
  avg_risk_score: number;
  avg_compliance_pct: number;
  total_policy_violations: number;
  critical_devices: number;
  high_risk_endpoints: number;
  compliant_devices: number;
  partially_compliant_devices: number;
  non_compliant_devices: number;
  overall_security_score: number;
}

export interface PolicyManagerState {
  simulated_label: string;
  experimental_model_notice: string;
  active_policy: PolicyProfile;
  profiles: PolicyProfile[];
  control_catalog: PolicyControlCatalogItem[];
  weight_catalog: PolicyWeightCatalogItem[];
  fleet_impact: FleetSummaryMetrics;
}

export interface PolicyConfigUpdatePayload {
  controls?: Record<string, boolean>;
  weights?: Record<string, number>;
  inactive_threshold_days?: number;
  compliance_pass_threshold?: number;
  treat_unknown_as_risk?: boolean;
  unknown_penalty_ratio?: number;
}

export interface RemediationSimulatePayload {
  mode: 'individual' | 'bulk';
  actions: string[];
  endpoint_ids?: string[];
  os_filter?: string;
  department?: string;
  only_non_compliant?: boolean;
  only_high_risk?: boolean;
}

export interface RemediationModifiedDevice {
  endpoint_id: string;
  hostname: string;
  department: string;
  operating_system: string;
  before_risk_score: number;
  after_risk_score: number;
  risk_reduction: number;
  before_compliance_pct: number;
  after_compliance_pct: number;
  before_violations: number;
  after_violations: number;
  remediated_fields: string[];
}

export interface RemediationHistoryEntry {
  step_id: string;
  mode: string;
  action_summary: string;
  scope: string;
  affected_count: number;
  timestamp: string;
}

export interface RemediationComparison {
  simulated_label: string;
  experimental_model_notice: string;
  active_profile_name: string;
  simulation_active: boolean;
  remediated_endpoints_count: number;
  can_undo: boolean;
  undo_depth: number;
  before: FleetSummaryMetrics;
  after: FleetSummaryMetrics;
  deltas: {
    avg_risk_score_delta: number;
    avg_compliance_pct_delta: number;
    total_violations_delta: number;
    critical_devices_delta: number;
    high_risk_devices_delta: number;
    compliant_devices_delta: number;
  };
  modified_devices: RemediationModifiedDevice[];
  history: RemediationHistoryEntry[];
}

export interface ControlComplianceMatrixItem {
  control_key: string;
  label: string;
  description: string;
  enforced: boolean;
  passing_count: number;
  failing_count: number;
  unknown_count: number;
  not_applicable_count: number;
  waived_count: number;
  applicable_count: number;
  violation_count: number;
  pass_rate_pct: number;
}

export interface DepartmentComplianceSummary {
  department: string;
  device_count: number;
  avg_compliance_pct: number;
  baseline_avg_compliance_pct: number;
  avg_risk_score: number;
  violations: number;
  compliant_count: number;
}

export interface EndpointComplianceDashboard {
  simulated_label: string;
  experimental_model_notice: string;
  active_policy: PolicyProfile;
  remediation_summary: RemediationComparison;
  control_matrix: ControlComplianceMatrixItem[];
  department_breakdown: DepartmentComplianceSummary[];
  devices: EndpointListResponse;
}

export interface EdrRawEvent {
  event_id: string;
  timestamp: string;
  detected_at: string;
  detect_latency_minutes: number;
  endpoint_id: string;
  hostname: string;
  assigned_employee: string;
  department: string;
  operating_system: string;
  category: string;
  severity: string;
  detection_source: string;
  signature_key: string;
  title: string;
  detail: string;
  artifact: string;
  recommended_action: string;
  is_demo_injected?: boolean;
}

export interface EdrTimelineStage {
  stage_key: string;
  label: string;
  timestamp: string | null;
  completed: boolean;
  color: string;
  detail: string;
}

export interface EdrIncidentHistoryEntry {
  timestamp: string;
  actor: string;
  action: string;
  detail: string;
}

export interface EdrAnalystNote {
  timestamp: string;
  author: string;
  note: string;
}

export type EdrIncidentStatus = 'New' | 'Investigating' | 'Contained' | 'Remediated' | 'Closed' | string;

export interface EdrIncident {
  incident_id: string;
  correlation_key: string;
  timestamp: string;
  last_event_timestamp: string;
  detected_at: string;
  detect_latency_minutes: number;
  endpoint_id: string;
  hostname: string;
  assigned_employee: string;
  department: string;
  operating_system: string;
  category: string;
  categories: string[];
  severity: string;
  detection_source: string;
  title: string;
  status: EdrIncidentStatus;
  assigned_analyst: string;
  acknowledged: boolean;
  isolated_endpoint: boolean;
  quarantined_files: string[];
  false_positive: boolean;
  recommended_action: string;
  recommendations: string[];
  correlation_reason: string;
  raw_event_count: number;
  deduped_alert_count: number;
  suppressed_duplicates: number;
  raw_events: EdrRawEvent[];
  timeline: EdrTimelineStage[];
  analyst_notes: EdrAnalystNote[];
  response_history: EdrIncidentHistoryEntry[];
  contained_at: string | null;
  resolved_at: string | null;
  is_demo_incident: boolean;
}

export interface EdrDemoScenarioMeta {
  scenario_id: string;
  title: string;
  description: string;
  total_steps: number;
}

export interface EdrDashboardData {
  simulated_label: string;
  educational_disclaimer: string;
  correlation_config: {
    time_window_minutes: number;
    deduplicate_alerts: boolean;
    raw_event_count: number;
    deduped_alert_count: number;
    suppressed_duplicates: number;
    incident_count: number;
  };
  kpis: {
    total_security_alerts: number;
    deduplicated_alerts: number;
    suppressed_duplicates: number;
    total_incidents: number;
    critical_incidents: number;
    active_investigations: number;
    resolved_incidents: number;
    simulated_isolated_endpoints: number;
    mttd_minutes: number;
    mttr_minutes: number;
    endpoint_protection_coverage_pct: number;
  };
  charts: {
    severity_distribution: Array<{ severity: string; count: number; color: string }>;
    incidents_trend_30d: Array<{ date: string; incidents: number; critical_high: number }>;
    alerts_by_os: Array<{ name: string; count: number; color: string }>;
    alerts_by_department: Array<{ department: string; count: number }>;
    resolution_trend_30d: Array<{ date: string; opened: number; resolved: number }>;
    endpoint_security_status: Array<{ status: string; count: number; color: string }>;
  };
  kanban_counts: Record<string, number>;
  kanban_board: Record<string, EdrIncident[]>;
  incidents: {
    total: number;
    page: number;
    page_size: number;
    total_pages: number;
    items: EdrIncident[];
  };
  analysts: string[];
  categories: string[];
  demo_state: {
    active_scenario_id: string | null;
    current_step: number;
    scenarios: EdrDemoScenarioMeta[];
  };
}

export interface EdrEventListResponse {
  simulated_label: string;
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: EdrRawEvent[];
}
