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
