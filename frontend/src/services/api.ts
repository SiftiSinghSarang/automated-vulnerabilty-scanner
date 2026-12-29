import {
  CLOUD_SAMPLES_META,
  CVE_BANNER_DISCLAIMER,
  INITIAL_AD_AUDITS,
  INITIAL_ASSESSMENTS,
  INITIAL_ASSETS,
  INITIAL_CLOUD_ASSESSMENTS,
  INITIAL_FINDINGS,
  INITIAL_NMAP_RUNS,
  INITIAL_REPORTS,
  INITIAL_SUBDOMAIN_RUNS,
  INSECURE_AWS_SAMPLE,
  PASSIVE_PRESETS,
  SECURE_AWS_SAMPLE,
  SIMULATED_CVE_DATABASE,
} from '../data/demoData';
import { browserEndpointSim } from './endpointBrowserSim';
import type {
  AdAuditRequest,
  AdAuditResult,
  AssessmentComparison,
  AssessmentDetail,
  AssessmentListItem,
  AssetItem,
  CloudAssessmentResult,
  CloudSampleInfo,
  DashboardOverview,
  EdrDashboardData,
  EdrEventListResponse,
  EdrIncident,
  EdrRawEvent,
  EndpointComplianceDashboard,
  EndpointDevice,
  EndpointListResponse,
  EndpointOverviewData,
  Finding,
  FindingStatus,
  GeneratedReport,
  NmapPortResult,
  NmapReconResult,
  PassiveAnalysisResult,
  PolicyConfigUpdatePayload,
  PolicyManagerState,
  RemediationComparison,
  RemediationSimulatePayload,
  SeverityLevel,
  SoftwareCveMatchItem,
  SoftwareCveMatchResult,
  SubdomainDiscoveryResult,
  VulnerabilitySearchResult,
} from '../types';

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  Critical: '#EF4444',
  High: '#F97316',
  Medium: '#EAB308',
  Low: '#3B82F6',
  Informational: '#64748B',
};

const WEIGHTS: Record<SeverityLevel, number> = {
  Critical: 10.0,
  High: 7.0,
  Medium: 4.0,
  Low: 1.5,
  Informational: 0.2,
};

// Mutable in-memory demo store (resets cleanly on page refresh; zero backend/DB calls)
let assetsStore: AssetItem[] = structuredClone(INITIAL_ASSETS);
let findingsStore: Finding[] = structuredClone(INITIAL_FINDINGS);
let assessmentsStore: AssessmentDetail[] = structuredClone(INITIAL_ASSESSMENTS);
let cloudStore: CloudAssessmentResult[] = structuredClone(INITIAL_CLOUD_ASSESSMENTS);
let reportsStore: GeneratedReport[] = structuredClone(INITIAL_REPORTS);
let passiveStore: PassiveAnalysisResult[] = [structuredClone(PASSIVE_PRESETS['google.com'])];
let nmapStore: NmapReconResult[] = structuredClone(INITIAL_NMAP_RUNS);
let subdomainStore: SubdomainDiscoveryResult[] = structuredClone(INITIAL_SUBDOMAIN_RUNS);
let adAuditsStore: AdAuditResult[] = structuredClone(INITIAL_AD_AUDITS);

let nextId = 1000;
const uid = (prefix: string) => `VS-${prefix}-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
const delay = (ms: number) => new Promise((res) => setTimeout(res, ms));

function computeSummary(items: Finding[]) {
  const counts: Record<string, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  let weighted = 0;
  for (const f of items) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    weighted += WEIGHTS[f.severity] ?? 0;
  }
  const score = items.length > 0 ? Math.min(100, Math.round(weighted * 2.5 * 10) / 10) : 0;
  let rating = 'Minimal';
  if (counts.Critical > 0 || score >= 75) rating = 'Critical';
  else if (counts.High > 0 || score >= 50) rating = 'High';
  else if (counts.Medium > 0 || score >= 25) rating = 'Medium';
  else if (counts.Low > 0 || score > 0) rating = 'Low';
  return {
    total_findings: items.length,
    severity_counts: counts,
    overall_risk_score: score,
    overall_risk_rating: rating,
  };
}

function validateSimulatedLabTarget(rawTarget: string, authConfirmed: boolean): string {
  if (!authConfirmed) {
    throw new Error('Explicit authorization confirmation is required before running any assessment.');
  }
  const trimmed = rawTarget.trim();
  if (!trimmed || trimmed.length > 512 || /\s/.test(trimmed)) {
    throw new Error('Target must be a non-empty laboratory host or URL without whitespace.');
  }
  const candidate = trimmed.includes('://') ? trimmed : `http://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Unable to parse target URL syntax.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL scheme '${parsed.protocol.replace(':', '')}'. Only http and https are permitted.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in target URLs are not permitted.');
  }
  const host = parsed.hostname.toLowerCase();
  const allowedDemoHosts = new Set([
    'lab-insecure-app.demo',
    'lab-hardened-app.demo',
    'lab-tls-service.demo',
    'insecure-app',
    'secure-app',
    'demo-tls',
    'ad-lab-dc',
    'localhost',
    '127.0.0.1',
  ]);
  if (!allowedDemoHosts.has(host)) {
    throw new Error(
      `Hostname '${host}' is outside simulated laboratory scope. Public internet targets and metadata addresses (169.254.169.254) are blocked by VulnScope scope controls.`
    );
  }
  return `${parsed.protocol}//${parsed.host}${parsed.pathname === '/' ? '' : parsed.pathname}`;
}

function validatePassivePublicDomain(raw: string): string {
  const text = raw.trim().toLowerCase();
  if (!text || text.length > 253 || /\s/.test(text)) {
    throw new Error('Domain input must be a valid non-empty public domain name.');
  }
  const candidate = text.includes('://') ? text : `https://${text}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid domain syntax.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials are not permitted in domain input.');
  }
  const host = parsed.hostname.replace(/\.$/, '').toLowerCase();
  if (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    host.includes(':') ||
    host === 'localhost' ||
    /\.(local|localhost|internal|localdomain|lan|home|arpa|test|invalid)$/.test(host)
  ) {
    throw new Error(
      `Domain '${host}' is an IP address or reserved internal hostname and cannot be queried as a public domain.`
    );
  }
  if (!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) {
    throw new Error(`'${host}' is not a valid public domain name (example: google.com).`);
  }
  return host;
}

function csvSafe(value: unknown): string {
  const text = String(value ?? '');
  if (text && ['=', '+', '-', '@', '\t', '\r'].includes(text[0])) {
    return `'${text}`;
  }
  return text;
}

function csvEscape(cell: string): string {
  return `"${cell.replace(/"/g, '""')}"`;
}

function evaluateAwsJsonClientSide(config: Record<string, unknown>, filename: string) {
  const findings: Omit<Finding, 'id' | 'assessment_id' | 'asset_id' | 'asset_target' | 'discovered_at'>[] = [];
  let totalChecks = 0;
  let passedChecks = 0;
  const accountLabel = String(config.account_label || 'synthetic-aws-lab');

  const buckets = Array.isArray(config.s3_buckets) ? config.s3_buckets : [];
  for (const rawB of buckets) {
    if (!rawB || typeof rawB !== 'object') continue;
    const b = rawB as Record<string, unknown>;
    const name = String(b.name || 'unnamed-bucket');
    const acl = String(b.acl || 'private').toLowerCase();
    const pab = (b.public_access_block as Record<string, boolean>) || {};
    const enc = (b.encryption as Record<string, unknown>) || {};
    const log = (b.logging as Record<string, unknown>) || {};
    const ver = String(b.versioning || 'Disabled').toLowerCase();

    totalChecks++;
    const pabOk =
      Boolean(pab.block_public_acls) &&
      Boolean(pab.ignore_public_acls) &&
      Boolean(pab.block_public_policy) &&
      Boolean(pab.restrict_public_buckets);
    if (['public-read', 'public-read-write', 'authenticated-read'].includes(acl) || !pabOk) {
      findings.push({
        finding_uid: uid('CLOU'),
        title: `Publicly Accessible or Unblocked S3 Bucket '${name}'`,
        category: 'Cloud Storage Security',
        module: 'cloud',
        severity: acl.includes('public') ? 'Critical' : 'High',
        confidence: 'Confirmed',
        finding_classification: 'Confirmed Configuration Finding (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: acl.includes('public') ? 9.3 : 7.1,
        cve_id: null,
        description: `S3 bucket '${name}' has ACL '${acl}' and/or incomplete S3 Block Public Access settings.`,
        evidence: `bucket=${name}, acl=${acl}, block_public_acls=${Boolean(pab.block_public_acls)}`,
        impact: 'Public or unblocked S3 buckets risk exposing sensitive objects or backups.',
        remediation: "Set ACL to 'private' and enable all four S3 Block Public Access flags.",
        references: ['https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html'],
        status: 'Open',
      });
    } else {
      passedChecks++;
    }

    totalChecks++;
    if (!enc.enabled) {
      findings.push({
        finding_uid: uid('CLOU'),
        title: `Missing Default Server-Side Encryption on S3 Bucket '${name}'`,
        category: 'Cloud Encryption',
        module: 'cloud',
        severity: 'Medium',
        confidence: 'Confirmed',
        finding_classification: 'Confirmed Configuration Finding (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: 5.2,
        cve_id: null,
        description: `S3 bucket '${name}' does not enforce default encryption (SSE-S3 or SSE-KMS).`,
        evidence: `bucket=${name}, encryption=${JSON.stringify(enc)}`,
        impact: 'Objects written without explicit headers may lack KMS governance.',
        remediation: 'Enable default SSE-KMS encryption on the S3 bucket.',
        references: ['https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html'],
        status: 'Open',
      });
    } else {
      passedChecks++;
    }

    totalChecks++;
    if (!log.enabled || ver !== 'enabled') {
      findings.push({
        finding_uid: uid('CLOU'),
        title: `Missing S3 Access Logging or Versioning on '${name}'`,
        category: 'Cloud Logging & Resilience',
        module: 'cloud',
        severity: 'Low',
        confidence: 'Confirmed',
        finding_classification: 'Confirmed Configuration Finding (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: 2.8,
        cve_id: null,
        description: `S3 bucket '${name}' lacks access logging or object versioning.`,
        evidence: `bucket=${name}, logging=${Boolean(log.enabled)}, versioning=${ver}`,
        impact: 'Reduces forensic audit visibility and recovery against accidental deletion.',
        remediation: 'Enable S3 server access logging and bucket versioning.',
        references: ['https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html'],
        status: 'Open',
      });
    } else {
      passedChecks++;
    }
  }

  const policies = Array.isArray(config.iam_policies) ? config.iam_policies : [];
  for (const rawP of policies) {
    if (!rawP || typeof rawP !== 'object') continue;
    const p = rawP as Record<string, unknown>;
    const pname = String(p.name || 'unnamed-policy');
    const doc = (p.document as Record<string, unknown>) || {};
    const stmts = Array.isArray(doc.Statement) ? doc.Statement : doc.Statement ? [doc.Statement] : [];
    totalChecks++;
    let hasIssue = false;

    for (const sRaw of stmts) {
      if (!sRaw || typeof sRaw !== 'object') continue;
      const stmt = sRaw as Record<string, unknown>;
      if (String(stmt.Effect || '').toLowerCase() !== 'allow') continue;
      const actions = Array.isArray(stmt.Action) ? stmt.Action.map(String) : [String(stmt.Action || '')];
      const resources = Array.isArray(stmt.Resource) ? stmt.Resource.map(String) : [String(stmt.Resource || '')];
      const hasWildcardAction = actions.some((a) => a === '*' || a.endsWith(':*'));
      const hasWildcardRes = resources.includes('*');

      if (actions.includes('*') && hasWildcardRes) {
        hasIssue = true;
        findings.push({
          finding_uid: uid('CLOU'),
          title: `Full Administrator Wildcard IAM Policy '${pname}'`,
          category: 'IAM & Least Privilege',
          module: 'cloud',
          severity: 'Critical',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: 9.3,
          cve_id: null,
          description: `IAM policy '${pname}' grants Action: * on Resource: *, violating Least Privilege.`,
          evidence: `policy=${pname}, actions=${JSON.stringify(actions)}, resources=${JSON.stringify(resources)}`,
          impact: 'Compromised principals gain unrestricted administrative control over the account.',
          remediation: 'Replace wildcards with explicit API actions, resource ARNs, and Condition blocks.',
          references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege'],
          status: 'Open',
        });
      } else if (hasWildcardAction || (hasWildcardRes && !stmt.Condition)) {
        hasIssue = true;
        findings.push({
          finding_uid: uid('CLOU'),
          title: `Overly Broad IAM Permissions in Policy '${pname}'`,
          category: 'IAM & Least Privilege',
          module: 'cloud',
          severity: hasWildcardAction ? 'High' : 'Medium',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: hasWildcardAction ? 7.5 : 5.2,
          cve_id: null,
          description: `IAM policy '${pname}' uses wildcard actions or unscoped resources without conditions.`,
          evidence: `policy=${pname}, actions=${JSON.stringify(actions)}, resources=${JSON.stringify(resources)}`,
          impact: 'Broad entitlements expand blast radius if credentials are compromised.',
          remediation: 'Scope actions and resource ARNs and require Condition keys.',
          references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html'],
          status: 'Open',
        });
      }
    }
    if (!hasIssue) passedChecks++;
  }

  const sgs = Array.isArray(config.security_groups) ? config.security_groups : [];
  for (const rawSg of sgs) {
    if (!rawSg || typeof rawSg !== 'object') continue;
    const sg = rawSg as Record<string, unknown>;
    const sgName = String(sg.name || sg.group_id || 'unnamed-sg');
    const ingress = Array.isArray(sg.ingress) ? sg.ingress : [];
    totalChecks++;
    let sgIssue = false;

    for (const rRaw of ingress) {
      if (!rRaw || typeof rRaw !== 'object') continue;
      const r = rRaw as Record<string, unknown>;
      const cidrs = Array.isArray(r.cidr_blocks) ? r.cidr_blocks.map(String) : r.cidr_blocks ? [String(r.cidr_blocks)] : [];
      if (!cidrs.some((c) => c === '0.0.0.0/0' || c === '::/0')) continue;
      const fromP = Number(r.from_port ?? 0);
      const toP = Number(r.to_port ?? 0);
      const proto = String(r.protocol || 'tcp').toLowerCase();
      if (proto === '-1' || (fromP === 0 && toP === 65535)) {
        sgIssue = true;
        findings.push({
          finding_uid: uid('CLOU'),
          title: `Unrestricted All-Traffic Ingress on Security Group '${sgName}'`,
          category: 'Cloud Network Security',
          module: 'cloud',
          severity: 'Critical',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: 9.3,
          cve_id: null,
          description: `Security Group '${sgName}' allows all protocols/ports from 0.0.0.0/0.`,
          evidence: `security_group=${sgName}, rule=${JSON.stringify(r)}`,
          impact: 'Exposes all listening instance services to the public internet.',
          remediation: 'Restrict ingress to specific required ports and trusted source CIDRs.',
          references: ['https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html'],
          status: 'Open',
        });
      } else {
        const sensitive = [22, 3389, 3306, 5432, 6379, 27017].filter((p) => p >= fromP && p <= toP);
        if (sensitive.length > 0) {
          sgIssue = true;
          findings.push({
            finding_uid: uid('CLOU'),
            title: `Publicly Exposed Management/DB Port in Security Group '${sgName}'`,
            category: 'Cloud Network Security',
            module: 'cloud',
            severity: 'High',
            confidence: 'Confirmed',
            finding_classification: 'Confirmed Configuration Finding (Simulated)',
            cvss_score: null,
            cvss_vector: null,
            internal_risk_score: 7.5,
            cve_id: null,
            description: `Security Group '${sgName}' exposes sensitive port(s) ${sensitive.join(', ')} to 0.0.0.0/0.`,
            evidence: `security_group=${sgName}, ports=${sensitive.join(',')}, cidr=0.0.0.0/0`,
            impact: 'Invites automated brute-force and unauthorized access attempts.',
            remediation: 'Restrict access to VPN CIDRs or AWS Systems Manager Session Manager.',
            references: ['https://www.cisecurity.org/benchmark/amazon_web_services'],
            status: 'Open',
          });
        }
      }
    }
    if (!sgIssue) passedChecks++;
  }

  if (config.cloudtrail && typeof config.cloudtrail === 'object') {
    totalChecks++;
    const ct = config.cloudtrail as Record<string, boolean>;
    if (!ct.enabled || !ct.multi_region || !ct.log_file_validation) {
      findings.push({
        finding_uid: uid('CLOU'),
        title: 'Incomplete AWS CloudTrail Logging Configuration',
        category: 'Cloud Logging & Monitoring',
        module: 'cloud',
        severity: !ct.enabled ? 'High' : 'Medium',
        confidence: 'Confirmed',
        finding_classification: 'Confirmed Configuration Finding (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: !ct.enabled ? 7.5 : 5.2,
        cve_id: null,
        description: 'CloudTrail is disabled or lacks multi-region coverage and log integrity validation.',
        evidence: `cloudtrail=${JSON.stringify(ct)}`,
        impact: 'Insufficient API audit trails hinder forensic investigation.',
        remediation: 'Enable multi-region CloudTrail with log file validation.',
        references: ['https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html'],
        status: 'Open',
      });
    } else {
      passedChecks++;
    }
  }

  if (config.monitoring && typeof config.monitoring === 'object') {
    totalChecks++;
    const mon = config.monitoring as Record<string, boolean>;
    if (!mon.guardduty_enabled) {
      findings.push({
        finding_uid: uid('CLOU'),
        title: 'Threat Detection Monitoring (GuardDuty) Disabled',
        category: 'Cloud Logging & Monitoring',
        module: 'cloud',
        severity: 'Medium',
        confidence: 'Confirmed',
        finding_classification: 'Confirmed Configuration Finding (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: 5.2,
        cve_id: null,
        description: 'GuardDuty threat detection is disabled in the synthetic configuration.',
        evidence: `monitoring=${JSON.stringify(mon)}`,
        impact: 'Anomalous IAM or API activity may go undetected.',
        remediation: 'Enable AWS GuardDuty and forward findings to security alerts.',
        references: ['https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html'],
        status: 'Open',
      });
    } else {
      passedChecks++;
    }
  }

  if (config.storage_defaults && typeof config.storage_defaults === 'object') {
    totalChecks++;
    const sd = config.storage_defaults as Record<string, boolean>;
    if (!sd.ebs_encryption_by_default || !sd.rds_storage_encrypted) {
      findings.push({
        finding_uid: uid('CLOU'),
        title: 'Missing Default Encryption at Rest for EBS or RDS',
        category: 'Cloud Encryption',
        module: 'cloud',
        severity: 'Medium',
        confidence: 'Confirmed',
        finding_classification: 'Confirmed Configuration Finding (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: 5.2,
        cve_id: null,
        description: 'Storage defaults do not enforce encryption at rest for EBS and RDS.',
        evidence: `storage_defaults=${JSON.stringify(sd)}`,
        impact: 'Unencrypted snapshots or volumes elevate data exposure risk.',
        remediation: 'Enable default EBS and RDS encryption at rest.',
        references: ['https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html'],
        status: 'Open',
      });
    } else {
      passedChecks++;
    }
  }

  return {
    accountLabel,
    filename,
    totalChecks,
    passedChecks,
    failedChecks: Math.max(0, totalChecks - passedChecks),
    findings,
  };
}

export const api = {
  getHealth: async () => ({ status: 'healthy', version: '1.0.0-portfolio-demo' }),

  getDashboardOverview: async (): Promise<DashboardOverview> => {
    const counts: Record<SeverityLevel, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Informational: 0,
    };
    let weightedOpen = 0;
    for (const f of findingsStore) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
      if (f.status === 'Open' || f.status === 'Acknowledged') {
        weightedOpen += WEIGHTS[f.severity] ?? 0;
      }
    }
    const overallScore =
      findingsStore.length > 0 ? Math.min(100, Math.round(weightedOpen * 1.5 * 10) / 10) : 0;
    let rating = 'Minimal';
    if (counts.Critical > 0 || overallScore >= 75) rating = 'Critical';
    else if (counts.High > 0 || overallScore >= 50) rating = 'High';
    else if (counts.Medium > 0 || overallScore >= 25) rating = 'Medium';
    else if (counts.Low > 0 || overallScore > 0) rating = 'Low';

    const severity_distribution = (
      ['Critical', 'High', 'Medium', 'Low', 'Informational'] as SeverityLevel[]
    ).map((sev) => ({
      name: sev,
      value: counts[sev],
      color: SEVERITY_COLORS[sev],
    }));

    const ordered = [...assessmentsStore].slice(0, 12).reverse();
    const historical_trend = ordered.map((a) => {
      const sc = a.summary.severity_counts || {};
      const dt = new Date(a.started_at);
      const lbl = dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      return {
        label: `#${a.id} (${lbl})`,
        risk_score: a.summary.overall_risk_score ?? 0,
        Critical: sc.Critical ?? 0,
        High: sc.High ?? 0,
        Medium: sc.Medium ?? 0,
        Low: sc.Low ?? 0,
      };
    });

    const issueMap = new Map<string, { title: string; severity: SeverityLevel; module: string; occurrences: number }>();
    for (const f of findingsStore) {
      if (f.severity === 'Informational') continue;
      const key = `${f.title}::${f.module}`;
      const cur = issueMap.get(key);
      if (cur) cur.occurrences++;
      else issueMap.set(key, { title: f.title, severity: f.severity, module: f.module, occurrences: 1 });
    }
    const top_issues = Array.from(issueMap.values())
      .sort((a, b) => b.occurrences - a.occurrences)
      .slice(0, 6);

    return {
      total_assets: assetsStore.length,
      total_assessments: assessmentsStore.length,
      total_findings: findingsStore.length,
      critical_findings: counts.Critical,
      high_findings: counts.High,
      medium_findings: counts.Medium,
      low_findings: counts.Low,
      informational_findings: counts.Informational,
      overall_risk_score: overallScore,
      overall_risk_rating: rating,
      severity_distribution,
      historical_trend,
      recent_assessments: assessmentsStore.slice(0, 6),
      top_issues,
    };
  },

  createAssessment: async (payload: {
    target: string;
    assessment_types: string[];
    authorization_confirmed: boolean;
    asset_name?: string;
    ports?: number[];
  }): Promise<AssessmentDetail> => {
    await delay(450);
    const normalizedUrl = validateSimulatedLabTarget(payload.target, payload.authorization_confirmed);

    let asset = assetsStore.find((a) => a.target_uri === normalizedUrl);
    if (!asset) {
      asset = {
        id: ++nextId,
        name: payload.asset_name || new URL(normalizedUrl).hostname,
        target_uri: normalizedUrl,
        asset_type: 'web_service',
        environment: 'simulated_lab',
      };
      assetsStore = [asset, ...assetsStore];
    }

    const assessmentId = assessmentsStore.reduce((m, a) => Math.max(m, a.id), 0) + 1;
    const nowIso = new Date().toISOString();
    const isHardened = normalizedUrl.includes('hardened') || normalizedUrl.includes('8082');
    const isTls = normalizedUrl.startsWith('https://') || payload.assessment_types.includes('tls');

    // Generate realistic simulated findings for the selected modules
    const newFindings: Finding[] = [];
    const pushFinding = (template: Omit<Finding, 'id' | 'assessment_id' | 'asset_id' | 'asset_target' | 'discovered_at'>) => {
      newFindings.push({
        ...template,
        id: ++nextId,
        assessment_id: assessmentId,
        asset_id: asset!.id,
        asset_target: normalizedUrl,
        discovered_at: nowIso,
      });
    };

    if (payload.assessment_types.includes('network')) {
      const port = new URL(normalizedUrl).port || (normalizedUrl.startsWith('https') ? '8444' : '8081');
      pushFinding({
        finding_uid: uid('NETW'),
        title: 'Accessible TCP Services Inventory',
        category: 'Network Exposure',
        module: 'network',
        severity: 'Informational',
        confidence: 'Confirmed',
        finding_classification: 'Informational Observation (Simulated)',
        cvss_score: null,
        cvss_vector: null,
        internal_risk_score: 0.5,
        cve_id: null,
        description: `Simulated bounded check identified open port ${port} on ${normalizedUrl}. Open ports alone are not vulnerabilities.`,
        evidence: `Simulated TCP connect succeeded on port ${port}`,
        impact: 'Verify only required services remain exposed.',
        remediation: 'Restrict host firewall rules to required ports only.',
        references: ['https://csrc.nist.gov/publications/detail/sp/800-123/final'],
        status: 'Open',
      });
    }

    if (payload.assessment_types.includes('web')) {
      if (!normalizedUrl.startsWith('https://')) {
        pushFinding({
          finding_uid: uid('WEB'),
          title: 'Web Application Served Over Unencrypted HTTP',
          category: 'Transport Security',
          module: 'web',
          severity: 'High',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: 7.5,
          cve_id: null,
          description: `Simulated check observed plaintext HTTP response on ${normalizedUrl}.`,
          evidence: `Request URL: ${normalizedUrl}; Scheme: http`,
          impact: 'Plaintext traffic is exposed to eavesdropping and MITM tampering.',
          remediation: 'Serve exclusively over HTTPS (TLS 1.2+) and redirect HTTP to HTTPS.',
          references: ['https://owasp.org/Top10/A02_2021-Cryptographic_Failures/'],
          status: 'Open',
        });
      }
      if (!isHardened && !normalizedUrl.startsWith('https://')) {
        pushFinding({
          finding_uid: uid('WEB'),
          title: 'Missing Content-Security-Policy (CSP) Header',
          category: 'HTTP Security Headers',
          module: 'web',
          severity: 'Medium',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: 5.2,
          cve_id: null,
          description: 'Simulated HTML response lacks Content-Security-Policy header.',
          evidence: 'Content-Security-Policy header absent',
          impact: 'Without CSP, browsers cannot restrict inline scripts if XSS exists.',
          remediation: "Set `Content-Security-Policy: default-src 'self'; object-src 'none'`.",
          references: ['https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html'],
          status: 'Open',
        });
        pushFinding({
          finding_uid: uid('WEB'),
          title: "Insecure Cookie Attributes on 'lab_session'",
          category: 'Session & Cookie Security',
          module: 'web',
          severity: 'Medium',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: 5.2,
          cve_id: null,
          description: "Session cookie lacks HttpOnly, SameSite, and Secure attributes.",
          evidence: 'Set-Cookie: lab_session=demo12345; Path=/',
          impact: 'Missing HttpOnly exposes session cookies to script access.',
          remediation: 'Set `HttpOnly; Secure; SameSite=Strict` on session cookies.',
          references: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
          status: 'Open',
        });
      }
    }

    if (payload.assessment_types.includes('tls') || isTls) {
      if (normalizedUrl.startsWith('https://')) {
        pushFinding({
          finding_uid: uid('TLS'),
          title: 'Self-Signed TLS Certificate Detected',
          category: 'TLS & Certificate Management',
          module: 'tls',
          severity: 'Low',
          confidence: 'Confirmed',
          finding_classification: 'Confirmed Configuration Finding (Simulated)',
          cvss_score: null,
          cvss_vector: null,
          internal_risk_score: 2.8,
          cve_id: null,
          description: 'Simulated X.509 inspection detected a local self-signed development certificate.',
          evidence: 'Issuer: O=VulnScope Security Lab | Subject: O=VulnScope Security Lab',
          impact: 'Expected in lab environments; untrusted by default in production.',
          remediation: 'Deploy CA-signed certificates (Let’s Encrypt / Enterprise PKI) in production.',
          references: ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          status: 'Open',
        });
      }
    }

    const summary = computeSummary(newFindings);
    const created: AssessmentDetail = {
      id: assessmentId,
      asset_id: asset.id,
      target: normalizedUrl,
      assessment_types: payload.assessment_types,
      status: 'completed',
      authorization_confirmed: true,
      started_at: nowIso,
      completed_at: nowIso,
      duration_ms: isTls ? 16 : 340,
      error_message: null,
      summary,
      findings_count: newFindings.length,
      findings: newFindings,
    };

    findingsStore = [...newFindings, ...findingsStore];
    assessmentsStore = [created, ...assessmentsStore];
    return created;
  },

  listAssessments: async (): Promise<AssessmentListItem[]> => assessmentsStore,

  getAssessment: async (id: number): Promise<AssessmentDetail> => {
    const found = assessmentsStore.find((a) => a.id === id);
    if (!found) throw new Error('Assessment not found.');
    return found;
  },

  compareAssessments: async (baselineId: number, currentId: number): Promise<AssessmentComparison> => {
    const baseline = assessmentsStore.find((a) => a.id === baselineId);
    const current = assessmentsStore.find((a) => a.id === currentId);
    if (!baseline || !current) throw new Error('One or both assessments were not found.');

    const baseTitles = new Set(baseline.findings.map((f) => f.title));
    const currTitles = new Set(current.findings.map((f) => f.title));

    const baseSc = baseline.summary.severity_counts || {};
    const currSc = current.summary.severity_counts || {};
    const severity_delta: Record<string, number> = {};
    for (const sev of ['Critical', 'High', 'Medium', 'Low', 'Informational']) {
      severity_delta[sev] = (currSc[sev] ?? 0) - (baseSc[sev] ?? 0);
    }

    return {
      baseline,
      current,
      severity_delta,
      new_findings: Array.from(currTitles).filter((t) => !baseTitles.has(t)).sort(),
      resolved_findings: Array.from(baseTitles).filter((t) => !currTitles.has(t)).sort(),
      persisting_findings: Array.from(baseTitles).filter((t) => currTitles.has(t)).sort(),
    };
  },

  listAssets: async (): Promise<AssetItem[]> => assetsStore,

  listFindings: async (params: Record<string, string | undefined>): Promise<Finding[]> => {
    return findingsStore.filter((f) => {
      if (params.severity && f.severity !== params.severity) return false;
      if (params.module && f.module !== params.module) return false;
      if (params.asset_id && String(f.asset_id) !== params.asset_id) return false;
      if (params.status && f.status !== params.status) return false;
      if (params.date_from && new Date(f.discovered_at) < new Date(params.date_from)) return false;
      if (params.search) {
        const q = params.search.toLowerCase();
        const hay = `${f.finding_uid} ${f.title} ${f.category} ${f.description} ${f.asset_target || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  },

  updateFindingStatus: async (id: number, status: FindingStatus): Promise<Finding> => {
    const idx = findingsStore.findIndex((f) => f.id === id);
    if (idx === -1) throw new Error('Security finding not found.');
    const updated = { ...findingsStore[idx], status };
    findingsStore[idx] = updated;
    return updated;
  },

  searchVulnerabilities: async (q: string, _forceRefresh = false): Promise<VulnerabilitySearchResult> => {
    void _forceRefresh;
    await delay(150);
    const clean = q.trim().toLowerCase();
    const items = clean
      ? SIMULATED_CVE_DATABASE.filter(
          (c) => c.cve_id.toLowerCase().includes(clean) || c.description.toLowerCase().includes(clean)
        )
      : SIMULATED_CVE_DATABASE;

    return {
      query: q.trim(),
      total_results: items.length,
      source_summary: 'simulated_demo',
      notice:
        'Static Portfolio Demo Mode: Displaying curated CVE intelligence from local browser fixtures (offline NIST NVD replica).',
      items,
    };
  },

  assessCloudConfig: async (file: File): Promise<CloudAssessmentResult> => {
    await delay(250);
    if (!file.name.toLowerCase().endsWith('.json')) {
      throw new Error('Only .json configuration files are permitted.');
    }
    if (file.size > 1_048_576) {
      throw new Error('File exceeds maximum allowed size of 1 MB.');
    }
    const text = await file.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      throw new Error(`Invalid JSON file: ${err instanceof Error ? err.message : 'parse error'}`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Top-level JSON structure must be an object.');
    }
    return api.evaluateCloudObject(parsed as Record<string, unknown>, file.name);
  },

  evaluateCloudObject: (config: Record<string, unknown>, filename: string): CloudAssessmentResult => {
    const evalRes = evaluateAwsJsonClientSide(config, filename);
    const targetUri = `aws-synthetic://${evalRes.accountLabel}/${filename}`;

    let asset = assetsStore.find((a) => a.target_uri === targetUri);
    if (!asset) {
      asset = {
        id: ++nextId,
        name: `AWS Config: ${evalRes.accountLabel} (${filename})`,
        target_uri: targetUri,
        asset_type: 'cloud_config',
        environment: 'synthetic_cloud',
      };
      assetsStore = [asset, ...assetsStore];
    }

    const assessmentId = assessmentsStore.reduce((m, a) => Math.max(m, a.id), 0) + 1;
    const nowIso = new Date().toISOString();
    const fullFindings: Finding[] = evalRes.findings.map((rf) => ({
      ...rf,
      id: ++nextId,
      assessment_id: assessmentId,
      asset_id: asset!.id,
      asset_target: targetUri,
      discovered_at: nowIso,
    }));

    const summary = computeSummary(fullFindings);
    const assessmentRecord: AssessmentDetail = {
      id: assessmentId,
      asset_id: asset.id,
      target: targetUri,
      assessment_types: ['cloud'],
      status: 'completed',
      authorization_confirmed: true,
      started_at: nowIso,
      completed_at: nowIso,
      duration_ms: 12,
      error_message: null,
      summary,
      findings_count: fullFindings.length,
      findings: fullFindings,
    };

    const cloudRecord: CloudAssessmentResult = {
      id: cloudStore.reduce((m, c) => Math.max(m, c.id), 0) + 1,
      assessment_id: assessmentId,
      filename,
      account_label: evalRes.accountLabel,
      total_checks: evalRes.totalChecks,
      passed_checks: evalRes.passedChecks,
      failed_checks: evalRes.failedChecks,
      findings_summary: summary,
      created_at: nowIso,
      findings: fullFindings,
    };

    findingsStore = [...fullFindings, ...findingsStore];
    assessmentsStore = [assessmentRecord, ...assessmentsStore];
    cloudStore = [cloudRecord, ...cloudStore];
    return cloudRecord;
  },

  evaluateCloudSample: async (filename: string): Promise<CloudAssessmentResult> => {
    await delay(250);
    const cfg = filename === 'secure-aws-env.json' ? SECURE_AWS_SAMPLE : INSECURE_AWS_SAMPLE;
    return api.evaluateCloudObject(cfg, filename);
  },

  downloadCloudSample: (filename: string) => {
    const cfg = filename === 'secure-aws-env.json' ? SECURE_AWS_SAMPLE : INSECURE_AWS_SAMPLE;
    const blob = new Blob([JSON.stringify(cfg, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  listCloudAssessments: async (): Promise<CloudAssessmentResult[]> => cloudStore,

  listCloudSamples: async (): Promise<CloudSampleInfo[]> => CLOUD_SAMPLES_META,

  generateReport: async (
    format: 'pdf' | 'csv' | 'json',
    assessmentId?: number,
    title?: string
  ): Promise<GeneratedReport> => {
    await delay(200);
    const targetAssessment = assessmentId
      ? assessmentsStore.find((a) => a.id === assessmentId)
      : undefined;
    const scopedFindings = targetAssessment
      ? findingsStore.filter((f) => f.assessment_id === targetAssessment.id)
      : findingsStore;

    const nowIso = new Date().toISOString();
    let reportUid = '';
    let downloadUrl = '';
    let sizeBytes = 0;
    let defaultTitle = '';

    if (format === 'pdf') {
      reportUid = `RPT-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      downloadUrl = 'samples/vulnscope-sample-report.pdf';
      sizeBytes = 16469;
      defaultTitle = title || 'Sample PDF Security Report (Pre-Generated ReportLab Output)';
    } else if (format === 'csv') {
      reportUid = `CSV-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      const header = [
        'finding_uid',
        'title',
        'severity',
        'confidence',
        'classification',
        'module',
        'category',
        'internal_risk_score',
        'status',
        'evidence',
        'remediation',
        'discovered_at',
      ].join(',');
      const rows = scopedFindings.map((f) =>
        [
          csvSafe(f.finding_uid),
          csvSafe(f.title),
          csvSafe(f.severity),
          csvSafe(f.confidence),
          csvSafe(f.finding_classification),
          csvSafe(f.module),
          csvSafe(f.category),
          String(f.internal_risk_score),
          csvSafe(f.status),
          csvSafe(f.evidence),
          csvSafe(f.remediation),
          f.discovered_at,
        ]
          .map(csvEscape)
          .join(',')
      );
      const csvText = [header, ...rows].join('\n');
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8' });
      sizeBytes = blob.size;
      downloadUrl = URL.createObjectURL(blob);
      defaultTitle = title || 'Security Findings CSV Export (Simulated Data)';
    } else {
      reportUid = `JSON-${Math.random().toString(16).slice(2, 10).toUpperCase()}`;
      const jsonText = JSON.stringify(
        {
          report_uid: reportUid,
          demo_mode: 'Interactive Portfolio Demo — Simulated Security Data',
          generated_at: nowIso,
          assessment: targetAssessment || null,
          findings_count: scopedFindings.length,
          findings: scopedFindings,
        },
        null,
        2
      );
      const blob = new Blob([jsonText], { type: 'application/json' });
      sizeBytes = blob.size;
      downloadUrl = URL.createObjectURL(blob);
      defaultTitle = title || 'Assessment Data JSON Export (Simulated Data)';
    }

    const report: GeneratedReport = {
      id: reportsStore.reduce((m, r) => Math.max(m, r.id), 0) + 1,
      report_uid: reportUid,
      assessment_id: assessmentId ?? null,
      title: defaultTitle,
      format,
      file_size_bytes: sizeBytes,
      created_at: nowIso,
      download_url: downloadUrl,
    };
    reportsStore = [report, ...reportsStore];
    return report;
  },

  listReports: async (): Promise<GeneratedReport[]> => reportsStore,

  analyzePassiveDomain: async (rawDomain: string): Promise<PassiveAnalysisResult> => {
    await delay(350);
    const domain = validatePassivePublicDomain(rawDomain);
    const preset = PASSIVE_PRESETS[domain];
    const nowIso = new Date().toISOString();
    const newId = passiveStore.reduce((m, p) => Math.max(m, p.id), 0) + 1;

    let result: PassiveAnalysisResult;
    if (preset) {
      result = { ...structuredClone(preset), id: newId, analyzed_at: nowIso };
    } else {
      result = {
        id: newId,
        domain,
        provenance: 'simulated_osint',
        disclaimer: `Simulated Portfolio Demo — Passive OSINT Model: Zero packets or HTTP requests were sent to ${domain}. Values below represent simulated DNS & Certificate Transparency patterns.`,
        dns_records: {
          A: [{ record_type: 'A', name: domain, value: '198.51.100.42 (TEST-NET-2 Simulated)', ttl: 300 }],
          AAAA: [{ record_type: 'AAAA', name: domain, value: '2001:db8::42 (Documentation Prefix)', ttl: 300 }],
          MX: [{ record_type: 'MX', name: domain, value: `10 mail.${domain}.`, ttl: 3600 }],
          NS: [
            { record_type: 'NS', name: domain, value: `ns1.${domain}.`, ttl: 86400 },
            { record_type: 'NS', name: domain, value: `ns2.${domain}.`, ttl: 86400 },
          ],
          TXT: [{ record_type: 'TXT', name: domain, value: '"v=spf1 -all"', ttl: 3600 }],
          CAA: [],
          DMARC: [{ record_type: 'DMARC', name: `_dmarc.${domain}`, value: `"v=DMARC1; p=quarantine; rua=mailto:security@${domain}"`, ttl: 3600 }],
        },
        certificate_summary: {
          total_ct_records_sampled: 12,
          distinct_issuers: [{ issuer: "C=US, O=Let's Encrypt, CN=E5", count: 12 }],
          observed_subdomains_sample: [domain, `www.${domain}`],
          observed_subdomains_count: 2,
          wildcard_certs_observed: 0,
        },
        observations: [
          {
            observation_id: 'PASSIVE-DNS-SPF',
            title: 'SPF Policy Present in Public DNS (Simulated)',
            category: 'Email & DNS Hygiene',
            classification: 'Passive Observation (Informational)',
            severity: 'Informational',
            summary: `Simulated DNS lookup observed strict SPF (\`v=spf1 -all\`) for ${domain}.`,
            evidence: 'v=spf1 -all',
            recommendation: 'Maintain SPF alignment with authorized mail relays.',
          },
          {
            observation_id: 'PASSIVE-DNS-CAA',
            title: 'No CAA Record Observed (Simulated)',
            category: 'Certificate Governance',
            classification: 'Passive Observation (Not a Confirmed Vulnerability)',
            severity: 'Low',
            summary: `Simulated lookup found no DNS CAA record restricting Certificate Authorities for ${domain}.`,
            evidence: `CAA query for ${domain}: 0 records`,
            recommendation: 'Publish a DNS CAA `issue` record specifying authorized CAs.',
          },
        ],
        vulnerability_context: SIMULATED_CVE_DATABASE.slice(0, 2),
        analyzed_at: nowIso,
      };
    }

    passiveStore = [result, ...passiveStore.filter((p) => p.domain !== result.domain)];
    return result;
  },

  listPassiveHistory: async (): Promise<PassiveAnalysisResult[]> => passiveStore,

  matchSoftwareCves: async (product: string, version = ''): Promise<SoftwareCveMatchResult> => {
    await delay(180);
    const cleanProd = product.replace(/[^\w.\-+ ]+/g, ' ').trim().slice(0, 80);
    const cleanVer = version.replace(/[^\w.\-+]+/g, '').trim().slice(0, 40);
    if (!cleanProd) {
      throw new Error('Product name cannot be empty.');
    }

    const aliases: Record<string, string> = {
      basehttpserver: 'werkzeug',
      basehttp: 'werkzeug',
      simplehttp: 'python',
      httpd: 'apache',
      'apache httpd': 'apache',
      openssh: 'openssh',
      ssh: 'openssh',
      openssl: 'openssl',
      xz: 'xz',
      liblzma: 'xz',
    };
    const lowered = cleanProd.toLowerCase();
    const canonical =
      Object.entries(aliases).find(([k]) => lowered.includes(k))?.[1] || lowered;
    const verMatch = cleanVer.match(/(\d+\.\d+)/);
    const majorMinor = verMatch ? verMatch[1] : null;

    const candidates = SIMULATED_CVE_DATABASE.filter(
      (c) => c.cve_id.toLowerCase().includes(canonical) || c.description.toLowerCase().includes(canonical)
    );

    const matches: SoftwareCveMatchItem[] = candidates.map((c) => {
      const dl = c.description.toLowerCase();
      const hit = Boolean((cleanVer && dl.includes(cleanVer.toLowerCase())) || (majorMinor && dl.includes(majorMinor)));
      return {
        cve_id: c.cve_id,
        severity: c.severity,
        cvss_score: c.cvss_score,
        cvss_version: c.cvss_version,
        confidence: hit ? 'Medium' : 'Low',
        match_reason: hit
          ? `Product keyword '${canonical}' and version indicator '${cleanVer || majorMinor}' matched advisory text; verify distribution security backports.`
          : `Product keyword '${canonical}' matched advisory text without confirmed version range match for '${cleanVer || 'unspecified'}'; treat as informational context only.`,
        verification_status: 'Potential Vulnerability — Verify Patch Level',
        description: c.description,
        published_date: c.published_date,
        references: c.references,
        source: c.source,
      };
    });

    matches.sort((a, b) => {
      const ca = a.confidence === 'Medium' ? 0 : 1;
      const cb = b.confidence === 'Medium' ? 0 : 1;
      if (ca !== cb) return ca - cb;
      return (b.cvss_score ?? 0) - (a.cvss_score ?? 0);
    });

    return {
      product: cleanProd,
      version: cleanVer,
      normalized_query: canonical,
      source_summary: 'simulated_demo',
      disclaimer: CVE_BANNER_DISCLAIMER,
      total_matches: matches.length,
      matches: matches.slice(0, 10),
    };
  },

  runNmapRecon: async (payload: {
    target: string;
    authorization_confirmed: boolean;
    ports?: number[];
  }): Promise<NmapReconResult> => {
    await delay(420);
    const normalizedUrl = validateSimulatedLabTarget(payload.target, payload.authorization_confirmed);
    const parsed = new URL(normalizedUrl);
    const host = parsed.hostname.toLowerCase();

    const defaultPorts = [22, 80, 443, 5432, 8081, 8082, 8444];
    const ports = (payload.ports && payload.ports.length > 0 ? payload.ports : defaultPorts)
      .filter((p) => p >= 1 && p <= 65535)
      .slice(0, 25);

    const openPort = parsed.port ? Number(parsed.port) : host.includes('tls') ? 8444 : 8081;
    const isSecureOrTls = host.includes('secure') || host.includes('tls') || openPort === 8444;
    const bannerProd = host.includes('tls') || openPort === 8444 ? 'OpenSSL' : 'Werkzeug';
    const bannerVer = host.includes('tls') || openPort === 8444 ? '3.0.2' : '3.0.1';

    const matchOut = await api.matchSoftwareCves(bannerProd, bannerVer);

    const portResults: NmapPortResult[] = ports.map((p) => {
      if (p === openPort || (p === 8081 && host.includes('insecure')) || (p === 8082 && host.includes('secure'))) {
        return {
          port: p,
          protocol: 'tcp',
          state: 'open',
          reason: 'syn-ack',
          service: p === 8444 || p === 443 ? 'https' : 'http',
          product: bannerProd,
          version: bannerVer,
          extrainfo: isSecureOrTls ? 'Simulated TLS 1.3 Lab' : 'Python 3.12 (Simulated Demo Lab)',
          risk_level: p === 8444 || p === 443 ? 'Informational' : 'Low',
          security_concern: `${p === 8444 ? 'Encrypted TLS' : 'Plaintext HTTP'} endpoint detected (${bannerProd} ${bannerVer}). Verify patch levels before attributing CVEs.`,
          remediation:
            p === 8444
              ? 'Verify TLS cipher suites, SAN matching, and OpenSSL patch revisions.'
              : 'Enforce HTTPS, suppress verbose server banners, and verify framework patch revisions.',
          cve_candidates: matchOut.matches.slice(0, 2),
        };
      }
      if (p === 5432 || p === 8444) {
        return {
          port: p,
          protocol: 'tcp',
          state: 'filtered',
          reason: 'no-response',
          service: p === 5432 ? 'postgresql' : 'https-alt',
          product: '',
          version: '',
          extrainfo: '',
          risk_level: 'Informational',
          security_concern: `Port ${p} state is filtered by Docker lab firewall rules.`,
          remediation: 'Maintain firewall isolation for internal services.',
          cve_candidates: [],
        };
      }
      return {
        port: p,
        protocol: 'tcp',
        state: 'closed',
        reason: 'conn-refused',
        service: p === 22 ? 'ssh' : p === 80 ? 'http' : p === 443 ? 'https' : 'http-alt',
        product: '',
        version: '',
        extrainfo: '',
        risk_level: 'Informational',
        security_concern: `Port ${p} is closed (RST received); no listening service exposed.`,
        remediation: 'No action required.',
        cve_candidates: [],
      };
    });

    const openCnt = portResults.filter((r) => r.state === 'open').length;
    const closedCnt = portResults.filter((r) => r.state === 'closed').length;
    const filteredCnt = portResults.filter((r) => r.state === 'filtered').length;
    const versionsCnt = portResults.filter((r) => r.state === 'open' && (r.product || r.version)).length;
    const cveCount = portResults.reduce((acc, r) => acc + (r.cve_candidates?.length || 0), 0);

    const run: NmapReconResult = {
      id: nmapStore.reduce((m, r) => Math.max(m, r.id), 0) + 1,
      target: normalizedUrl,
      resolved_ip:
        host === 'localhost' || host === '127.0.0.1'
          ? '127.0.0.1 (Simulated Loopback)'
          : '172.18.0.12 (Simulated Lab Bridge)',
      authorization_confirmed: true,
      status: 'completed',
      nmap_version: '7.95 (Simulated Demo)',
      ports_scanned: ports,
      port_results: portResults,
      summary: {
        total_ports: portResults.length,
        open_count: openCnt,
        closed_count: closedCnt,
        filtered_count: filteredCnt,
        versions_identified: versionsCnt,
        cve_candidates_count: cveCount,
        cve_disclaimer: cveCount > 0 ? CVE_BANNER_DISCLAIMER : undefined,
      },
      duration_ms: 340 + ports.length * 14,
      error_message: null,
      created_at: new Date().toISOString(),
    };

    nmapStore = [run, ...nmapStore];
    return run;
  },

  listNmapHistory: async (): Promise<NmapReconResult[]> => nmapStore,

  discoverSubdomains: async (rawDomain: string): Promise<SubdomainDiscoveryResult> => {
    await delay(380);
    const rootDomain = validatePassivePublicDomain(rawDomain);
    const nowIso = new Date().toISOString();
    const newId = subdomainStore.reduce((m, s) => Math.max(m, s.id), 0) + 1;

    if (rootDomain === 'google.com') {
      const cloned = { ...structuredClone(INITIAL_SUBDOMAIN_RUNS[0]), id: newId, created_at: nowIso };
      subdomainStore = [cloned, ...subdomainStore];
      return cloned;
    }

    const entries = [
      {
        subdomain: rootDomain,
        status: 'verified_current',
        is_wildcard: false,
        dns_a: ['198.51.100.10'],
        dns_aaaa: [],
        dns_cname: [],
        issuers: ["Let's Encrypt E5 (Simulated)"],
        first_seen: '2026-01-10',
        last_seen: '2026-12-12',
        cert_count: 6,
      },
      {
        subdomain: `www.${rootDomain}`,
        status: 'verified_current',
        is_wildcard: false,
        dns_a: ['198.51.100.11'],
        dns_aaaa: [],
        dns_cname: [rootDomain],
        issuers: ["Let's Encrypt E5 (Simulated)"],
        first_seen: '2026-01-10',
        last_seen: '2026-12-12',
        cert_count: 4,
      },
      {
        subdomain: `api.${rootDomain}`,
        status: 'verified_current',
        is_wildcard: false,
        dns_a: ['198.51.100.24'],
        dns_aaaa: [],
        dns_cname: [],
        issuers: ['DigiCert TLS ECC (Simulated)'],
        first_seen: '2026-03-01',
        last_seen: '2026-12-11',
        cert_count: 3,
      },
      {
        subdomain: `staging-legacy.${rootDomain}`,
        status: 'historical_or_unresolved',
        is_wildcard: false,
        dns_a: [],
        dns_aaaa: [],
        dns_cname: [],
        issuers: ['DigiCert Inc (Simulated)'],
        first_seen: '2022-04-01',
        last_seen: '2022-07-01',
        cert_count: 1,
      },
      {
        subdomain: `*.${rootDomain}`,
        status: 'historical_or_unresolved',
        is_wildcard: true,
        dns_a: [],
        dns_aaaa: [],
        dns_cname: [],
        issuers: ["Let's Encrypt E5 (Simulated)"],
        first_seen: '2025-11-15',
        last_seen: '2026-12-01',
        cert_count: 2,
      },
    ];

    const result: SubdomainDiscoveryResult = {
      id: newId,
      root_domain: rootDomain,
      provenance: 'simulated_demo',
      disclaimer: `Simulated Portfolio Demo — Passive Subdomain Discovery: Modeled after crt.sh & DoH for ${rootDomain}. Zero live network probes were sent.`,
      total_ct_entries: 16,
      unique_subdomains: entries.length,
      verified_count: 3,
      historical_count: 2,
      subdomains: entries,
      domain_tree: {
        name: rootDomain,
        full_domain: rootDomain,
        status: 'verified_current',
        dns_summary: '198.51.100.10',
        children: entries.slice(1).map((e) => ({
          name: e.subdomain,
          full_domain: e.subdomain,
          status: e.status,
          dns_summary: e.dns_a[0] || '',
          children: [],
        })),
      },
      created_at: nowIso,
    };

    subdomainStore = [result, ...subdomainStore];
    return result;
  },

  listSubdomainHistory: async (): Promise<SubdomainDiscoveryResult[]> => subdomainStore,

  runAdAudit: async (payload: AdAuditRequest): Promise<AdAuditResult> => {
    await delay(350);
    if (!payload.authorization_confirmed) {
      throw new Error('Explicit authorization confirmation is required before auditing a directory.');
    }
    const cleanHost = (payload.host || '').trim().toLowerCase();
    const allowedAdHosts = new Set(['ad-lab-dc', 'localhost', '127.0.0.1']);
    if (!allowedAdHosts.has(cleanHost)) {
      throw new Error(
        `Hostname '${cleanHost}' is not in ALLOWED_LAB_HOSTS. VulnScope restricts directory audits strictly to isolated laboratory hosts.`
      );
    }
    if (payload.port < 1 || payload.port > 65535) {
      throw new Error('Directory port must be between 1 and 65535.');
    }

    const base = structuredClone(INITIAL_AD_AUDITS[0]);
    const newId = adAuditsStore.reduce((m, a) => Math.max(m, a.id), 0) + 1;
    const run: AdAuditResult = {
      ...base,
      id: newId,
      target_host: cleanHost,
      target_port: payload.port,
      base_dn: payload.base_dn.trim() || 'dc=vulnscope,dc=lab',
      provenance: payload.use_demo_fixture ? 'ldif_fixture' : 'ldap_live',
      duration_ms: 41,
      created_at: new Date().toISOString(),
    };
    adAuditsStore = [run, ...adAuditsStore];
    return run;
  },

  listAdAudits: async (): Promise<AdAuditResult[]> => adAuditsStore,

  downloadAdExport: (auditId: number, format: 'json' | 'csv' | 'pdf') => {
    const run = adAuditsStore.find((a) => a.id === auditId) || adAuditsStore[0];
    if (!run) return;

    if (format === 'pdf') {
      const link = document.createElement('a');
      link.href = 'samples/vulnscope-sample-report.pdf';
      link.download = `ad-audit-${run.id}-sample.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      return;
    }

    if (format === 'csv') {
      const header = ['asset_type', 'name', 'dn', 'status_or_tier', 'details'].map(csvEscape).join(',');
      const userRows = run.users.map((u) =>
        [
          'User',
          csvSafe(u.sam_account_name),
          csvSafe(u.dn),
          u.enabled ? 'Enabled' : 'Disabled',
          csvSafe(`priv=${u.is_privileged}, svc=${u.is_service_account}, flags=${u.uac_flags.join('|')}`),
        ]
          .map(csvEscape)
          .join(',')
      );
      const compRows = run.computers.map((c) =>
        [
          c.is_domain_controller ? 'DomainController' : 'Computer',
          csvSafe(c.sam_account_name),
          csvSafe(c.dn),
          csvSafe(c.operating_system),
          csvSafe(`dns=${c.dns_hostname}, delegation=${c.unconstrained_delegation}`),
        ]
          .map(csvEscape)
          .join(',')
      );
      const findingRows = run.findings.map((f) =>
        [
          'Finding',
          csvSafe(f.title),
          csvSafe(f.finding_uid),
          csvSafe(f.severity),
          csvSafe(f.remediation),
        ]
          .map(csvEscape)
          .join(',')
      );
      const csvText = [header, ...userRows, ...compRows, ...findingRows].join('\n');
      const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `ad-inventory-${run.id}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      return;
    }

    const jsonText = JSON.stringify(
      {
        demo_mode: 'Interactive Portfolio Demo — Simulated Active Directory Audit Data',
        audit_id: run.id,
        target: `ldap://${run.target_host}:${run.target_port}/${run.base_dn}`,
        password_policy: run.password_policy,
        domain_controllers: run.domain_controllers,
        users: run.users,
        computers: run.computers,
        groups: run.groups,
        organizational_units: run.organizational_units,
        gpos: run.gpos,
        trusts: run.trusts,
        findings: run.findings,
      },
      null,
      2
    );
    const blob = new Blob([jsonText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ad-audit-${run.id}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // ---- v3.0 Endpoint Security, Device Compliance & Simulated EDR (Client-Side) ----
  getEndpointOverview: (): Promise<EndpointOverviewData> =>
    Promise.resolve(browserEndpointSim.getOverview()),

  listEndpoints: (params: Record<string, string | number | undefined>): Promise<EndpointListResponse> =>
    Promise.resolve(browserEndpointSim.listEndpoints(params)),

  getEndpointProfile: (endpointId: string): Promise<EndpointDevice> =>
    Promise.resolve(browserEndpointSim.getEndpointProfile(endpointId)),

  getEndpointExportCsvUrl: (_params?: Record<string, string | undefined>): string => {
    void _params;
    return `data:text/csv;charset=utf-8,${encodeURIComponent(browserEndpointSim.buildEndpointsCsv())}`;
  },

  getEndpointCompliance: (params: Record<string, string | number | undefined>): Promise<EndpointComplianceDashboard> =>
    Promise.resolve(browserEndpointSim.getComplianceDashboard(params)),

  getEndpointPolicies: (): Promise<PolicyManagerState> =>
    Promise.resolve(browserEndpointSim.getPolicies()),

  updateEndpointPolicies: (payload: PolicyConfigUpdatePayload): Promise<PolicyManagerState> =>
    Promise.resolve(browserEndpointSim.updatePolicies(payload)),

  applyEndpointPolicyProfile: (profileId: string): Promise<PolicyManagerState> =>
    Promise.resolve(browserEndpointSim.applyProfile(profileId)),

  getRemediationStatus: (): Promise<RemediationComparison> =>
    Promise.resolve(browserEndpointSim.getRemediationComparison()),

  simulateRemediation: (payload: RemediationSimulatePayload): Promise<RemediationComparison> =>
    Promise.resolve(browserEndpointSim.simulateRemediation(payload)),

  undoRemediation: (): Promise<RemediationComparison> =>
    Promise.resolve(browserEndpointSim.undoRemediation()),

  resetRemediationBaseline: (): Promise<RemediationComparison> =>
    Promise.resolve(browserEndpointSim.resetRemediationBaseline()),

  getEdrOverview: (params: Record<string, string | number | undefined>): Promise<EdrDashboardData> =>
    Promise.resolve(browserEndpointSim.getEdrOverview(params)),

  updateEdrCorrelation: (payload: { time_window_minutes?: number; deduplicate_alerts?: boolean }): Promise<EdrDashboardData> =>
    Promise.resolve(browserEndpointSim.updateCorrelation(payload)),

  getEdrIncident: (incidentId: string): Promise<EdrIncident> => {
    const ov = browserEndpointSim.getEdrOverview({});
    const match = Object.values(ov.kanban_board).flat().find((i) => i.incident_id === incidentId);
    if (!match) return Promise.reject(new Error(`Simulated incident '${incidentId}' not found.`));
    return Promise.resolve(match);
  },

  performEdrAction: (incidentId: string, payload: { action: string; analyst?: string; note?: string }): Promise<EdrIncident> =>
    Promise.resolve(browserEndpointSim.performAction(incidentId, payload)),

  transitionEdrIncident: (incidentId: string, payload: { status: string; note?: string; actor?: string }): Promise<EdrIncident> =>
    Promise.resolve(browserEndpointSim.transitionIncident(incidentId, payload.status)),

  getEdrIncidentPdfUrl: (incidentId: string): string =>
    `data:text/plain;charset=utf-8,${encodeURIComponent(`VulnScope Portfolio Demo — Simulated EDR Incident Report (${incidentId})\nAll data is synthetic client-side simulation.`)}`,

  listEdrEvents: (params: Record<string, string | number | undefined>): Promise<EdrEventListResponse> =>
    Promise.resolve(browserEndpointSim.listEdrEvents(params)),

  getEdrEventsCsvUrl: (_params?: Record<string, string | undefined>): string => {
    void _params;
    return `data:text/csv;charset=utf-8,${encodeURIComponent(browserEndpointSim.buildEndpointsCsv())}`;
  },

  stepEdrDemo: (scenarioId: string): Promise<{
    scenario_id: string;
    title: string;
    current_step: number;
    total_steps: number;
    completed: boolean;
    injected_event: EdrRawEvent | null;
    overview: EdrDashboardData;
  }> => Promise.resolve(browserEndpointSim.stepDemo(scenarioId)),

  resetEdrDemo: (): Promise<EdrDashboardData> => {
    browserEndpointSim.resetAll();
    return Promise.resolve(browserEndpointSim.getEdrOverview({}));
  },

  resetEdrAll: (): Promise<EdrDashboardData> => {
    browserEndpointSim.resetAll();
    return Promise.resolve(browserEndpointSim.getEdrOverview({}));
  },
};
