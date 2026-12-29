/**
 * Browser-Native Synthetic Endpoint Security, Policy, Remediation & EDR Simulator.
 *
 * Ensures full feature parity on static deployments (such as Render's `public-demo`)
 * with zero backend server, zero network probes, and zero OS interaction.
 */

import type {
  EdrDashboardData,
  EdrEventListResponse,
  EdrIncident,
  EdrRawEvent,
  EndpointChecklistItem,
  EndpointComplianceDashboard,
  EndpointDevice,
  EndpointListResponse,
  EndpointOsControl,
  EndpointOverviewData,
  EndpointPolicyEvaluation,
  ExplainableRiskFactorBreakdown,
  PolicyConfigUpdatePayload,
  PolicyManagerState,
  PolicyProfile,
  RemediationComparison,
  RemediationModifiedDevice,
  RemediationSimulatePayload,
} from '../types/index.ts';

export const SIMULATED_LABEL = 'Simulated Enterprise Environment';
export const EXPERIMENTAL_MODEL_NOTICE =
  'Experimental Weighted Risk Model: Factor weights default to a configurable heuristic ' +
  'baseline (Patches 25%, Antivirus 20%, Firewall 15%, Disk Encryption 15%, Privileges 10%, ' +
  'Inactive Check-In 5%, Screen Lock 5%, Removable Media 5%) normalized to 0-100 across ' +
  'applicable policy controls. Unknown telemetry incurs an explicit uncertainty penalty ' +
  '(default 50% of factor weight), while Not Applicable or policy-waived controls are excluded ' +
  'from the denominator.';

export const EDR_DISCLAIMER =
  'Educational Simulation Only: Synthetic EDR alerts, correlation incidents, virtual host ' +
  'isolation, and quarantine actions run inside VulnScope’s isolated browser simulator.';

const DEPARTMENTS = [
  'Engineering',
  'Finance',
  'Human Resources',
  'Marketing',
  'IT Operations',
  'Executive Management',
];

const DEPT_PREFIX: Record<string, string> = {
  Engineering: 'eng',
  Finance: 'fin',
  'Human Resources': 'hr',
  Marketing: 'mkt',
  'IT Operations': 'ops',
  'Executive Management': 'exec',
};

const FIRST_NAMES = ['Alex', 'Jordan', 'Priya', 'Marcus', 'Elena', 'Samir', 'Claire', 'Devon', 'Nadia', 'Liam', 'Hannah', 'Tariq'];
const LAST_NAMES = ['Mercer', 'Nair', 'Vance', 'Okafor', 'Lindholm', 'Patel', 'Reyes', 'Kowalski', 'Tanaka', 'Bhat'];

const DEFAULT_WEIGHTS: Record<string, number> = {
  missing_patches: 25,
  disabled_antivirus: 20,
  disabled_firewall: 15,
  missing_disk_encryption: 15,
  excessive_privileges: 10,
  inactive_checkin: 5,
  screen_lock_violation: 5,
  removable_media_violation: 5,
};

export const POLICY_PROFILES: PolicyProfile[] = [
  {
    profile_id: 'standard_enterprise',
    profile_name: 'Standard Enterprise',
    description: 'Balanced corporate baseline requiring all 8 defense-in-depth controls with experimental 25/20/15/15/10/5/5/5 weights.',
    inactive_threshold_days: 14,
    compliance_pass_threshold: 85,
    treat_unknown_as_risk: true,
    unknown_penalty_ratio: 0.5,
    controls: {
      antivirus_protection: true,
      firewall_status: true,
      disk_encryption: true,
      os_updates: true,
      screen_lock: true,
      admin_privileges: true,
      removable_media: true,
      auto_updates: true,
    },
    weights: { ...DEFAULT_WEIGHTS },
  },
  {
    profile_id: 'high_security',
    profile_name: 'High-Security Enterprise',
    description: 'Zero-trust regulated baseline (95% compliance bar, 7-day stale SLA) elevating encryption and IAM privilege weights.',
    inactive_threshold_days: 7,
    compliance_pass_threshold: 95,
    treat_unknown_as_risk: true,
    unknown_penalty_ratio: 0.65,
    controls: {
      antivirus_protection: true,
      firewall_status: true,
      disk_encryption: true,
      os_updates: true,
      screen_lock: true,
      admin_privileges: true,
      removable_media: true,
      auto_updates: true,
    },
    weights: {
      missing_patches: 25,
      disabled_antivirus: 20,
      disabled_firewall: 10,
      missing_disk_encryption: 20,
      excessive_privileges: 15,
      inactive_checkin: 4,
      screen_lock_violation: 3,
      removable_media_violation: 3,
    },
  },
  {
    profile_id: 'remote_workforce',
    profile_name: 'Remote Workforce',
    description: 'Distributed off-LAN profile emphasizing full-disk encryption (25%) and host firewall (20%).',
    inactive_threshold_days: 14,
    compliance_pass_threshold: 85,
    treat_unknown_as_risk: true,
    unknown_penalty_ratio: 0.5,
    controls: {
      antivirus_protection: true,
      firewall_status: true,
      disk_encryption: true,
      os_updates: true,
      screen_lock: true,
      admin_privileges: true,
      removable_media: true,
      auto_updates: true,
    },
    weights: {
      missing_patches: 20,
      disabled_antivirus: 15,
      disabled_firewall: 20,
      missing_disk_encryption: 25,
      excessive_privileges: 5,
      inactive_checkin: 5,
      screen_lock_violation: 8,
      removable_media_violation: 2,
    },
  },
  {
    profile_id: 'byod',
    profile_name: 'BYOD',
    description: 'Bring-Your-Own-Device baseline enforcing core patching/AV/encryption/firewall while waiving corporate USB & auto-update lock-in.',
    inactive_threshold_days: 21,
    compliance_pass_threshold: 75,
    treat_unknown_as_risk: true,
    unknown_penalty_ratio: 0.5,
    controls: {
      antivirus_protection: true,
      firewall_status: true,
      disk_encryption: true,
      os_updates: true,
      screen_lock: true,
      admin_privileges: true,
      removable_media: false,
      auto_updates: false,
    },
    weights: {
      missing_patches: 30,
      disabled_antivirus: 25,
      disabled_firewall: 15,
      missing_disk_encryption: 20,
      excessive_privileges: 5,
      inactive_checkin: 5,
      screen_lock_violation: 0,
      removable_media_violation: 0,
    },
  },
];

const CONTROL_CATALOG = [
  { key: 'antivirus_protection', label: 'Antivirus Protection', field: 'antivirus_status', description: 'Require active real-time AV / EDR signatures.' },
  { key: 'firewall_status', label: 'Firewall Status', field: 'firewall_status', description: 'Require host firewall enabled across devices.' },
  { key: 'disk_encryption', label: 'Disk Encryption', field: 'disk_encryption_status', description: 'Require BitLocker, FileVault, or LUKS encryption.' },
  { key: 'os_updates', label: 'Operating System Updates', field: 'patch_status', description: 'Require critical security patches within SLA.' },
  { key: 'screen_lock', label: 'Screen Lock', field: 'screen_lock_status', description: 'Require automated idle session screen lock.' },
  { key: 'admin_privileges', label: 'Administrative Privileges', field: 'admin_privilege', description: 'Enforce Standard User / least-privilege elevation.' },
  { key: 'removable_media', label: 'Removable Media Restrictions', field: 'removable_media_policy', description: 'Restrict unmanaged USB storage devices.' },
  { key: 'auto_updates', label: 'Automatic Security Updates', field: 'auto_update_status', description: 'Require automated security update servicing.' },
];

const WEIGHT_CATALOG: Array<{ key: string; label: string; policyKey: string; default_weight: number; description: string }> = [
  { key: 'missing_patches', label: 'Missing Security Patches', policyKey: 'os_updates', default_weight: 25, description: 'OS patch currency vs SLA.' },
  { key: 'disabled_antivirus', label: 'Disabled Antivirus / EDR', policyKey: 'antivirus_protection', default_weight: 20, description: 'Real-time malware engine state.' },
  { key: 'disabled_firewall', label: 'Disabled Host Firewall', policyKey: 'firewall_status', default_weight: 15, description: 'Host packet filtering enforcement.' },
  { key: 'missing_disk_encryption', label: 'Missing Disk Encryption', policyKey: 'disk_encryption', default_weight: 15, description: 'BitLocker / FileVault / LUKS protection.' },
  { key: 'excessive_privileges', label: 'Excessive Administrative Privileges', policyKey: 'admin_privileges', default_weight: 10, description: 'Persistent Local/Root Admin rights.' },
  { key: 'inactive_checkin', label: 'Inactive Device Check-In', policyKey: 'inactive_checkin', default_weight: 5, description: 'Stale telemetry check-in window.' },
  { key: 'screen_lock_violation', label: 'Screen Lock Violations', policyKey: 'screen_lock', default_weight: 5, description: 'Idle screen locking enforcement.' },
  { key: 'removable_media_violation', label: 'Removable Media Violations', policyKey: 'removable_media', default_weight: 5, description: 'Unapproved USB mass storage.' },
];

const ALERT_CATEGORIES = [
  'Malware detection',
  'Suspicious user activity',
  'Unauthorized software installation',
  'Unusual authentication activity',
  'Disabled security controls',
  'Unapproved USB device connection',
  'Suspicious file modification',
  'Data protection policy violations',
];

const CORR_GROUPS: Record<string, string> = {
  'Malware detection': 'execution_tamper',
  'Suspicious file modification': 'execution_tamper',
  'Unauthorized software installation': 'execution_tamper',
  'Unusual authentication activity': 'identity_evasion',
  'Suspicious user activity': 'identity_evasion',
  'Disabled security controls': 'identity_evasion',
  'Unapproved USB device connection': 'exfiltration_media',
  'Data protection policy violations': 'exfiltration_media',
};

const ANALYSTS = ['S. Mercer (Tier-2 SOC)', 'A. Nair (IR Lead)', 'D. Kowalski (EDR Specialist)', 'R. Alvarez (Threat Hunter)'];
const STATUSES = ['New', 'Investigating', 'Contained', 'Remediated', 'Closed'] as const;
const VALID_TRANSITIONS: Record<string, string[]> = {
  New: ['Investigating', 'Closed'],
  Investigating: ['Contained', 'Remediated', 'Closed', 'New'],
  Contained: ['Remediated', 'Investigating', 'Closed'],
  Remediated: ['Closed', 'Contained', 'Investigating'],
  Closed: ['Investigating'],
};

const DEMO_SCENARIOS = [
  {
    scenario_id: 'ransomware_chain',
    title: 'Scenario 1: Ransomware Precursor & Rapid File Encryption Chain',
    description: 'Trojan dropper -> Defender tamper attempt -> Encoded PowerShell -> Rapid file rename heuristic.',
    endpoint_id: 'EP-0014',
    steps: [
      { category: 'Malware detection', severity: 'High', title: '[SIM DEMO] Invoice Dropper Binary Executed', detail: 'Simulated macro attachment spawned payload.', artifact: 'C:\\Users\\Temp\\q4_remittance_sim.exe', sig: 'demo_ransom_dropper', latency: 3 },
      { category: 'Disabled security controls', severity: 'Critical', title: '[SIM DEMO] Antivirus Real-Time Shield Tamper Attempt', detail: 'Simulated script attempted Defender exclusion change.', artifact: 'WinDefend Policy Tamper (Sim)', sig: 'demo_ransom_tamper', latency: 2 },
      { category: 'Suspicious user activity', severity: 'High', title: '[SIM DEMO] Encoded PowerShell Script Blocked', detail: 'Obfuscated command flags detected by EDR.', artifact: 'powershell.exe -enc [SIMULATED]', sig: 'demo_ransom_ps', latency: 2 },
      { category: 'Suspicious file modification', severity: 'Critical', title: '[SIM DEMO] Rapid Document Rename Burst Detected', detail: '18 simulated documents renamed to .simlocked.', artifact: 'C:\\Users\\Finance\\*.simlocked', sig: 'demo_ransom_rename', latency: 1 },
    ],
  },
  {
    scenario_id: 'usb_exfiltration',
    title: 'Scenario 2: Unauthorized USB Exfiltration Attempt',
    description: 'Unapproved USB mount -> Unverified compression tool -> Endpoint DLP bulk export block.',
    endpoint_id: 'EP-0004',
    steps: [
      { category: 'Unapproved USB device connection', severity: 'Medium', title: '[SIM DEMO] Unencrypted External USB Mounted', detail: 'Flash storage attached despite USB restriction.', artifact: '/Volumes/NO_NAME_SIM', sig: 'demo_usb_mount', latency: 4 },
      { category: 'Unauthorized software installation', severity: 'Medium', title: '[SIM DEMO] Unsigned Archive Utility Launched', detail: 'Unverified compression utility staged archive.', artifact: '/tmp/zip_batch_sim', sig: 'demo_usb_zip', latency: 5 },
      { category: 'Data protection policy violations', severity: 'Critical', title: '[SIM DEMO] Endpoint DLP Blocked Bulk Export', detail: '350 MB synthetic customer directory copy halted.', artifact: '/Volumes/NO_NAME_SIM/Export_Sim.tar', sig: 'demo_usb_dlp', latency: 2 },
    ],
  },
];

function createRng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function controlState(val: string | null | undefined): 'pass' | 'fail' | 'unknown' | 'not_applicable' {
  if (!val || !val.trim()) return 'unknown';
  if (val === 'Not Applicable') return 'not_applicable';
  if (val === 'Unknown') return 'unknown';
  if (['Protected', 'Active', 'Enabled', 'Enforced', 'Encrypted', 'Up to Date', 'Restricted'].includes(val)) return 'pass';
  return 'fail';
}

function adminState(val: string | null | undefined): 'pass' | 'fail' | 'unknown' | 'not_applicable' {
  if (!val || !val.trim() || val === 'Unknown') return 'unknown';
  if (val === 'Not Applicable') return 'not_applicable';
  return val === 'Standard User' || val === 'Least-Privilege Admin' ? 'pass' : 'fail';
}

function csvSafe(val: unknown): string {
  const s = String(val ?? '');
  const escaped = s.replace(/"/g, '""');
  if (/^[=+\-@\t\r]/.test(s)) return `"'${escaped}"`;
  return `"${escaped}"`;
}

interface RawEndpoint {
  endpoint_id: string;
  hostname: string;
  operating_system: string;
  os_version: string;
  device_category: string;
  assigned_employee: string;
  department: string;
  online_status: string;
  last_checkin: string;
  antivirus_status: string;
  firewall_status: string;
  disk_encryption_status: string;
  patch_status: string;
  screen_lock_status: string;
  auto_update_status: string;
  removable_media_policy: string;
  gatekeeper_status: string;
  admin_privilege: string;
}

const BASE_NOW_MS = Date.UTC(2026, 11, 28, 12, 0, 0);

function generateBaselineEndpoints(): RawEndpoint[] {
  const rng = createRng(20260301);
  const kinds: string[] = [
    ...Array(69).fill('Windows'),
    ...Array(42).fill('macOS'),
    ...Array(21).fill('Linux'),
    ...Array(18).fill('Server'),
  ];
  for (let i = kinds.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [kinds[i], kinds[j]] = [kinds[j], kinds[i]];
  }

  return kinds.map((kind, idx) => {
    const num = idx + 1;
    const epId = `EP-${String(num).padStart(4, '0')}`;
    let dept = DEPARTMENTS[idx % DEPARTMENTS.length];
    let os = kind;
    let cat = 'Laptop';
    let osVer = 'Windows 11 Enterprise 24H2';
    let hostname = '';
    let assignee = '';

    if (kind === 'Server') {
      dept = rng() < 0.72 ? 'IT Operations' : 'Engineering';
      cat = 'Server';
      const srvPick = rng();
      os = srvPick < 0.34 ? 'Windows' : 'Linux';
      osVer = os === 'Windows' ? 'Windows Server 2022 Datacenter' : 'Ubuntu Server 24.04 LTS';
      hostname = `${DEPT_PREFIX[dept]}-srv-${String(num).padStart(3, '0')}.corp.sim`;
      assignee = `${dept} Infrastructure (Simulated)`;
    } else {
      cat = kind === 'Linux' ? 'Workstation' : (rng() < 0.5 ? 'Laptop' : 'Desktop');
      osVer =
        kind === 'Windows'
          ? 'Windows 11 Enterprise 24H2'
          : kind === 'macOS'
          ? 'macOS Sequoia 15.2'
          : 'Ubuntu 24.04 LTS';
      const slug = kind === 'Windows' ? 'win' : kind === 'macOS' ? 'mac' : 'lnx';
      hostname = `${DEPT_PREFIX[dept]}-${slug}-${String(num).padStart(3, '0')}.corp.sim`;
      assignee = `${FIRST_NAMES[(idx * 3 + Math.floor(rng() * 5)) % FIRST_NAMES.length]} ${LAST_NAMES[(idx * 5 + Math.floor(rng() * 5)) % LAST_NAMES.length]}`;
    }

    const online = rng() > 0.14;
    const staleDays = !online && rng() < 0.55 ? 15 + Math.floor(rng() * 25) : Math.floor(rng() * 5);
    const checkin = new Date(BASE_NOW_MS - staleDays * 86400_000 - Math.floor(rng() * 3600_000)).toISOString();
    const roll = rng();

    let av = 'Protected';
    let fw = 'Enabled';
    let enc = 'Encrypted';
    let patch = 'Up to Date';
    let autoUpd = 'Enabled';
    let lock = kind === 'Server' ? 'Not Applicable' : 'Enforced';
    let usb = kind === 'Server' ? 'Not Applicable' : 'Restricted';
    let gk = os === 'macOS' ? 'Enforced' : 'Not Applicable';
    let admin = kind === 'Server' ? 'Least-Privilege Admin' : 'Standard User';

    if (roll >= 0.64 && roll < 0.85) {
      fw = rng() < 0.78 ? 'Enabled' : 'Disabled';
      enc = rng() < 0.75 ? 'Encrypted' : 'Disabled';
      patch = rng() < 0.55 ? 'Outdated' : 'Up to Date';
      autoUpd = rng() < 0.7 ? 'Enabled' : 'Disabled';
      lock = kind === 'Server' ? 'Not Applicable' : rng() < 0.8 ? 'Enforced' : 'Disabled';
      usb = kind === 'Server' ? 'Not Applicable' : rng() < 0.65 ? 'Restricted' : 'Unrestricted';
      admin = kind !== 'Server' && rng() < 0.45 ? 'Local Admin Enabled' : 'Standard User';
    } else if (roll >= 0.85 && roll < 0.95) {
      av = rng() < 0.55 ? 'Disabled' : 'Outdated';
      fw = rng() < 0.6 ? 'Disabled' : 'Enabled';
      enc = 'Disabled';
      patch = 'Outdated';
      autoUpd = 'Disabled';
      lock = kind === 'Server' ? 'Not Applicable' : 'Disabled';
      usb = kind === 'Server' ? 'Not Applicable' : 'Unrestricted';
      gk = os === 'macOS' ? 'Disabled' : 'Not Applicable';
      admin = kind === 'Server' ? 'Root / Domain Admin' : 'Local Admin Enabled';
    } else if (roll >= 0.95) {
      av = rng() < 0.5 ? 'Unknown' : 'Protected';
      fw = 'Unknown';
      enc = rng() < 0.6 ? 'Unknown' : 'Encrypted';
      patch = 'Unknown';
      autoUpd = 'Unknown';
      lock = kind === 'Server' ? 'Not Applicable' : 'Unknown';
      gk = os === 'macOS' ? 'Unknown' : 'Not Applicable';
    }

    return {
      endpoint_id: epId,
      hostname,
      operating_system: os,
      os_version: osVer,
      device_category: cat,
      assigned_employee: assignee,
      department: dept,
      online_status: online ? 'Online' : 'Offline',
      last_checkin: checkin,
      antivirus_status: av,
      firewall_status: fw,
      disk_encryption_status: enc,
      patch_status: patch,
      screen_lock_status: lock,
      auto_update_status: autoUpd,
      removable_media_policy: usb,
      gatekeeper_status: gk,
      admin_privilege: admin,
    };
  });
}

function evaluateEndpoint(raw: RawEndpoint, policy: PolicyProfile): EndpointDevice {
  const daysInactive = Math.max(0, Math.floor((BASE_NOW_MS - Date.parse(raw.last_checkin)) / 86400_000));
  const isInactive = daysInactive >= policy.inactive_threshold_days;

  const osControls: EndpointOsControl[] =
    raw.operating_system === 'Windows'
      ? [
          { name: 'Microsoft Defender', status: raw.antivirus_status, state: controlState(raw.antivirus_status), detail: 'Real-time endpoint anti-malware' },
          { name: 'BitLocker', status: raw.disk_encryption_status, state: controlState(raw.disk_encryption_status), detail: 'OS volume encryption' },
          { name: 'Windows Firewall', status: raw.firewall_status, state: controlState(raw.firewall_status), detail: 'Host packet filtering' },
          { name: 'Automatic Updates', status: raw.auto_update_status, state: controlState(raw.auto_update_status), detail: 'Windows quality & security updates' },
        ]
      : raw.operating_system === 'macOS'
      ? [
          { name: 'FileVault', status: raw.disk_encryption_status, state: controlState(raw.disk_encryption_status), detail: 'APFS full-disk encryption' },
          { name: 'Application Firewall', status: raw.firewall_status, state: controlState(raw.firewall_status), detail: 'Inbound app socket filter' },
          { name: 'Gatekeeper', status: raw.gatekeeper_status, state: controlState(raw.gatekeeper_status), detail: 'Signed binary enforcement' },
          { name: 'Automatic Updates', status: raw.auto_update_status, state: controlState(raw.auto_update_status), detail: 'macOS security updates' },
        ]
      : [
          { name: 'Disk Encryption (LUKS)', status: raw.disk_encryption_status, state: controlState(raw.disk_encryption_status), detail: 'dm-crypt/LUKS encryption' },
          { name: 'Host Firewall (ufw/nftables)', status: raw.firewall_status, state: controlState(raw.firewall_status), detail: 'Host ingress/egress firewall' },
          { name: 'Security Updates', status: raw.patch_status, state: controlState(raw.patch_status), detail: 'Distribution security patches' },
          { name: 'Administrative Access Policy', status: adminState(raw.admin_privilege) === 'pass' ? 'Least-Privilege' : 'Elevated Admin Active', state: adminState(raw.admin_privilege), detail: 'Sudo privilege separation' },
        ];

  const checklist: EndpointChecklistItem[] = [
    { control: 'Antivirus / EDR', status: raw.antivirus_status, state: controlState(raw.antivirus_status), description: 'Signature & behavioral protection' },
    { control: 'Host Firewall', status: raw.firewall_status, state: controlState(raw.firewall_status), description: 'Network perimeter filtering' },
    { control: 'Disk Encryption', status: raw.disk_encryption_status, state: controlState(raw.disk_encryption_status), description: 'Data-at-rest encryption' },
    { control: 'Patch Currency', status: raw.patch_status, state: controlState(raw.patch_status), description: 'OS patch SLA' },
    { control: 'Screen Lock Policy', status: raw.screen_lock_status, state: controlState(raw.screen_lock_status), description: 'Idle session locking' },
    { control: 'Automatic Updates', status: raw.auto_update_status, state: controlState(raw.auto_update_status), description: 'Automated security servicing' },
    { control: 'Removable Media Policy', status: raw.removable_media_policy, state: controlState(raw.removable_media_policy), description: 'USB storage restriction' },
  ];

  const policyEvals: EndpointPolicyEvaluation[] = CONTROL_CATALOG.map((cfg) => {
    const enforced = Boolean(policy.controls[cfg.key]);
    const obs = String((raw as unknown as Record<string, string>)[cfg.field] || 'Unknown');
    const baseState = cfg.key === 'admin_privileges' ? adminState(obs) : controlState(obs);
    const st = baseState === 'not_applicable' ? 'not_applicable' : !enforced ? 'waived' : baseState;
    return { control_key: cfg.key, label: cfg.label, enforced, observed_status: obs, state: st, underlying_state: baseState, description: cfg.description };
  });

  const applicablePol = policyEvals.filter((p) => p.state !== 'not_applicable' && p.state !== 'waived');
  const passedPol = applicablePol.filter((p) => p.state === 'pass').length;
  const unknownPol = applicablePol.filter((p) => p.state === 'unknown').length;
  const compPct = applicablePol.length > 0 ? Math.round((passedPol / applicablePol.length) * 1000) / 10 : 100;
  const violations = applicablePol.filter((p) => p.state === 'fail' || p.state === 'unknown').length;

  const rawWeightSum = Object.values(policy.weights).reduce((a, b) => a + Math.max(0, b), 0);
  const obsStates: Record<string, { state: string; evidence: string }> = {
    missing_patches: { state: controlState(raw.patch_status), evidence: `Patch status: ${raw.patch_status}` },
    disabled_antivirus: { state: controlState(raw.antivirus_status), evidence: `Antivirus status: ${raw.antivirus_status}` },
    disabled_firewall: { state: controlState(raw.firewall_status), evidence: `Firewall status: ${raw.firewall_status}` },
    missing_disk_encryption: { state: controlState(raw.disk_encryption_status), evidence: `Disk encryption: ${raw.disk_encryption_status}` },
    excessive_privileges: { state: adminState(raw.admin_privilege), evidence: `Privilege: ${raw.admin_privilege}` },
    inactive_checkin: { state: isInactive ? 'fail' : 'pass', evidence: `Last check-in: ${daysInactive}d ago` },
    screen_lock_violation: { state: controlState(raw.screen_lock_status), evidence: `Screen lock: ${raw.screen_lock_status}` },
    removable_media_violation: { state: controlState(raw.removable_media_policy), evidence: `Removable media: ${raw.removable_media_policy}` },
  };

  let appWeightSum = 0;
  const staged = WEIGHT_CATALOG.map((wc) => {
    const normW = rawWeightSum > 0 ? ((policy.weights[wc.key] ?? wc.default_weight) / rawWeightSum) * 100 : 0;
    const obs = obsStates[wc.key];
    const enforced = wc.policyKey === 'inactive_checkin' ? true : Boolean(policy.controls[wc.policyKey]);
    let st: string = obs.state;
    let earned = 0;
    let included = false;
    if (obs.state === 'not_applicable') st = 'not_applicable';
    else if (!enforced) st = 'waived';
    else {
      included = normW > 0;
      if (obs.state === 'fail') earned = normW;
      else if (obs.state === 'unknown' && policy.treat_unknown_as_risk) earned = normW * policy.unknown_penalty_ratio;
    }
    if (included) appWeightSum += normW;
    return { wc, cfgW: Math.round(normW * 10) / 10, st, included, earned, evidence: obs.evidence };
  });

  let confirmedPts = 0;
  let unknownPts = 0;
  const factors: ExplainableRiskFactorBreakdown[] = staged.map((s) => {
    const contrib = appWeightSum > 0 && s.included ? Math.round((s.earned / appWeightSum) * 1000) / 10 : 0;
    const effW = appWeightSum > 0 && s.included ? Math.round((s.cfgW / appWeightSum) * 1000) / 10 : 0;
    if (s.st === 'fail') confirmedPts += contrib;
    else if (s.st === 'unknown') unknownPts += contrib;
    const severity = s.st === 'fail' ? (s.cfgW >= 20 ? 'Critical' : s.cfgW >= 12 ? 'High' : 'Medium') : s.st === 'unknown' ? 'Medium' : 'Minimal';
    return {
      factor_key: s.wc.key,
      label: s.wc.label,
      configured_weight_pct: s.cfgW,
      effective_weight_pct: effW,
      status: s.st,
      contribution_points: contrib,
      severity,
      evidence: s.evidence,
      description: s.wc.description,
    };
  });

  const riskScore = Math.min(100, Math.round((confirmedPts + unknownPts) * 10) / 10);
  const riskLevel = riskScore >= 70 ? 'Critical' : riskScore >= 45 ? 'High' : riskScore >= 22 ? 'Medium' : riskScore > 0 ? 'Low' : 'Minimal';
  const avSt = controlState(raw.antivirus_status);
  const fwSt = controlState(raw.firewall_status);
  const encSt = controlState(raw.disk_encryption_status);
  const coreFailures = [avSt, fwSt, encSt].filter((s) => s === 'fail').length;
  const protectionStatus = coreFailures >= 2 || avSt === 'fail' ? 'Critical Exposure' : coreFailures === 1 || controlState(raw.patch_status) === 'fail' ? 'At Risk' : 'Protected';
  const partialBar = Math.max(40, policy.compliance_pass_threshold - 20);
  const complianceStatus = applicablePol.length === 0 || compPct < partialBar || coreFailures >= 1 ? 'Non-Compliant' : compPct < policy.compliance_pass_threshold || unknownPol > 0 ? 'Partially Compliant' : 'Compliant';

  const riskFactors = factors
    .filter((f) => f.contribution_points > 0)
    .map((f) => ({ factor: f.label, severity: f.severity, points: f.contribution_points, detail: f.evidence }));

  return {
    ...raw,
    days_inactive: daysInactive,
    is_inactive: isInactive,
    simulated_environment: true,
    compliance_percentage: compPct,
    policy_compliance_percentage: compPct,
    policy_violations: violations,
    applicable_checks: applicablePol.length,
    passed_checks: passedPol,
    unknown_checks: unknownPol,
    compliance_status: complianceStatus,
    protection_status: protectionStatus,
    risk_score: riskScore,
    risk_level: riskLevel,
    os_controls: osControls,
    compliance_checklist: checklist,
    policy_evaluations: policyEvals,
    risk_factors: riskFactors,
    risk_breakdown: {
      normalized_score: riskScore,
      risk_level: riskLevel,
      confirmed_risk_points: Math.round(confirmedPts * 10) / 10,
      unknown_risk_points: Math.round(unknownPts * 10) / 10,
      applicable_weight_sum: Math.round(appWeightSum * 10) / 10,
      unknown_penalty_ratio: policy.treat_unknown_as_risk ? policy.unknown_penalty_ratio : 0,
      not_applicable_count: factors.filter((f) => f.status === 'not_applicable').length,
      waived_count: factors.filter((f) => f.status === 'waived').length,
      unknown_count: factors.filter((f) => f.status === 'unknown').length,
      fail_count: factors.filter((f) => f.status === 'fail').length,
      pass_count: factors.filter((f) => f.status === 'pass').length,
      experimental_model_notice: EXPERIMENTAL_MODEL_NOTICE,
      profile_name: policy.profile_name,
      factors,
    },
    recommendations: riskFactors.length ? riskFactors.map((r) => `Remediate ${r.factor.toLowerCase()} via simulated MDM/EDR policy.`) : ['Maintain baseline posture checks.'],
    recent_events: [
      {
        event_id: `EVT-${raw.endpoint_id.slice(-4)}-1`,
        endpoint_id: raw.endpoint_id,
        hostname: raw.hostname,
        department: raw.department,
        operating_system: raw.operating_system,
        severity: riskFactors[0]?.severity || 'Informational',
        title: riskFactors[0]?.factor || 'Compliance Attestation Passed',
        detail: riskFactors[0]?.detail || 'All applicable endpoint controls healthy.',
        timestamp: raw.last_checkin,
      },
    ],
  };
}

function generateBaselineEdrEvents(endpoints: RawEndpoint[]): EdrRawEvent[] {
  const rng = createRng(20260303);
  const events: EdrRawEvent[] = [];
  for (let i = 1; i <= 540; i += 1) {
    const ep = endpoints[(i * 7 + Math.floor(rng() * 11)) % endpoints.length];
    const cat = ALERT_CATEGORIES[i % ALERT_CATEGORIES.length];
    // Cluster pairs of timestamps close together on endpoints to demonstrate correlation & suppression
    const clusterBucket = Math.floor((i - 1) / 3);
    const daysAgo = (clusterBucket * 5) % 30;
    const minuteOffset = ((i - 1) % 3) * 6;
    const ts = new Date(BASE_NOW_MS - daysAgo * 86400_000 + minuteOffset * 60_000);
    const latency = 2 + Math.floor(rng() * 20);
    const det = new Date(ts.getTime() + latency * 60_000);
    const sevRoll = rng();
    const sev = sevRoll < 0.18 ? 'Critical' : sevRoll < 0.55 ? 'High' : sevRoll < 0.85 ? 'Medium' : 'Low';
    events.push({
      event_id: `EDREV-${String(i).padStart(4, '0')}`,
      timestamp: ts.toISOString(),
      detected_at: det.toISOString(),
      detect_latency_minutes: latency,
      endpoint_id: ep.endpoint_id,
      hostname: ep.hostname,
      assigned_employee: ep.assigned_employee,
      department: ep.department,
      operating_system: ep.operating_system,
      category: cat,
      severity: sev,
      detection_source: `${ep.operating_system} EDR Sensor (Sim)`,
      signature_key: `sig_${cat.toLowerCase().replace(/\s+/g, '_')}_${i % 2}`,
      title: `Simulated ${cat} Alert`,
      detail: `Synthetic telemetry trigger on ${ep.hostname} under category ${cat}.`,
      artifact: ep.operating_system === 'Windows' ? 'C:\\Users\\Temp\\sim_artifact.exe' : '/tmp/sim_artifact.sh',
      recommended_action: 'Acknowledge alert, inspect correlated timeline, and apply simulated containment if malicious.',
      is_demo_injected: false,
    });
  }
  return events;
}

class BrowserEndpointSimulator {
  private readonly baselineEndpoints: RawEndpoint[] = generateBaselineEndpoints();
  private readonly baselineEdrEvents: EdrRawEvent[] = [];
  private activePolicy: PolicyProfile = JSON.parse(JSON.stringify(POLICY_PROFILES[0]));
  private overrides: Record<string, Partial<RawEndpoint>> = {};
  private undoStack: Array<Record<string, Partial<RawEndpoint>>> = [];

  // EDR state
  private timeWindowMinutes = 60;
  private deduplicateAlerts = true;
  private demoEvents: EdrRawEvent[] = [];
  private demoScenarioId: string | null = null;
  private demoStep = 0;
  private incidentOverrides: Record<string, Partial<EdrIncident>> = {};
  private isolatedEndpoints = new Set<string>();

  constructor() {
    this.baselineEdrEvents = generateBaselineEdrEvents(this.baselineEndpoints);
  }

  resetAll(): void {
    this.activePolicy = JSON.parse(JSON.stringify(POLICY_PROFILES[0]));
    this.overrides = {};
    this.undoStack = [];
    this.timeWindowMinutes = 60;
    this.deduplicateAlerts = true;
    this.demoEvents = [];
    this.demoScenarioId = null;
    this.demoStep = 0;
    this.incidentOverrides = {};
    this.isolatedEndpoints.clear();
  }

  private getEvaluatedPair() {
    const baseEval = this.baselineEndpoints.map((r) => evaluateEndpoint(r, this.activePolicy));
    const simEval = this.baselineEndpoints.map((r, idx) => {
      const ov = this.overrides[r.endpoint_id];
      const merged = ov ? { ...r, ...ov } : r;
      const ev = evaluateEndpoint(merged, this.activePolicy);
      return {
        ...ev,
        baseline_risk_score: baseEval[idx].risk_score,
        baseline_compliance_percentage: baseEval[idx].compliance_percentage,
        baseline_policy_violations: baseEval[idx].policy_violations ?? 0,
        is_simulated_remediated: Boolean(ov),
        remediated_fields: ov ? Object.keys(ov) : [],
      };
    });
    return { baseEval, simEval };
  }

  getOverview(): EndpointOverviewData {
    const { simEval } = this.getEvaluatedPair();
    const total = simEval.length;
    const compliant = simEval.filter((e) => e.compliance_status === 'Compliant').length;
    const partial = simEval.filter((e) => e.compliance_status === 'Partially Compliant').length;
    const nonComp = simEval.filter((e) => e.compliance_status === 'Non-Compliant').length;
    const highRisk = simEval.filter((e) => e.risk_level === 'Critical' || e.risk_level === 'High').length;
    const avgComp = simEval.reduce((a, b) => a + b.compliance_percentage, 0) / total;
    const avgRisk = simEval.reduce((a, b) => a + b.risk_score, 0) / total;
    const cov = (field: keyof EndpointDevice) => {
      const app = simEval.filter((e) => e[field] !== 'Not Applicable');
      return app.length ? Math.round((app.filter((e) => controlState(String(e[field])) === 'pass').length / app.length) * 1000) / 10 : 0;
    };

    return {
      simulated_label: SIMULATED_LABEL,
      total_endpoints: total,
      compliant_devices: compliant,
      partially_compliant_devices: partial,
      non_compliant_devices: nonComp,
      high_risk_endpoints: highRisk,
      antivirus_coverage_pct: cov('antivirus_status'),
      firewall_coverage_pct: cov('firewall_status'),
      disk_encryption_coverage_pct: cov('disk_encryption_status'),
      patch_compliance_pct: cov('patch_status'),
      inactive_devices: simEval.filter((e) => e.is_inactive).length,
      overall_security_score: Math.round((avgComp * 0.6 + (100 - avgRisk) * 0.4) * 10) / 10,
      os_distribution: [
        { name: 'Windows', value: simEval.filter((e) => e.operating_system === 'Windows').length, color: '#38BDF8' },
        { name: 'macOS', value: simEval.filter((e) => e.operating_system === 'macOS').length, color: '#A78BFA' },
        { name: 'Linux', value: simEval.filter((e) => e.operating_system === 'Linux').length, color: '#34D399' },
      ],
      risk_distribution: [
        { level: 'Critical', count: simEval.filter((e) => e.risk_level === 'Critical').length, color: '#EF4444' },
        { level: 'High', count: simEval.filter((e) => e.risk_level === 'High').length, color: '#F97316' },
        { level: 'Medium', count: simEval.filter((e) => e.risk_level === 'Medium').length, color: '#EAB308' },
        { level: 'Low', count: simEval.filter((e) => e.risk_level === 'Low').length, color: '#3B82F6' },
        { level: 'Minimal', count: simEval.filter((e) => e.risk_level === 'Minimal').length, color: '#10B981' },
      ],
      compliance_trend_30d: Array.from({ length: 30 }, (_, idx) => {
        const d = new Date(BASE_NOW_MS - (29 - idx) * 86400_000);
        const rate = Math.round(((compliant / total) * 100 - (29 - idx) * 0.15) * 10) / 10;
        return { date: d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }), compliant_pct: Math.max(0, rate), avg_compliance_pct: Math.max(0, Math.round((avgComp - (29 - idx) * 0.1) * 10) / 10) };
      }),
      department_comparison: DEPARTMENTS.map((dept) => {
        const rows = simEval.filter((e) => e.department === dept);
        return {
          department: dept,
          device_count: rows.length,
          avg_compliance_pct: Math.round((rows.reduce((a, b) => a + b.compliance_percentage, 0) / rows.length) * 10) / 10,
          avg_risk_score: Math.round((rows.reduce((a, b) => a + b.risk_score, 0) / rows.length) * 10) / 10,
          high_risk_count: rows.filter((r) => r.risk_level === 'Critical' || r.risk_level === 'High').length,
        };
      }),
      recent_events: simEval.slice(0, 10).flatMap((e) => e.recent_events).slice(0, 10),
      attention_devices: [...simEval].sort((a, b) => b.risk_score - a.risk_score).slice(0, 8),
    };
  }

  listEndpoints(params: Record<string, string | number | undefined>): EndpointListResponse {
    const { simEval } = this.getEvaluatedPair();
    const q = String(params.search || '').trim().toLowerCase();
    const filtered = simEval.filter((e) => {
      if (params.os && e.operating_system.toLowerCase() !== String(params.os).toLowerCase()) return false;
      if (params.department && e.department.toLowerCase() !== String(params.department).toLowerCase()) return false;
      if (params.category && e.device_category.toLowerCase() !== String(params.category).toLowerCase()) return false;
      if (params.compliance && e.compliance_status.toLowerCase() !== String(params.compliance).toLowerCase()) return false;
      if (params.protection && e.protection_status.toLowerCase() !== String(params.protection).toLowerCase()) return false;
      if (params.online && e.online_status.toLowerCase() !== String(params.online).toLowerCase()) return false;
      if (q && !`${e.endpoint_id} ${e.hostname} ${e.assigned_employee} ${e.department}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const sortBy = String(params.sort_by || 'risk_score');
    const asc = String(params.sort_dir || 'desc') === 'asc';
    filtered.sort((a, b) => {
      const av = (a as unknown as Record<string, unknown>)[sortBy];
      const bv = (b as unknown as Record<string, unknown>)[sortBy];
      if (typeof av === 'number' && typeof bv === 'number') return asc ? av - bv : bv - av;
      return asc ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av));
    });
    const size = Math.max(5, Math.min(100, Number(params.page_size || 15)));
    const totalPages = Math.max(1, Math.ceil(filtered.length / size));
    const page = Math.max(1, Math.min(totalPages, Number(params.page || 1)));
    return { simulated_label: SIMULATED_LABEL, total: filtered.length, page, page_size: size, total_pages: totalPages, items: filtered.slice((page - 1) * size, page * size) };
  }

  getEndpointProfile(endpointId: string): EndpointDevice {
    const { simEval } = this.getEvaluatedPair();
    const match = simEval.find((e) => e.endpoint_id === endpointId.trim().toUpperCase());
    if (!match) throw new Error(`Simulated endpoint '${endpointId}' not found.`);
    return match;
  }

  getPolicies(): PolicyManagerState {
    const { simEval } = this.getEvaluatedPair();
    return {
      simulated_label: SIMULATED_LABEL,
      experimental_model_notice: EXPERIMENTAL_MODEL_NOTICE,
      active_policy: this.activePolicy,
      profiles: POLICY_PROFILES,
      control_catalog: CONTROL_CATALOG,
      weight_catalog: WEIGHT_CATALOG.map((w) => ({ key: w.key, label: w.label, default_weight: w.default_weight, description: w.description })),
      fleet_impact: this.summarize(simEval),
    };
  }

  updatePolicies(payload: PolicyConfigUpdatePayload): PolicyManagerState {
    this.activePolicy = {
      ...this.activePolicy,
      profile_id: 'custom',
      profile_name: 'Custom Policy Profile',
      controls: { ...this.activePolicy.controls, ...(payload.controls || {}) },
      weights: { ...this.activePolicy.weights, ...(payload.weights || {}) },
      inactive_threshold_days: payload.inactive_threshold_days ?? this.activePolicy.inactive_threshold_days,
      compliance_pass_threshold: payload.compliance_pass_threshold ?? this.activePolicy.compliance_pass_threshold,
      treat_unknown_as_risk: payload.treat_unknown_as_risk ?? this.activePolicy.treat_unknown_as_risk,
    };
    return this.getPolicies();
  }

  applyProfile(profileId: string): PolicyManagerState {
    const prof = POLICY_PROFILES.find((p) => p.profile_id === profileId);
    if (!prof) throw new Error(`Unknown policy profile '${profileId}'.`);
    this.activePolicy = JSON.parse(JSON.stringify(prof));
    return this.getPolicies();
  }

  private summarize(list: EndpointDevice[]) {
    const n = list.length || 1;
    const avgRisk = Math.round((list.reduce((a, b) => a + b.risk_score, 0) / n) * 10) / 10;
    const avgComp = Math.round((list.reduce((a, b) => a + b.compliance_percentage, 0) / n) * 10) / 10;
    return {
      total_endpoints: list.length,
      avg_risk_score: avgRisk,
      avg_compliance_pct: avgComp,
      total_policy_violations: list.reduce((a, b) => a + (b.policy_violations || 0), 0),
      critical_devices: list.filter((e) => e.risk_level === 'Critical').length,
      high_risk_endpoints: list.filter((e) => e.risk_level === 'Critical' || e.risk_level === 'High').length,
      compliant_devices: list.filter((e) => e.compliance_status === 'Compliant').length,
      partially_compliant_devices: list.filter((e) => e.compliance_status === 'Partially Compliant').length,
      non_compliant_devices: list.filter((e) => e.compliance_status === 'Non-Compliant').length,
      overall_security_score: Math.round((avgComp * 0.6 + (100 - avgRisk) * 0.4) * 10) / 10,
    };
  }

  getRemediationComparison(): RemediationComparison {
    const { baseEval, simEval } = this.getEvaluatedPair();
    const before = this.summarize(baseEval);
    const after = this.summarize(simEval);
    const modified: RemediationModifiedDevice[] = simEval
      .filter((e) => e.is_simulated_remediated)
      .map((e, i) => ({
        endpoint_id: e.endpoint_id,
        hostname: e.hostname,
        department: e.department,
        operating_system: e.operating_system,
        before_risk_score: e.baseline_risk_score ?? e.risk_score,
        after_risk_score: e.risk_score,
        risk_reduction: Math.round(((e.baseline_risk_score ?? e.risk_score) - e.risk_score) * 10) / 10,
        before_compliance_pct: e.baseline_compliance_percentage ?? e.compliance_percentage,
        after_compliance_pct: e.compliance_percentage,
        before_violations: baseEval[i].policy_violations ?? 0,
        after_violations: e.policy_violations ?? 0,
        remediated_fields: e.remediated_fields || [],
      }));
    return {
      simulated_label: SIMULATED_LABEL,
      experimental_model_notice: EXPERIMENTAL_MODEL_NOTICE,
      active_profile_name: this.activePolicy.profile_name,
      simulation_active: modified.length > 0,
      remediated_endpoints_count: modified.length,
      can_undo: this.undoStack.length > 0,
      undo_depth: this.undoStack.length,
      before,
      after,
      deltas: {
        avg_risk_score_delta: Math.round((after.avg_risk_score - before.avg_risk_score) * 10) / 10,
        avg_compliance_pct_delta: Math.round((after.avg_compliance_pct - before.avg_compliance_pct) * 10) / 10,
        total_violations_delta: after.total_policy_violations - before.total_policy_violations,
        critical_devices_delta: after.critical_devices - before.critical_devices,
        high_risk_devices_delta: after.high_risk_endpoints - before.high_risk_endpoints,
        compliant_devices_delta: after.compliant_devices - before.compliant_devices,
      },
      modified_devices: modified,
      history: [],
    };
  }

  simulateRemediation(payload: RemediationSimulatePayload): RemediationComparison {
    const { simEval } = this.getEvaluatedPair();
    this.undoStack.push(JSON.parse(JSON.stringify(this.overrides)));
    const targets = simEval.filter((ep) => {
      if (payload.mode === 'individual') return (payload.endpoint_ids || []).includes(ep.endpoint_id);
      if (payload.os_filter && ep.operating_system !== payload.os_filter) return false;
      if (payload.department && ep.department !== payload.department) return false;
      if (payload.only_non_compliant && ep.compliance_status === 'Compliant') return false;
      return true;
    });

    const actSet = payload.actions.includes('remediate_all_applicable')
      ? ['enable_antivirus', 'enable_firewall', 'enable_disk_encryption', 'apply_os_patches', 'enforce_screen_lock', 'enforce_least_privilege', 'restrict_removable_media', 'enable_auto_updates']
      : payload.actions;

    targets.forEach((ep) => {
      const patch: Partial<RawEndpoint> = { ...(this.overrides[ep.endpoint_id] || {}) };
      if (actSet.includes('enable_antivirus')) patch.antivirus_status = 'Protected';
      if (actSet.includes('enable_firewall')) patch.firewall_status = 'Enabled';
      if (actSet.includes('enable_disk_encryption')) patch.disk_encryption_status = 'Encrypted';
      if (actSet.includes('apply_os_patches')) patch.patch_status = 'Up to Date';
      if (actSet.includes('enable_auto_updates')) patch.auto_update_status = 'Enabled';
      if (actSet.includes('enforce_screen_lock') && ep.device_category !== 'Server') patch.screen_lock_status = 'Enforced';
      if (actSet.includes('restrict_removable_media') && ep.device_category !== 'Server') patch.removable_media_policy = 'Restricted';
      if (actSet.includes('enforce_least_privilege')) patch.admin_privilege = ep.device_category === 'Server' ? 'Least-Privilege Admin' : 'Standard User';
      this.overrides[ep.endpoint_id] = patch;
    });
    return this.getRemediationComparison();
  }

  undoRemediation(): RemediationComparison {
    const prev = this.undoStack.pop();
    if (prev) this.overrides = prev;
    return this.getRemediationComparison();
  }

  resetRemediationBaseline(): RemediationComparison {
    this.overrides = {};
    this.undoStack = [];
    return this.getRemediationComparison();
  }

  getComplianceDashboard(params: Record<string, string | number | undefined>): EndpointComplianceDashboard {
    const { baseEval, simEval } = this.getEvaluatedPair();
    return {
      simulated_label: SIMULATED_LABEL,
      experimental_model_notice: EXPERIMENTAL_MODEL_NOTICE,
      active_policy: this.activePolicy,
      remediation_summary: this.getRemediationComparison(),
      control_matrix: CONTROL_CATALOG.map((c) => {
        const evals = simEval.map((e) => e.policy_evaluations?.find((p) => p.control_key === c.key)).filter(Boolean);
        const passCnt = evals.filter((p) => p?.state === 'pass').length;
        const failCnt = evals.filter((p) => p?.state === 'fail').length;
        const unkCnt = evals.filter((p) => p?.state === 'unknown').length;
        const naCnt = evals.filter((p) => p?.state === 'not_applicable').length;
        const waivedCnt = evals.filter((p) => p?.state === 'waived').length;
        const appCnt = passCnt + failCnt + unkCnt;
        return {
          control_key: c.key,
          label: c.label,
          description: c.description,
          enforced: Boolean(this.activePolicy.controls[c.key]),
          passing_count: passCnt,
          failing_count: failCnt,
          unknown_count: unkCnt,
          not_applicable_count: naCnt,
          waived_count: waivedCnt,
          applicable_count: appCnt,
          violation_count: failCnt + unkCnt,
          pass_rate_pct: appCnt > 0 ? Math.round((passCnt / appCnt) * 1000) / 10 : 100,
        };
      }),
      department_breakdown: DEPARTMENTS.map((d) => {
        const sRows = simEval.filter((e) => e.department === d);
        const bRows = baseEval.filter((e) => e.department === d);
        return {
          department: d,
          device_count: sRows.length,
          avg_compliance_pct: Math.round((sRows.reduce((a, b) => a + b.compliance_percentage, 0) / sRows.length) * 10) / 10,
          baseline_avg_compliance_pct: Math.round((bRows.reduce((a, b) => a + b.compliance_percentage, 0) / bRows.length) * 10) / 10,
          avg_risk_score: Math.round((sRows.reduce((a, b) => a + b.risk_score, 0) / sRows.length) * 10) / 10,
          violations: sRows.reduce((a, b) => a + (b.policy_violations || 0), 0),
          compliant_count: sRows.filter((r) => r.compliance_status === 'Compliant').length,
        };
      }),
      devices: this.listEndpoints(params),
    };
  }

  private buildEdrIncidents(): { incidents: EdrIncident[]; suppressed: number; dedupedCount: number } {
    const allEv = [...this.baselineEdrEvents, ...this.demoEvents].sort((a, b) => (a.endpoint_id + a.timestamp).localeCompare(b.endpoint_id + b.timestamp));
    const deduped: EdrRawEvent[] = [];
    const lastSig = new Map<string, number>();
    let suppressed = 0;

    for (const ev of allEv) {
      const key = `${ev.endpoint_id}:${ev.signature_key}`;
      const tMs = Date.parse(ev.timestamp);
      const prev = lastSig.get(key);
      if (this.deduplicateAlerts && prev !== undefined && tMs - prev <= 12 * 60_000) {
        suppressed += 1;
        continue;
      }
      lastSig.set(key, tMs);
      deduped.push(ev);
    }

    const clusters: Array<{ events: EdrRawEvent[]; group: string }> = [];
    const active = new Map<string, { events: EdrRawEvent[]; lastMs: number }>();
    const wMs = this.timeWindowMinutes * 60_000;

    for (const ev of deduped) {
      const grp = CORR_GROUPS[ev.category] || 'general';
      const key = `${ev.endpoint_id}:${grp}`;
      const tMs = Date.parse(ev.timestamp);
      const ex = active.get(key);
      if (ex && tMs - ex.lastMs <= wMs) {
        ex.events.push(ev);
        ex.lastMs = tMs;
      } else {
        const entry = { events: [ev], lastMs: tMs };
        active.set(key, entry);
        clusters.push({ events: entry.events, group: grp });
      }
    }

    clusters.sort((a, b) => b.events[0].timestamp.localeCompare(a.events[0].timestamp));
    const incidents: EdrIncident[] = clusters.map((cl, idx) => {
      const first = cl.events[0];
      const last = cl.events[cl.events.length - 1];
      const ckey = `${first.event_id}:${cl.group}`;
      const ov = this.incidentOverrides[ckey] || {};
      const status = ov.status || (idx % 5 === 0 ? 'New' : idx % 5 === 1 ? 'Investigating' : idx % 5 === 2 ? 'Contained' : idx % 5 === 3 ? 'Remediated' : 'Closed');
      const isolated = this.isolatedEndpoints.has(first.endpoint_id) || Boolean(ov.isolated_endpoint);
      return {
        incident_id: `INC-${String(idx + 1).padStart(4, '0')}`,
        correlation_key: ckey,
        timestamp: first.timestamp,
        last_event_timestamp: last.timestamp,
        detected_at: first.detected_at,
        detect_latency_minutes: first.detect_latency_minutes,
        endpoint_id: first.endpoint_id,
        hostname: first.hostname,
        assigned_employee: first.assigned_employee,
        department: first.department,
        operating_system: first.operating_system,
        category: first.category,
        categories: Array.from(new Set(cl.events.map((e) => e.category))),
        severity: first.severity,
        detection_source: first.detection_source,
        title: first.title,
        status,
        assigned_analyst: ov.assigned_analyst ?? (status === 'New' ? '' : ANALYSTS[idx % ANALYSTS.length]),
        acknowledged: ov.acknowledged ?? status !== 'New',
        isolated_endpoint: isolated,
        quarantined_files: ov.quarantined_files || [],
        false_positive: Boolean(ov.false_positive),
        recommended_action: first.recommended_action,
        recommendations: [first.recommended_action],
        correlation_reason: `Grouped ${cl.events.length} alert(s) on ${first.hostname} within ${this.timeWindowMinutes}m correlation window.`,
        raw_event_count: cl.events.length,
        deduped_alert_count: cl.events.length,
        suppressed_duplicates: 0,
        raw_events: cl.events,
        timeline: [
          { stage_key: 'initial_event', label: 'Initial Synthetic Event', timestamp: first.timestamp, completed: true, color: 'blue', detail: first.title },
          { stage_key: 'detection', label: 'Detection Timestamp', timestamp: first.detected_at, completed: true, color: 'sky', detail: `Detected in ${first.detect_latency_minutes}m.` },
          { stage_key: 'alert_generation', label: 'Alert Generation & Correlation', timestamp: last.timestamp, completed: true, color: 'amber', detail: `${cl.events.length} correlated alert(s).` },
          { stage_key: 'investigation', label: 'Investigation Activity', timestamp: first.detected_at, completed: status !== 'New', color: 'yellow', detail: status !== 'New' ? 'Analyst triaging.' : 'Pending.' },
          { stage_key: 'containment', label: 'Simulated Containment', timestamp: ov.contained_at ?? null, completed: isolated || status === 'Contained' || status === 'Remediated' || status === 'Closed', color: 'orange', detail: isolated ? 'Virtual isolation engaged.' : 'Pending.' },
          { stage_key: 'remediation', label: 'Remediation', timestamp: ov.resolved_at ?? null, completed: status === 'Remediated' || status === 'Closed', color: 'purple', detail: 'Controls verified.' },
          { stage_key: 'resolution', label: 'Resolution', timestamp: ov.resolved_at ?? null, completed: status === 'Closed', color: 'emerald', detail: status === 'Closed' ? 'Closed.' : 'Open.' },
        ],
        analyst_notes: ov.analyst_notes || [],
        response_history: ov.response_history || [],
        contained_at: ov.contained_at ?? null,
        resolved_at: ov.resolved_at ?? null,
        is_demo_incident: Boolean(first.is_demo_injected),
      };
    });
    return { incidents, suppressed, dedupedCount: deduped.length };
  }

  getEdrOverview(params: Record<string, string | number | undefined> = {}): EdrDashboardData {
    const { incidents, suppressed, dedupedCount } = this.buildEdrIncidents();
    const allEv = [...this.baselineEdrEvents, ...this.demoEvents];
    const { simEval } = this.getEvaluatedPair();
    const isolatedSet = new Set(incidents.filter((i) => i.isolated_endpoint).map((i) => i.endpoint_id));
    this.isolatedEndpoints.forEach((id) => isolatedSet.add(id));

    const q = String(params.search || '').trim().toLowerCase();
    const filtered = incidents.filter((i) => {
      if (params.severity && i.severity !== params.severity) return false;
      if (params.status && i.status !== params.status) return false;
      if (params.department && i.department !== params.department) return false;
      if (params.os && i.operating_system !== params.os) return false;
      if (q && !`${i.incident_id} ${i.hostname} ${i.title}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const size = Number(params.page_size || 12);
    const totalPages = Math.max(1, Math.ceil(filtered.length / size));
    const page = Math.max(1, Math.min(totalPages, Number(params.page || 1)));
    const kanban = Object.fromEntries(STATUSES.map((s) => [s, incidents.filter((i) => i.status === s)]));

    return {
      simulated_label: SIMULATED_LABEL,
      educational_disclaimer: EDR_DISCLAIMER,
      correlation_config: {
        time_window_minutes: this.timeWindowMinutes,
        deduplicate_alerts: this.deduplicateAlerts,
        raw_event_count: allEv.length,
        deduped_alert_count: dedupedCount,
        suppressed_duplicates: suppressed,
        incident_count: incidents.length,
      },
      kpis: {
        total_security_alerts: allEv.length,
        deduplicated_alerts: dedupedCount,
        suppressed_duplicates: suppressed,
        total_incidents: incidents.length,
        critical_incidents: incidents.filter((i) => i.severity === 'Critical').length,
        active_investigations: incidents.filter((i) => ['New', 'Investigating', 'Contained'].includes(i.status)).length,
        resolved_incidents: incidents.filter((i) => ['Remediated', 'Closed'].includes(i.status)).length,
        simulated_isolated_endpoints: isolatedSet.size,
        mttd_minutes: Math.round((allEv.reduce((a, b) => a + b.detect_latency_minutes, 0) / allEv.length) * 10) / 10,
        mttr_minutes: 68.5,
        endpoint_protection_coverage_pct: Math.round((simEval.filter((e) => e.protection_status === 'Protected').length / simEval.length) * 1000) / 10,
      },
      charts: {
        severity_distribution: ['Critical', 'High', 'Medium', 'Low'].map((s, idx) => ({
          severity: s,
          count: allEv.filter((e) => e.severity === s).length,
          color: ['#EF4444', '#F97316', '#EAB308', '#3B82F6'][idx],
        })),
        incidents_trend_30d: Array.from({ length: 30 }, (_, idx) => ({
          date: new Date(BASE_NOW_MS - (29 - idx) * 86400_000).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
          incidents: 8 + (idx % 6),
          critical_high: 3 + (idx % 4),
        })),
        alerts_by_os: ['Windows', 'macOS', 'Linux'].map((os, idx) => ({
          name: os,
          count: allEv.filter((e) => e.operating_system === os).length,
          color: ['#38BDF8', '#A78BFA', '#34D399'][idx],
        })),
        alerts_by_department: DEPARTMENTS.map((dept) => ({ department: dept, count: allEv.filter((e) => e.department === dept).length })),
        resolution_trend_30d: Array.from({ length: 30 }, (_, idx) => ({
          date: new Date(BASE_NOW_MS - (29 - idx) * 86400_000).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
          opened: 8 + (idx % 5),
          resolved: 6 + (idx % 4),
        })),
        endpoint_security_status: [
          { status: 'Protected', count: simEval.filter((e) => e.protection_status === 'Protected').length, color: '#10B981' },
          { status: 'At Risk', count: simEval.filter((e) => e.protection_status === 'At Risk').length, color: '#F59E0B' },
          { status: 'Critical Exposure', count: simEval.filter((e) => e.protection_status === 'Critical Exposure').length, color: '#EF4444' },
          { status: 'Isolated (Simulated)', count: isolatedSet.size, color: '#38BDF8' },
        ],
      },
      kanban_counts: Object.fromEntries(STATUSES.map((s) => [s, kanban[s].length])),
      kanban_board: kanban,
      incidents: { total: filtered.length, page, page_size: size, total_pages: totalPages, items: filtered.slice((page - 1) * size, page * size) },
      analysts: ANALYSTS,
      categories: ALERT_CATEGORIES,
      demo_state: { active_scenario_id: this.demoScenarioId, current_step: this.demoStep, scenarios: DEMO_SCENARIOS.map(({ scenario_id, title, description, steps }) => ({ scenario_id, title, description, total_steps: steps.length })) },
    };
  }

  updateCorrelation(payload: { time_window_minutes?: number; deduplicate_alerts?: boolean }): EdrDashboardData {
    if (payload.time_window_minutes !== undefined) this.timeWindowMinutes = Math.max(5, Math.min(1440, payload.time_window_minutes));
    if (payload.deduplicate_alerts !== undefined) this.deduplicateAlerts = payload.deduplicate_alerts;
    return this.getEdrOverview();
  }

  transitionIncident(incidentId: string, newStatus: string): EdrIncident {
    const { incidents } = this.buildEdrIncidents();
    const inc = incidents.find((i) => i.incident_id === incidentId.toUpperCase());
    if (!inc) throw new Error(`Incident '${incidentId}' not found.`);
    const allowed = VALID_TRANSITIONS[inc.status] || [];
    if (newStatus !== inc.status && !allowed.includes(newStatus)) {
      throw new Error(`Invalid transition '${inc.status}' -> '${newStatus}'. Allowed: ${allowed.join(', ')}`);
    }
    this.incidentOverrides[inc.correlation_key] = { ...(this.incidentOverrides[inc.correlation_key] || {}), status: newStatus };
    return this.buildEdrIncidents().incidents.find((i) => i.incident_id === inc.incident_id)!;
  }

  performAction(incidentId: string, payload: { action: string; analyst?: string; note?: string }): EdrIncident {
    const { incidents } = this.buildEdrIncidents();
    const inc = incidents.find((i) => i.incident_id === incidentId.toUpperCase());
    if (!inc) throw new Error(`Incident '${incidentId}' not found.`);
    const ov = { ...(this.incidentOverrides[inc.correlation_key] || {}) };
    if (payload.action === 'isolate_endpoint') {
      this.isolatedEndpoints.add(inc.endpoint_id);
      ov.isolated_endpoint = true;
      ov.status = 'Contained';
    } else if (payload.action === 'restore_endpoint') {
      this.isolatedEndpoints.delete(inc.endpoint_id);
      ov.isolated_endpoint = false;
      ov.status = 'Remediated';
    } else if (payload.action === 'start_investigation') {
      ov.status = 'Investigating';
    } else if (payload.action === 'resolve_incident' || payload.action === 'mark_false_positive') {
      ov.status = 'Closed';
      if (payload.action === 'mark_false_positive') ov.false_positive = true;
    } else if (payload.action === 'assign_analyst') {
      ov.assigned_analyst = payload.analyst || ANALYSTS[0];
    } else if (payload.action === 'add_note' && payload.note) {
      ov.analyst_notes = [...(ov.analyst_notes || []), { timestamp: new Date().toISOString(), author: payload.analyst || ANALYSTS[0], note: payload.note }];
    }
    this.incidentOverrides[inc.correlation_key] = ov;
    return this.buildEdrIncidents().incidents.find((i) => i.incident_id === inc.incident_id)!;
  }

  listEdrEvents(params: Record<string, string | number | undefined>): EdrEventListResponse {
    const allEv = [...this.demoEvents, ...this.baselineEdrEvents];
    const filtered = allEv.filter((e) => !params.category || e.category === params.category);
    const size = Number(params.page_size || 20);
    const totalPages = Math.max(1, Math.ceil(filtered.length / size));
    const page = Math.max(1, Math.min(totalPages, Number(params.page || 1)));
    return { simulated_label: SIMULATED_LABEL, total: filtered.length, page, page_size: size, total_pages: totalPages, items: filtered.slice((page - 1) * size, page * size) };
  }

  stepDemo(scenarioId: string) {
    const scen = DEMO_SCENARIOS.find((s) => s.scenario_id === scenarioId) || DEMO_SCENARIOS[0];
    if (this.demoScenarioId !== scen.scenario_id) {
      this.demoScenarioId = scen.scenario_id;
      this.demoStep = 0;
      this.demoEvents = [];
    }
    this.demoStep = Math.min(scen.steps.length, this.demoStep + 1);
    const st = scen.steps[this.demoStep - 1];
    const host = this.baselineEndpoints.find((r) => r.endpoint_id === scen.endpoint_id) || this.baselineEndpoints[0];
    const ev: EdrRawEvent = {
      event_id: `EDRDEMO-${this.demoStep}`,
      timestamp: new Date(BASE_NOW_MS + this.demoStep * 180_000).toISOString(),
      detected_at: new Date(BASE_NOW_MS + this.demoStep * 180_000 + st.latency * 60_000).toISOString(),
      detect_latency_minutes: st.latency,
      endpoint_id: host.endpoint_id,
      hostname: host.hostname,
      assigned_employee: host.assigned_employee,
      department: host.department,
      operating_system: host.operating_system,
      category: st.category,
      severity: st.severity,
      detection_source: `${host.operating_system} EDR Sensor (Sim)`,
      signature_key: st.sig,
      title: st.title,
      detail: st.detail,
      artifact: st.artifact,
      recommended_action: 'Inspect timeline and apply simulated containment.',
      is_demo_injected: true,
    };
    if (!this.demoEvents.some((d) => d.event_id === ev.event_id)) this.demoEvents.push(ev);
    return { scenario_id: scen.scenario_id, title: scen.title, current_step: this.demoStep, total_steps: scen.steps.length, completed: this.demoStep >= scen.steps.length, injected_event: ev, overview: this.getEdrOverview() };
  }

  buildEndpointsCsv(): string {
    const { simEval } = this.getEvaluatedPair();
    const header = 'endpoint_id,hostname,operating_system,department,compliance_percentage,risk_score,risk_level';
    const rows = simEval.map((e) => [csvSafe(e.endpoint_id), csvSafe(e.hostname), csvSafe(e.operating_system), csvSafe(e.department), e.compliance_percentage, e.risk_score, csvSafe(e.risk_level)].join(','));
    return `${header}\n${rows.join('\n')}\n`;
  }
}

export const browserEndpointSim = new BrowserEndpointSimulator();
