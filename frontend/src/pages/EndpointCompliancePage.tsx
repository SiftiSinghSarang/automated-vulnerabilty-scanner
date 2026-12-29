import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  FileCog,
  FlaskConical,
  HelpCircle,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Undo2,
  Wrench,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EndpointProfileDrawer } from '../components/EndpointProfileDrawer';
import { ExplainableRiskModal } from '../components/ExplainableRiskModal';
import type { NavPage } from '../components/Sidebar';
import { api } from '../services/api';
import type { EndpointComplianceDashboard, EndpointDevice } from '../types';

interface EndpointCompliancePageProps {
  onNavigate: (page: NavPage) => void;
}

const BULK_ACTIONS: Array<{ value: string; label: string }> = [
  { value: 'remediate_all_applicable', label: 'Full Baseline Hardening (All Applicable Controls)' },
  { value: 'apply_os_patches', label: 'Deploy Overdue OS Security Patches' },
  { value: 'enable_antivirus', label: 'Enable & Update Antivirus / EDR' },
  { value: 'enable_firewall', label: 'Enforce Host Firewalls' },
  { value: 'enable_disk_encryption', label: 'Enable Full-Disk Encryption (BitLocker/FileVault/LUKS)' },
  { value: 'enforce_least_privilege', label: 'Transition to Least-Privilege Accounts' },
  { value: 'enforce_screen_lock', label: 'Enforce Idle Screen Lock Policy' },
  { value: 'restrict_removable_media', label: 'Restrict Unmanaged Removable Media (USB)' },
  { value: 'enable_auto_updates', label: 'Enable Automatic Security Updates' },
];

const CONTROL_TO_ACTION: Record<string, string> = {
  antivirus_protection: 'enable_antivirus',
  firewall_status: 'enable_firewall',
  disk_encryption: 'enable_disk_encryption',
  os_updates: 'apply_os_patches',
  screen_lock: 'enforce_screen_lock',
  admin_privileges: 'enforce_least_privilege',
  removable_media: 'restrict_removable_media',
  auto_updates: 'enable_auto_updates',
};

const COMP_BADGE: Record<string, string> = {
  Compliant: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  'Partially Compliant': 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  'Non-Compliant': 'bg-red-500/15 text-red-300 border-red-500/40',
};

const RISK_TEXT: Record<string, string> = {
  Critical: 'text-red-400 font-bold',
  High: 'text-orange-400 font-bold',
  Medium: 'text-yellow-300 font-semibold',
  Low: 'text-blue-400 font-semibold',
  Minimal: 'text-emerald-400 font-semibold',
};

export const EndpointCompliancePage: React.FC<EndpointCompliancePageProps> = ({ onNavigate }) => {
  const [data, setData] = useState<EndpointComplianceDashboard | null>(null);
  const [loading, setLoading] = useState(true);
  const [simBusy, setSimBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters for compliance table
  const [search, setSearch] = useState('');
  const [osFilter, setOsFilter] = useState('');
  const [department, setDepartment] = useState('');
  const [compliance, setCompliance] = useState('');
  const [page, setPage] = useState(1);

  // Bulk remediation simulator controls
  const [bulkAction, setBulkAction] = useState('remediate_all_applicable');
  const [bulkDept, setBulkDept] = useState('');
  const [bulkOs, setBulkOs] = useState('');
  const [onlyNonCompliant, setOnlyNonCompliant] = useState(true);

  // Drawers & Modals
  const [selectedDevice, setSelectedDevice] = useState<EndpointDevice | null>(null);
  const [whyDevice, setWhyDevice] = useState<EndpointDevice | null>(null);

  const loadCompliance = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getEndpointCompliance({
        search: search || undefined,
        os: osFilter || undefined,
        department: department || undefined,
        compliance: compliance || undefined,
        page,
        page_size: 12,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load device compliance dashboard');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadCompliance();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [osFilter, department, compliance, page]);

  const handleBulkSimulate = async (overrideAction?: string) => {
    setSimBusy(true);
    setError(null);
    try {
      await api.simulateRemediation({
        mode: 'bulk',
        actions: [overrideAction || bulkAction],
        department: overrideAction ? '' : bulkDept,
        os_filter: overrideAction ? '' : bulkOs,
        only_non_compliant: overrideAction ? false : onlyNonCompliant,
      });
      await loadCompliance();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk remediation simulation failed');
    } finally {
      setSimBusy(false);
    }
  };

  const handleSingleQuickFix = async (endpointId: string) => {
    setSimBusy(true);
    setError(null);
    try {
      await api.simulateRemediation({
        mode: 'individual',
        endpoint_ids: [endpointId],
        actions: ['remediate_all_applicable'],
      });
      await loadCompliance();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device remediation simulation failed');
    } finally {
      setSimBusy(false);
    }
  };

  const handleUndo = async () => {
    setSimBusy(true);
    try {
      await api.undoRemediation();
      await loadCompliance();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Undo failed');
    } finally {
      setSimBusy(false);
    }
  };

  const handleResetBaseline = async () => {
    setSimBusy(true);
    try {
      await api.resetRemediationBaseline();
      await loadCompliance();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Restore baseline failed');
    } finally {
      setSimBusy(false);
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    void loadCompliance();
  };

  if (loading && !data) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin text-sky-400" />
        <span>Computing compliance matrix &amp; explainable risk scores...</span>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-6 text-red-200 text-sm">
        {error || 'Unable to load endpoint compliance data.'}
      </div>
    );
  }

  const sim = data.remediation_summary;
  const { before, after, deltas } = sim;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-1.5">
            <span className="text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30">
              {data.simulated_label}
            </span>
            <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30">
              <FlaskConical className="w-3 h-3" /> Experimental Risk Model
            </span>
            <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700">
              Active Policy: <strong className="text-sky-300">{data.active_policy.profile_name}</strong>
            </span>
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <ClipboardCheck className="w-6 h-6 text-sky-400" />
            Device Compliance &amp; Remediation Simulator
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Inspect 8-control compliance enforcement, explainable 0–100 endpoint risk scoring, and isolated before/after remediation simulations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => onNavigate('endpoint-policies')}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium cursor-pointer"
          >
            <FileCog className="w-4 h-4 text-sky-400" /> Configure Security Policies
          </button>
          <button
            type="button"
            onClick={() => void loadCompliance()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-4 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* Before vs After Comparison KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs text-slate-400">Mean Endpoint Risk Score</div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-100">{after.avg_risk_score}</span>
            <span className="text-xs text-slate-500">/ 100</span>
            {sim.simulation_active && (
              <span className="text-xs font-mono text-emerald-400">
                (from {before.avg_risk_score}, {deltas.avg_risk_score_delta})
              </span>
            )}
          </div>
          <div className="text-[11px] text-slate-500">Normalized experimental weighted average</div>
        </div>

        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs text-slate-400">Fleet Compliance Rate</div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold text-sky-400">{after.avg_compliance_pct}%</span>
            {sim.simulation_active && (
              <span className="text-xs font-mono text-emerald-400">
                (from {before.avg_compliance_pct}%, +{deltas.avg_compliance_pct_delta}%)
              </span>
            )}
          </div>
          <div className="text-[11px] text-slate-500">
            {after.compliant_devices} compliant / {after.total_endpoints} total hosts
          </div>
        </div>

        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs text-slate-400">Outstanding Policy Violations</div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold text-amber-300">{after.total_policy_violations}</span>
            {sim.simulation_active && (
              <span className="text-xs font-mono text-emerald-400">
                (from {before.total_policy_violations}, {deltas.total_violations_delta})
              </span>
            )}
          </div>
          <div className="text-[11px] text-slate-500">Failed + Unknown applicable policy checks</div>
        </div>

        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs text-slate-400">Critical Risk Endpoints</div>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold text-red-400">{after.critical_devices}</span>
            {sim.simulation_active && (
              <span className="text-xs font-mono text-emerald-400">
                (from {before.critical_devices}, {deltas.critical_devices_delta})
              </span>
            )}
          </div>
          <div className="text-[11px] text-slate-500">
            {after.high_risk_endpoints} Critical + High severity devices
          </div>
        </div>
      </div>

      {/* Remediation Simulator Panel */}
      <section className="bg-[#0d1526] border border-sky-500/30 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <Wrench className="w-4 h-4 text-sky-400" /> Bulk Remediation Simulator
              {sim.simulation_active && (
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 font-medium">
                  {sim.remediated_endpoints_count} Endpoint(s) Simulated
                </span>
              )}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Simulate targeted hardening playbooks across fictional devices to quantify compliance and risk score improvements without altering the immutable baseline.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!sim.can_undo || simBusy}
              onClick={() => void handleUndo()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 border border-amber-500/30 text-xs font-medium cursor-pointer disabled:opacity-40"
            >
              <Undo2 className="w-3.5 h-3.5" /> Undo ({sim.undo_depth})
            </button>
            <button
              type="button"
              disabled={!sim.simulation_active || simBusy}
              onClick={() => void handleResetBaseline()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-600 text-xs font-medium cursor-pointer disabled:opacity-40"
            >
              <RotateCcw className="w-3.5 h-3.5" /> Restore Baseline
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="lg:col-span-2">
            <label className="block text-[11px] text-slate-400 mb-1">Simulated Remediation Playbook</label>
            <select
              value={bulkAction}
              onChange={(e) => setBulkAction(e.target.value)}
              aria-label="Simulated remediation playbook"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            >
              {BULK_ACTIONS.map((a) => (
                <option key={a.value} value={a.value}>
                  {a.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Target Department</label>
            <select
              value={bulkDept}
              onChange={(e) => setBulkDept(e.target.value)}
              aria-label="Target department for bulk simulation"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All 6 Departments</option>
              <option value="Engineering">Engineering</option>
              <option value="Finance">Finance</option>
              <option value="Human Resources">Human Resources</option>
              <option value="Marketing">Marketing</option>
              <option value="IT Operations">IT Operations</option>
              <option value="Executive Management">Executive Management</option>
            </select>
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Target OS Platform</label>
            <select
              value={bulkOs}
              onChange={(e) => setBulkOs(e.target.value)}
              aria-label="Target OS for bulk simulation"
              className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            >
              <option value="">All Operating Systems</option>
              <option value="Windows">Windows</option>
              <option value="macOS">macOS</option>
              <option value="Linux">Linux</option>
            </select>
          </div>

          <div className="flex flex-col justify-end gap-2">
            <label className="inline-flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={onlyNonCompliant}
                onChange={(e) => setOnlyNonCompliant(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-sky-500"
              />
              Non-compliant devices only
            </label>
            <button
              type="button"
              disabled={simBusy}
              onClick={() => void handleBulkSimulate()}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" /> Run Bulk Simulation
            </button>
          </div>
        </div>

        {/* Before vs After Diff Log when simulation active */}
        {sim.simulation_active && sim.modified_devices.length > 0 && (
          <div className="border border-emerald-500/30 bg-emerald-950/15 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-emerald-300 flex items-center gap-1.5">
                <Sparkles className="w-4 h-4" /> Top Simulated Device Improvements ({sim.remediated_endpoints_count} modified)
              </span>
              {sim.history[0] && (
                <span className="text-[11px] text-slate-400">
                  Latest action: <strong className="text-slate-200">{sim.history[0].action_summary}</strong> ({sim.history[0].scope})
                </span>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="text-slate-400 border-b border-slate-800">
                    <th className="py-1.5 pr-3">Device</th>
                    <th className="py-1.5 px-3">Department</th>
                    <th className="py-1.5 px-3">Risk Score (Before → After)</th>
                    <th className="py-1.5 px-3">Compliance %</th>
                    <th className="py-1.5 pl-3">Violations</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {sim.modified_devices.slice(0, 6).map((m) => (
                    <tr key={m.endpoint_id}>
                      <td className="py-2 pr-3 font-mono text-sky-300">{m.hostname}</td>
                      <td className="py-2 px-3 text-slate-300">{m.department}</td>
                      <td className="py-2 px-3 font-mono">
                        <span className="text-slate-400">{m.before_risk_score}</span>
                        <ArrowRight className="w-3 h-3 inline mx-1.5 text-emerald-400" />
                        <span className="text-emerald-300 font-bold">{m.after_risk_score}</span>
                        <span className="ml-1.5 text-[10px] text-emerald-400">(-{m.risk_reduction})</span>
                      </td>
                      <td className="py-2 px-3 font-mono">
                        <span className="text-slate-400">{m.before_compliance_pct}%</span>
                        <ArrowRight className="w-3 h-3 inline mx-1.5 text-emerald-400" />
                        <span className="text-emerald-300 font-bold">{m.after_compliance_pct}%</span>
                      </td>
                      <td className="py-2 pl-3 font-mono">
                        {m.before_violations} → <span className="text-emerald-300 font-bold">{m.after_violations}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* 8-Policy Compliance Matrix + Department Bar Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100">8-Control Policy Compliance Matrix</h2>
              <p className="text-xs text-slate-400">
                Pass, violation, unknown telemetry, and N/A/waived counts per policy control.
              </p>
            </div>
          </div>

          <div className="space-y-3">
            {data.control_matrix.map((item) => {
              const fixAction = CONTROL_TO_ACTION[item.control_key];
              return (
                <div key={item.control_key} className="bg-slate-900/70 border border-slate-800 rounded-xl p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <span className="font-semibold text-slate-100">{item.label}</span>
                      {!item.enforced && (
                        <span className="ml-2 text-[10px] px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-sky-500/30">
                          Waived by Policy
                        </span>
                      )}
                      <div className="text-[11px] text-slate-500">{item.description}</div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span className="font-mono font-bold text-slate-100">
                        {item.enforced ? `${item.pass_rate_pct}%` : 'Waived'}
                      </span>
                      {item.enforced && item.violation_count > 0 && fixAction && (
                        <button
                          type="button"
                          disabled={simBusy}
                          onClick={() => void handleBulkSimulate(fixAction)}
                          className="text-[11px] px-2.5 py-1 rounded-md bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 border border-sky-500/30 cursor-pointer"
                        >
                          Simulate Fix ({item.violation_count})
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full transition-all ${
                        !item.enforced
                          ? 'bg-sky-500/40'
                          : item.pass_rate_pct >= 85
                          ? 'bg-emerald-500'
                          : item.pass_rate_pct >= 70
                          ? 'bg-amber-400'
                          : 'bg-red-500'
                      }`}
                      style={{ width: `${item.enforced ? item.pass_rate_pct : 100}%` }}
                    />
                  </div>
                  <div className="flex flex-wrap gap-4 text-[11px] text-slate-400">
                    <span className="text-emerald-400">Pass: {item.passing_count}</span>
                    <span className="text-red-400">Fail: {item.failing_count}</span>
                    <span className="text-amber-300">Unknown: {item.unknown_count}</span>
                    <span>N/A: {item.not_applicable_count}</span>
                    {item.waived_count > 0 && <span className="text-sky-300">Waived: {item.waived_count}</span>}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Department Compliance Comparison Chart */}
        <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 flex flex-col justify-between space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Department Compliance Posture</h2>
            <p className="text-xs text-slate-400">Baseline vs current simulated compliance %</p>
          </div>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.department_breakdown} layout="vertical" margin={{ left: 10, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" domain={[0, 100]} stroke="#64748b" fontSize={11} />
                <YAxis type="category" dataKey="department" width={115} stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="baseline_avg_compliance_pct" name="Baseline %" fill="#475569" radius={[0, 4, 4, 0]} />
                <Bar dataKey="avg_compliance_pct" name="Current %" fill="#38bdf8" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="bg-purple-950/20 border border-purple-500/30 rounded-xl p-3 text-[11px] text-purple-200 leading-relaxed">
            {data.experimental_model_notice}
          </div>
        </div>
      </div>

      {/* Filterable Device Compliance & Explainable Risk Table */}
      <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Endpoint Compliance &amp; Risk Attribution</h2>
            <p className="text-xs text-slate-400">
              Click <strong className="text-purple-300">Why this score?</strong> on any endpoint for factor attribution, or simulate single-device remediation.
            </p>
          </div>

          <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search ID, host, user..."
                className="bg-slate-900 border border-slate-700 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 w-44"
              />
            </div>
            <select
              value={osFilter}
              onChange={(e) => {
                setOsFilter(e.target.value);
                setPage(1);
              }}
              aria-label="Filter compliance by OS"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All OS</option>
              <option value="Windows">Windows</option>
              <option value="macOS">macOS</option>
              <option value="Linux">Linux</option>
            </select>
            <select
              value={department}
              onChange={(e) => {
                setDepartment(e.target.value);
                setPage(1);
              }}
              aria-label="Filter compliance by department"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All Departments</option>
              <option value="Engineering">Engineering</option>
              <option value="Finance">Finance</option>
              <option value="Human Resources">Human Resources</option>
              <option value="Marketing">Marketing</option>
              <option value="IT Operations">IT Operations</option>
              <option value="Executive Management">Executive Management</option>
            </select>
            <select
              value={compliance}
              onChange={(e) => {
                setCompliance(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by compliance state"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All Compliance States</option>
              <option value="Non-Compliant">Non-Compliant</option>
              <option value="Partially Compliant">Partially Compliant</option>
              <option value="Compliant">Compliant</option>
            </select>
          </form>
        </div>

        {/* Mobile Stacked Compliance Cards */}
        <div className="space-y-3 md:hidden">
          {data.devices.items.map((ep) => (
            <div key={ep.endpoint_id} className="bg-slate-900/70 border border-slate-800 rounded-xl p-3.5 text-xs space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <button type="button" onClick={() => setSelectedDevice(ep)} className="text-left cursor-pointer">
                  <div className="font-semibold text-sky-300">{ep.hostname}</div>
                  <div className="text-[11px] font-mono text-slate-500">{ep.endpoint_id} • {ep.operating_system} • {ep.department}</div>
                </button>
                <span className={`px-2 py-0.5 rounded-full border text-[10px] font-medium shrink-0 ${COMP_BADGE[ep.compliance_status] || ''}`}>
                  {ep.compliance_status}
                </span>
              </div>
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-300">
                <span>Compliance: <strong>{ep.compliance_percentage}%</strong></span>
                <span>Violations: <strong>{ep.policy_violations ?? 0}</strong></span>
                <span className={RISK_TEXT[ep.risk_level] || ''}>Risk: {ep.risk_score}</span>
              </div>
              <div className="flex items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setWhyDevice(ep)}
                  className="flex-1 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-md bg-purple-500/15 text-purple-200 border border-purple-500/40 text-[11px] font-medium cursor-pointer"
                >
                  <HelpCircle className="w-3 h-3" /> Why this score?
                </button>
                {ep.compliance_status !== 'Compliant' && (
                  <button
                    type="button"
                    disabled={simBusy}
                    onClick={() => void handleSingleQuickFix(ep.endpoint_id)}
                    className="flex-1 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-md bg-sky-600 text-white text-[11px] font-medium cursor-pointer"
                  >
                    <CheckCircle2 className="w-3 h-3" /> Simulate Fix
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>

        <div className="overflow-x-auto hidden md:block">
          <table className="w-full text-xs text-left">
            <thead>
              <tr className="text-slate-400 border-b border-slate-800">
                <th className="py-2.5 pr-3">Device</th>
                <th className="py-2.5 px-3">OS / Category</th>
                <th className="py-2.5 px-3">Department</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Compliance</th>
                <th className="py-2.5 px-3">Violations</th>
                <th className="py-2.5 px-3">Risk Score</th>
                <th className="py-2.5 pl-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {data.devices.items.map((ep) => (
                <tr key={ep.endpoint_id} className="hover:bg-slate-900/50 transition-colors">
                  <td className="py-3 pr-3">
                    <button
                      type="button"
                      onClick={() => setSelectedDevice(ep)}
                      className="text-left cursor-pointer group"
                    >
                      <div className="font-semibold text-sky-300 group-hover:underline flex items-center gap-1.5">
                        {ep.hostname}
                        {ep.is_simulated_remediated && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                            Simulated
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500">{ep.endpoint_id}</div>
                    </button>
                  </td>
                  <td className="py-3 px-3 text-slate-300">
                    <div>{ep.operating_system}</div>
                    <div className="text-[11px] text-slate-500">{ep.device_category}</div>
                  </td>
                  <td className="py-3 px-3 text-slate-300">{ep.department}</td>
                  <td className="py-3 px-3">
                    <span className={`px-2 py-0.5 rounded-full border text-[11px] font-medium ${COMP_BADGE[ep.compliance_status] || ''}`}>
                      {ep.compliance_status}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-mono font-semibold text-slate-100">
                    {ep.compliance_percentage}%
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-200">{ep.policy_violations ?? 0}</td>
                  <td className={`py-3 px-3 font-mono ${RISK_TEXT[ep.risk_level] || 'text-slate-200'}`}>
                    {ep.risk_score} ({ep.risk_level})
                  </td>
                  <td className="py-3 pl-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => setWhyDevice(ep)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-purple-500/15 hover:bg-purple-500/25 text-purple-200 border border-purple-500/40 text-[11px] font-medium cursor-pointer"
                      >
                        <HelpCircle className="w-3 h-3" /> Why this score?
                      </button>
                      {ep.compliance_status !== 'Compliant' ? (
                        <button
                          type="button"
                          disabled={simBusy}
                          onClick={() => void handleSingleQuickFix(ep.endpoint_id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-sky-600/80 hover:bg-sky-500 text-white text-[11px] font-medium cursor-pointer"
                        >
                          <CheckCircle2 className="w-3 h-3" /> Simulate Fix
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setSelectedDevice(ep)}
                          className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-[11px] cursor-pointer"
                        >
                          Profile
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
          <span>
            Showing {(data.devices.page - 1) * data.devices.page_size + 1}–
            {Math.min(data.devices.page * data.devices.page_size, data.devices.total)} of {data.devices.total} endpoints
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Prev
            </button>
            <span className="font-mono text-slate-300">
              Page {data.devices.page} / {data.devices.total_pages}
            </span>
            <button
              type="button"
              disabled={page >= data.devices.total_pages}
              onClick={() => setPage((p) => Math.min(data.devices.total_pages, p + 1))}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </section>

      {selectedDevice && (
        <EndpointProfileDrawer
          device={selectedDevice}
          onClose={() => setSelectedDevice(null)}
          onDeviceUpdated={(updated) => setSelectedDevice(updated)}
          onSimulationUpdated={() => void loadCompliance()}
        />
      )}

      {whyDevice && (
        <ExplainableRiskModal device={whyDevice} onClose={() => setWhyDevice(null)} />
      )}
    </div>
  );
};
