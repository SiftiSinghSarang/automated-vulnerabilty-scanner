import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  ClipboardCheck,
  FileCog,
  FlaskConical,
  RefreshCw,
  RotateCcw,
  Save,
  SlidersHorizontal,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { NavPage } from '../components/Sidebar';
import { api } from '../services/api';
import type { PolicyManagerState } from '../types';

interface EndpointPoliciesPageProps {
  onNavigate: (page: NavPage) => void;
}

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

export const EndpointPoliciesPage: React.FC<EndpointPoliciesPageProps> = ({ onNavigate }) => {
  const [state, setState] = useState<PolicyManagerState | null>(null);
  const [controls, setControls] = useState<Record<string, boolean>>({});
  const [weights, setWeights] = useState<Record<string, number>>({ ...DEFAULT_WEIGHTS });
  const [inactiveDays, setInactiveDays] = useState(14);
  const [passThreshold, setPassThreshold] = useState(85);
  const [treatUnknown, setTreatUnknown] = useState(true);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const syncForm = (res: PolicyManagerState) => {
    setState(res);
    setControls({ ...res.active_policy.controls });
    setWeights({ ...res.active_policy.weights });
    setInactiveDays(res.active_policy.inactive_threshold_days);
    setPassThreshold(res.active_policy.compliance_pass_threshold);
    setTreatUnknown(res.active_policy.treat_unknown_as_risk);
  };

  const loadPolicies = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getEndpointPolicies();
      syncForm(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load policy manager');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadPolicies();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectProfile = async (profileId: string) => {
    setSaving(true);
    setStatusMessage(null);
    setError(null);
    try {
      const res = await api.applyEndpointPolicyProfile(profileId);
      syncForm(res);
      setStatusMessage(`Applied preset profile "${res.active_policy.profile_name}" across all 150 simulated endpoints.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to switch policy profile');
    } finally {
      setSaving(false);
    }
  };

  const handleApplyCustom = async () => {
    setSaving(true);
    setStatusMessage(null);
    setError(null);
    try {
      const res = await api.updateEndpointPolicies({
        controls,
        weights,
        inactive_threshold_days: inactiveDays,
        compliance_pass_threshold: passThreshold,
        treat_unknown_as_risk: treatUnknown,
      });
      syncForm(res);
      setStatusMessage(`Recalculated fleet posture under "${res.active_policy.profile_name}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to apply policy changes');
    } finally {
      setSaving(false);
    }
  };

  const handleResetDefaultWeights = () => {
    setWeights({ ...DEFAULT_WEIGHTS });
  };

  if (loading && !state) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin text-sky-400" />
        <span>Loading security policy profiles &amp; risk weight configuration...</span>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-6 text-red-200 text-sm">
        {error || 'Unable to load policy configuration.'}
      </div>
    );
  }

  const rawWeightSum = Object.values(weights).reduce((acc, val) => acc + Number(val || 0), 0);
  const complianceChartData = [
    { name: 'Compliant', count: state.fleet_impact.compliant_devices, fill: '#10b981' },
    { name: 'Partial', count: state.fleet_impact.partially_compliant_devices, fill: '#f59e0b' },
    { name: 'Non-Compliant', count: state.fleet_impact.non_compliant_devices, fill: '#ef4444' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-1.5">
            <span className="text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30">
              {state.simulated_label}
            </span>
            <span className="inline-flex items-center gap-1 text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30">
              <FlaskConical className="w-3 h-3" /> Experimental Risk Model
            </span>
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <FileCog className="w-6 h-6 text-sky-400" />
            Security Policy Manager
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Switch between enterprise policy profiles, toggle enforced endpoint controls, tune experimental risk weights, and observe fleet compliance impact in real time.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => onNavigate('endpoint-compliance')}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium cursor-pointer"
          >
            <ClipboardCheck className="w-4 h-4 text-sky-400" /> Open Compliance &amp; Simulator
          </button>
        </div>
      </div>

      {statusMessage && (
        <div className="bg-emerald-950/25 border border-emerald-500/40 rounded-xl p-3.5 text-xs text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusMessage}</span>
        </div>
      )}

      {error && (
        <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-3.5 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* 4 Policy Profile Cards */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Policy Baseline Profiles
          </h2>
          <span className="text-xs text-slate-400">
            Active: <strong className="text-sky-300">{state.active_policy.profile_name}</strong>
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {state.profiles.map((prof) => {
            const isActive = state.active_policy.profile_id === prof.profile_id;
            const enforcedCount = Object.values(prof.controls).filter(Boolean).length;
            return (
              <div
                key={prof.profile_id}
                className={`rounded-2xl p-4 border flex flex-col justify-between space-y-4 transition-colors ${
                  isActive
                    ? 'bg-sky-950/25 border-sky-500/60 shadow-lg shadow-sky-950/20'
                    : 'bg-[#0d1526] border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-bold text-slate-100">{prof.profile_name}</h3>
                    {isActive && (
                      <span className="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/20 text-sky-300 border border-sky-500/40 font-semibold">
                        Active
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{prof.description}</p>
                </div>

                <div className="space-y-3">
                  <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono border-t border-slate-800/80 pt-2.5">
                    <span>{enforcedCount}/8 policies</span>
                    <span>Pass ≥ {prof.compliance_pass_threshold}%</span>
                    <span>SLA {prof.inactive_threshold_days}d</span>
                  </div>
                  <button
                    type="button"
                    disabled={saving || isActive}
                    onClick={() => void handleSelectProfile(prof.profile_id)}
                    className={`w-full py-2 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
                      isActive
                        ? 'bg-sky-500/20 text-sky-300 border border-sky-500/30 cursor-default'
                        : 'bg-slate-800 hover:bg-sky-600 text-slate-200 hover:text-white border border-slate-700'
                    }`}
                  >
                    {isActive ? 'Currently Active' : `Activate ${prof.profile_name}`}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Main Editor Grid: Policy Controls + Risk Weights + Live Impact */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Left: 8 Policy Toggles + Thresholds */}
        <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">Configurable Security Policies (8)</h2>
          <div className="space-y-2.5">
            {state.control_catalog.map((ctrl) => {
              const checked = Boolean(controls[ctrl.key]);
              return (
                <label
                  key={ctrl.key}
                  className="flex items-start justify-between gap-3 bg-slate-900/70 border border-slate-800 rounded-xl p-3 cursor-pointer hover:border-slate-700"
                >
                  <div>
                    <div className="text-xs font-semibold text-slate-100">{ctrl.label}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">{ctrl.description}</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => setControls((prev) => ({ ...prev, [ctrl.key]: e.target.checked }))}
                    aria-label={`Toggle ${ctrl.label}`}
                    className="mt-1 h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 cursor-pointer shrink-0"
                  />
                </label>
              );
            })}
          </div>

          <div className="border-t border-slate-800 pt-4 space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Stale Check-In SLA (days)</label>
                <input
                  type="number"
                  min={1}
                  max={90}
                  value={inactiveDays}
                  onChange={(e) => setInactiveDays(Number(e.target.value) || 14)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Compliance Pass Bar (%)</label>
                <input
                  type="number"
                  min={50}
                  max={100}
                  value={passThreshold}
                  onChange={(e) => setPassThreshold(Number(e.target.value) || 85)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100 font-mono"
                />
              </div>
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={treatUnknown}
                onChange={(e) => setTreatUnknown(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-sky-500"
              />
              Penalize &apos;Unknown&apos; telemetry sensors at 50% uncertainty weight
            </label>
          </div>
        </section>

        {/* Center: Weighted Risk Model Tuning */}
        <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <SlidersHorizontal className="w-4 h-4 text-purple-400" /> Experimental Risk Weights
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Any positive distribution automatically normalizes to a 0–100 scale.
              </p>
            </div>
            <button
              type="button"
              onClick={handleResetDefaultWeights}
              className="inline-flex items-center gap-1 text-[11px] px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" /> Default
            </button>
          </div>

          <div className="space-y-3">
            {state.weight_catalog.map((wc) => {
              const rawVal = Number(weights[wc.key] ?? wc.default_weight);
              const normalizedPct = rawWeightSum > 0 ? ((rawVal / rawWeightSum) * 100).toFixed(1) : '0.0';
              return (
                <div key={wc.key} className="bg-slate-900/70 border border-slate-800 rounded-xl p-3 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-200">{wc.label}</span>
                    <div className="flex items-center gap-2 font-mono">
                      <span className="text-sky-300 font-bold">{rawVal}%</span>
                      {rawWeightSum !== 100 && (
                        <span className="text-[10px] text-purple-300">(Eff. {normalizedPct}%)</span>
                      )}
                    </div>
                  </div>
                  <input
                    type="range"
                    min={0}
                    max={50}
                    step={1}
                    value={rawVal}
                    aria-label={`${wc.label} weight slider`}
                    onChange={(e) => setWeights((prev) => ({ ...prev, [wc.key]: Number(e.target.value) }))}
                    className="w-full accent-sky-500 cursor-pointer"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500">
                    <span>{wc.description}</span>
                    <span className="shrink-0 ml-2">Default: {wc.default_weight}%</span>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs">
            <span className="text-slate-400">
              Configured Weight Total:{' '}
              <strong className={`font-mono ${rawWeightSum === 100 ? 'text-emerald-400' : 'text-amber-300'}`}>
                {rawWeightSum}%
              </strong>
            </span>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleApplyCustom()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold text-xs cursor-pointer disabled:opacity-50"
            >
              <Save className="w-3.5 h-3.5" /> Apply &amp; Recalculate
            </button>
          </div>
        </section>

        {/* Right: Live Recalculated Fleet Posture Impact */}
        <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Live Fleet Compliance Impact</h2>
              <p className="text-xs text-slate-400">
                Computed across all {state.fleet_impact.total_endpoints} synthetic endpoints under{' '}
                <strong className="text-sky-300">{state.active_policy.profile_name}</strong>.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3">
                <div className="text-slate-400">Overall Security Score</div>
                <div className="text-xl font-bold text-sky-400 mt-0.5">
                  {state.fleet_impact.overall_security_score}
                </div>
              </div>
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3">
                <div className="text-slate-400">Fleet Compliance %</div>
                <div className="text-xl font-bold text-emerald-400 mt-0.5">
                  {state.fleet_impact.avg_compliance_pct}%
                </div>
              </div>
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3">
                <div className="text-slate-400">Mean Risk Score</div>
                <div className="text-xl font-bold text-amber-300 mt-0.5">
                  {state.fleet_impact.avg_risk_score}
                </div>
              </div>
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3">
                <div className="text-slate-400">Policy Violations</div>
                <div className="text-xl font-bold text-red-400 mt-0.5">
                  {state.fleet_impact.total_policy_violations}
                </div>
              </div>
            </div>

            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={complianceChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Endpoints" radius={[6, 6, 0, 0]}>
                    {complianceChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="bg-purple-950/20 border border-purple-500/30 rounded-xl p-3.5 text-[11px] text-purple-200 leading-relaxed">
            {state.experimental_model_notice}
          </div>
        </section>
      </div>
    </div>
  );
};
