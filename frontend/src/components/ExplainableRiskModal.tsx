import React, { useEffect } from 'react';
import {
  CheckCircle2,
  FlaskConical,
  HelpCircle,
  MinusCircle,
  ShieldAlert,
  SlidersHorizontal,
  X,
  XCircle,
} from 'lucide-react';
import type { EndpointDevice } from '../types';

interface ExplainableRiskModalProps {
  device: EndpointDevice | null;
  onClose: () => void;
}

const STATUS_META: Record<
  string,
  {
    label: string;
    badge: string;
    bar: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  fail: {
    label: 'Confirmed Violation',
    badge: 'bg-red-500/15 text-red-300 border-red-500/40',
    bar: 'bg-red-500',
    Icon: XCircle,
  },
  unknown: {
    label: 'Unknown Telemetry (Uncertainty Penalty)',
    badge: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    bar: 'bg-amber-400',
    Icon: HelpCircle,
  },
  pass: {
    label: 'Compliant / No Risk',
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    bar: 'bg-emerald-500',
    Icon: CheckCircle2,
  },
  not_applicable: {
    label: 'Not Applicable (Excluded)',
    badge: 'bg-slate-700/40 text-slate-300 border-slate-600/60',
    bar: 'bg-slate-600',
    Icon: MinusCircle,
  },
  waived: {
    label: 'Waived by Policy (Excluded)',
    badge: 'bg-sky-500/10 text-sky-300 border-sky-500/30',
    bar: 'bg-sky-500/50',
    Icon: MinusCircle,
  },
};

export const ExplainableRiskModal: React.FC<ExplainableRiskModalProps> = ({ device, onClose }) => {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  if (!device || !device.risk_breakdown) return null;
  const bd = device.risk_breakdown;

  return (
    <div className="fixed inset-0 z-[60] bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
      <div
        role="dialog"
        aria-label={`Explainable Risk Breakdown ${device.hostname}`}
        className="w-full max-w-3xl max-h-[90vh] overflow-y-auto bg-[#0c1425] border border-slate-700 rounded-2xl shadow-2xl p-6 space-y-5"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                {device.endpoint_id}
              </span>
              <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30 font-medium">
                Simulated Enterprise Environment
              </span>
              <span className="inline-flex items-center gap-1 text-[11px] px-2.5 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 font-medium">
                <FlaskConical className="w-3 h-3" /> Experimental Risk Model
              </span>
            </div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-sky-400 shrink-0" />
              Why This Risk Score? — {device.hostname}
            </h2>
            <p className="text-xs text-slate-400">
              Evaluated under <span className="text-slate-200 font-medium">{bd.profile_name}</span> • Normalized{' '}
              <span className="font-mono text-slate-200">0–100</span> across{' '}
              <span className="font-mono text-slate-200">{bd.applicable_weight_sum}%</span> applicable factor weight.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close explainable risk modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Experimental disclaimer */}
        <div className="bg-purple-950/25 border border-purple-500/30 rounded-xl p-3.5 text-xs text-purple-200 flex items-start gap-2.5">
          <SlidersHorizontal className="w-4 h-4 text-purple-400 shrink-0 mt-0.5" />
          <div>{bd.experimental_model_notice}</div>
        </div>

        {/* Score Attribution Summary Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-slate-400">Normalized Risk Score</div>
            <div className="text-2xl font-bold text-slate-100 mt-1">
              {bd.normalized_score}
              <span className="text-xs font-normal text-slate-500"> / 100</span>
            </div>
            <div className="text-[11px] text-sky-400 font-semibold mt-0.5">
              {bd.risk_level} Severity
              {device.baseline_risk_score !== null &&
                device.baseline_risk_score !== undefined &&
                device.is_simulated_remediated && (
                  <span className="ml-1 text-emerald-400">
                    (Baseline: {device.baseline_risk_score})
                  </span>
                )}
            </div>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-slate-400">Confirmed Violations</div>
            <div className="text-2xl font-bold text-red-400 mt-1">+{bd.confirmed_risk_points}</div>
            <div className="text-[11px] text-slate-400 mt-0.5">{bd.fail_count} failing factor(s) (100% weight)</div>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-slate-400">Unknown Telemetry</div>
            <div className="text-2xl font-bold text-amber-300 mt-1">+{bd.unknown_risk_points}</div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              {bd.unknown_count} sensor(s) × {Math.round(bd.unknown_penalty_ratio * 100)}% uncertainty
            </div>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5">
            <div className="text-slate-400">Excluded / Passing</div>
            <div className="text-2xl font-bold text-emerald-400 mt-1">{bd.pass_count}</div>
            <div className="text-[11px] text-slate-400 mt-0.5">
              {bd.not_applicable_count} N/A • {bd.waived_count} Waived (0 pts)
            </div>
          </div>
        </div>

        {/* Visual Stacked Contribution Bar */}
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">Cumulative Risk Composition (0–100 Scale)</span>
            <span className="font-mono text-slate-400">
              {bd.confirmed_risk_points} confirmed + {bd.unknown_risk_points} unknown = {bd.normalized_score}
            </span>
          </div>
          <div className="w-full h-4 rounded-full bg-slate-800 overflow-hidden flex">
            {bd.factors
              .filter((f) => f.contribution_points > 0)
              .map((f) => {
                const meta = STATUS_META[f.status] || STATUS_META.fail;
                return (
                  <div
                    key={f.factor_key}
                    style={{ width: `${Math.max(1, f.contribution_points)}%` }}
                    className={`${meta.bar} border-r border-[#0c1425] transition-all`}
                    title={`${f.label}: +${f.contribution_points} pts (${f.evidence})`}
                  />
                );
              })}
          </div>
          <div className="flex flex-wrap gap-3 pt-1 text-[11px] text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-red-500 inline-block" /> Confirmed Failure
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-amber-400 inline-block" /> Unknown Telemetry Uncertainty
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-slate-800 border border-slate-600 inline-block" /> Safe Margin / Passing
            </span>
          </div>
        </div>

        {/* Factor-by-Factor Explainable Table */}
        <div className="space-y-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Factor-by-Factor Weight &amp; Telemetry Attribution (8 Experimental Factors)
          </h3>
          <div className="border border-slate-800 rounded-xl divide-y divide-slate-800/80 overflow-hidden bg-slate-900/40">
            {bd.factors.map((f) => {
              const meta = STATUS_META[f.status] || STATUS_META.unknown;
              const Icon = meta.Icon;
              const pctOfEffective = f.effective_weight_pct > 0 ? Math.min(100, (f.contribution_points / f.effective_weight_pct) * 100) : 0;
              return (
                <div key={f.factor_key} className="p-3.5 space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-100 flex items-center gap-2">
                        {f.label}
                        <span className="text-[11px] font-mono text-slate-400">
                          (Policy Weight: {f.configured_weight_pct}%
                          {f.effective_weight_pct > 0 && f.effective_weight_pct !== f.configured_weight_pct
                            ? ` → Eff. ${f.effective_weight_pct}%`
                            : ''}
                          )
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{f.evidence}</div>
                    </div>
                    <div className="flex items-center gap-2.5 shrink-0">
                      <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full border text-[11px] font-medium ${meta.badge}`}>
                        <Icon className="w-3 h-3" />
                        {meta.label}
                      </span>
                      <span className="font-mono font-bold text-slate-100 w-16 text-right">
                        +{f.contribution_points}
                      </span>
                    </div>
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                    <div className={`h-full ${meta.bar}`} style={{ width: `${pctOfEffective}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};
