import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  Laptop,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
  XCircle,
} from 'lucide-react';
import type { EndpointDevice } from '../types';

interface EndpointProfileDrawerProps {
  device: EndpointDevice | null;
  onClose: () => void;
}

const STATE_BADGE: Record<string, { label: string; style: string; Icon: React.ComponentType<{ className?: string }> }> = {
  pass: {
    label: 'Compliant / Enabled',
    style: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    Icon: CheckCircle2,
  },
  fail: {
    label: 'Non-Compliant',
    style: 'bg-red-500/15 text-red-300 border-red-500/40',
    Icon: XCircle,
  },
  unknown: {
    label: 'Unknown Telemetry',
    style: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    Icon: HelpCircle,
  },
  not_applicable: {
    label: 'Not Applicable',
    style: 'bg-slate-700/40 text-slate-300 border-slate-600/60',
    Icon: MinusCircle,
  },
};

const RISK_STYLE: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
  Low: 'bg-blue-500/15 text-blue-300 border-blue-500/40',
  Minimal: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
};

export const EndpointProfileDrawer: React.FC<EndpointProfileDrawerProps> = ({ device, onClose }) => {
  if (!device) return null;

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-end">
      <div
        role="dialog"
        aria-label={`Device Profile ${device.hostname}`}
        className="w-full max-w-2xl h-full bg-[#0d1526] border-l border-slate-800 overflow-y-auto p-6 shadow-2xl space-y-6"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <div className="flex flex-wrap items-center gap-2 mb-2">
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                {device.endpoint_id}
              </span>
              <span className={`text-xs px-2.5 py-0.5 rounded-full border font-semibold ${RISK_STYLE[device.risk_level] || RISK_STYLE.Low}`}>
                {device.risk_level} Risk ({device.risk_score}/100)
              </span>
              <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30 font-medium">
                Simulated Enterprise Environment
              </span>
            </div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              <Laptop className="w-5 h-5 text-sky-400 shrink-0" />
              {device.hostname}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              {device.os_version} • {device.device_category} • {device.department}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close device profile"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Device & Telemetry Summary */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-3">
            <div className="text-slate-400 flex items-center gap-1">
              <User className="w-3.5 h-3.5 text-sky-400" /> Assigned User
            </div>
            <div className="text-slate-100 font-semibold mt-1 truncate" title={device.assigned_employee}>
              {device.assigned_employee}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-3">
            <div className="text-slate-400">Compliance</div>
            <div
              className={`text-base font-bold mt-0.5 ${
                device.compliance_percentage >= 85
                  ? 'text-emerald-400'
                  : device.compliance_percentage >= 65
                  ? 'text-yellow-300'
                  : 'text-red-400'
              }`}
            >
              {device.compliance_percentage}%
            </div>
            <div className="text-[11px] text-slate-500">
              {device.passed_checks}/{device.applicable_checks} applicable
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-3">
            <div className="text-slate-400">Protection Status</div>
            <div
              className={`text-sm font-semibold mt-1 ${
                device.protection_status === 'Protected'
                  ? 'text-emerald-400'
                  : device.protection_status === 'At Risk'
                  ? 'text-amber-300'
                  : 'text-red-400'
              }`}
            >
              {device.protection_status}
            </div>
          </div>
          <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-3">
            <div className="text-slate-400 flex items-center gap-1">
              <Clock className="w-3.5 h-3.5 text-sky-400" /> Check-In
            </div>
            <div className="text-slate-100 font-semibold mt-1">
              {device.online_status}
              {device.is_inactive && (
                <span className="ml-1 text-[10px] text-amber-300">({device.days_inactive}d)</span>
              )}
            </div>
            <div className="text-[10px] text-slate-500 font-mono">
              {new Date(device.last_checkin).toLocaleDateString()}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="text-slate-400">Administrative Privilege Classification:</span>
          <span
            className={`font-semibold px-2.5 py-0.5 rounded border ${
              device.admin_privilege.includes('Domain') || device.admin_privilege.includes('Local Admin')
                ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
            }`}
          >
            {device.admin_privilege}
          </span>
        </div>

        {/* OS-Specific Protection Controls */}
        <section className="space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-sky-400">
            {device.operating_system}-Specific Security Controls
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {device.os_controls.map((ctrl) => {
              const meta = STATE_BADGE[ctrl.state] || STATE_BADGE.unknown;
              const Icon = meta.Icon;
              return (
                <div
                  key={ctrl.name}
                  className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">{ctrl.name}</span>
                    <span className={`inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full border ${meta.style}`}>
                      <Icon className="w-3 h-3" />
                      {ctrl.status}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">{ctrl.detail}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Compliance Checklist */}
        <section className="space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Policy Compliance Checklist
          </h3>
          <div className="border border-slate-800 rounded-xl divide-y divide-slate-800/80 overflow-hidden bg-slate-900/50">
            {device.compliance_checklist.map((item) => {
              const meta = STATE_BADGE[item.state] || STATE_BADGE.unknown;
              const Icon = meta.Icon;
              return (
                <div key={item.control} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{item.control}</div>
                    <div className="text-[11px] text-slate-500">{item.description}</div>
                  </div>
                  <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full border shrink-0 font-medium ${meta.style}`}>
                    <Icon className="w-3 h-3" />
                    {item.status}
                  </span>
                </div>
              );
            })}
          </div>
        </section>

        {/* Risk Factor Breakdown */}
        <section className="space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-400 flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5" /> Risk Factor Breakdown ({device.risk_factors.length})
          </h3>
          {device.risk_factors.length === 0 ? (
            <div className="bg-emerald-500/10 border border-emerald-500/30 rounded-lg p-3.5 text-xs text-emerald-300">
              No active risk factors recorded. All applicable posture controls are passing.
            </div>
          ) : (
            <div className="space-y-2">
              {device.risk_factors.map((rf) => (
                <div
                  key={rf.factor}
                  className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 flex items-start justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="font-semibold text-slate-100">{rf.factor}</div>
                    <div className="text-slate-400 mt-0.5">{rf.detail}</div>
                  </div>
                  <span className={`px-2 py-0.5 rounded border font-mono shrink-0 ${RISK_STYLE[rf.severity] || RISK_STYLE.Medium}`}>
                    +{rf.points} pts
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Historical Synthetic Events */}
        <section className="space-y-2.5">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Historical Synthetic Security Events
          </h3>
          <div className="space-y-2">
            {device.recent_events.map((ev) => (
              <div
                key={ev.event_id}
                className="bg-slate-900/70 border border-slate-800 rounded-lg p-3 text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-slate-100 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    {ev.title}
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    {new Date(ev.timestamp).toLocaleString()}
                  </span>
                </div>
                <p className="text-slate-400">{ev.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Defensive Security Recommendations */}
        <section className="space-y-2.5 pb-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5" /> Defensive Security Recommendations
          </h3>
          <ul className="space-y-2 bg-emerald-950/20 border border-emerald-500/30 rounded-xl p-4 text-xs text-slate-200 list-disc list-inside">
            {device.recommendations.map((rec) => (
              <li key={rec}>{rec}</li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
};
