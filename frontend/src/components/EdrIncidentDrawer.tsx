import React, { useEffect, useState } from 'react';
import {
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  Eye,
  FileWarning,
  Layers,
  MessageSquarePlus,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  UserCheck,
  X,
} from 'lucide-react';
import { api } from '../services/api';
import type { EdrIncident } from '../types';

interface EdrIncidentDrawerProps {
  incident: EdrIncident | null;
  analysts: string[];
  onClose: () => void;
  onIncidentUpdated: (updated: EdrIncident) => void;
}

const SEV_BADGE: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
  Low: 'bg-blue-500/15 text-blue-300 border-blue-500/40',
  Informational: 'bg-slate-700/40 text-slate-300 border-slate-600',
};

const STAGE_DOT: Record<string, string> = {
  blue: 'bg-blue-500 border-blue-300',
  sky: 'bg-sky-500 border-sky-300',
  amber: 'bg-amber-500 border-amber-300',
  yellow: 'bg-yellow-500 border-yellow-300',
  orange: 'bg-orange-500 border-orange-300',
  purple: 'bg-purple-500 border-purple-300',
  emerald: 'bg-emerald-500 border-emerald-300',
};

export const EdrIncidentDrawer: React.FC<EdrIncidentDrawerProps> = ({
  incident,
  analysts,
  onClose,
  onIncidentUpdated,
}) => {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedAnalyst, setSelectedAnalyst] = useState(incident?.assigned_analyst || analysts[0] || 'S. Mercer (Tier-2 SOC)');
  const [noteInput, setNoteInput] = useState('');
  const [showRawEvents, setShowRawEvents] = useState(true);
  const [expandedStage, setExpandedStage] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  useEffect(() => {
    setSelectedAnalyst(incident?.assigned_analyst || analysts[0] || 'S. Mercer (Tier-2 SOC)');
  }, [incident?.incident_id, incident?.assigned_analyst, analysts]);

  if (!incident) return null;

  const triggerAction = async (action: string, extra?: { analyst?: string; note?: string }) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await api.performEdrAction(incident.incident_id, {
        action,
        analyst: extra?.analyst ?? selectedAnalyst,
        note: extra?.note,
      });
      onIncidentUpdated(updated);
      if (action === 'add_note') setNoteInput('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-end">
      <div
        role="dialog"
        aria-label={`EDR Incident ${incident.incident_id}`}
        className="w-full max-w-3xl h-full bg-[#0c1425] border-l border-slate-800 overflow-y-auto p-6 shadow-2xl space-y-6"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                {incident.incident_id}
              </span>
              <span className={`text-xs px-2.5 py-0.5 rounded-full border font-semibold ${SEV_BADGE[incident.severity] || SEV_BADGE.Medium}`}>
                {incident.severity}
              </span>
              <span className="text-xs px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-200 border border-slate-700 font-medium">
                Status: {incident.status}
              </span>
              {incident.isolated_endpoint && (
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/40 font-semibold">
                  Isolated (Simulated)
                </span>
              )}
              {incident.false_positive && (
                <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-slate-700 text-slate-300 border border-slate-600">
                  False Positive
                </span>
              )}
            </div>
            <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-sky-400 shrink-0" />
              {incident.title}
            </h2>
            <p className="text-xs text-slate-400">
              {incident.hostname} ({incident.endpoint_id}) • {incident.operating_system} • {incident.department} • Assigned Employee:{' '}
              <span className="text-slate-200">{incident.assigned_employee}</span>
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <a
              href={api.getEdrIncidentPdfUrl(incident.incident_id)}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
            >
              <Download className="w-3.5 h-3.5" /> PDF Report
            </a>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close incident timeline drawer"
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Educational disclaimer */}
        <div className="bg-sky-950/30 border border-sky-500/30 rounded-xl px-4 py-2.5 text-[11px] text-sky-200">
          Simulated Enterprise Environment — All response actions mutate only in-memory simulation state and never touch real devices, networks, or files.
        </div>

        {error && (
          <div className="bg-red-950/30 border border-red-500/40 rounded-xl px-4 py-2.5 text-xs text-red-200">
            {error}
          </div>
        )}

        {/* Simulated Incident Response Controls (All 8 Actions) */}
        <section className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-sky-400">
              Simulated Incident Response Actions
            </h3>
            <div className="flex items-center gap-2 text-xs">
              <select
                value={selectedAnalyst}
                onChange={(e) => setSelectedAnalyst(e.target.value)}
                aria-label="Select SOC analyst"
                className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-slate-200"
              >
                {analysts.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void triggerAction('assign_analyst', { analyst: selectedAnalyst })}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer disabled:opacity-50"
              >
                <UserCheck className="w-3.5 h-3.5 text-sky-400" /> Assign Analyst
              </button>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void triggerAction('acknowledge')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs cursor-pointer disabled:opacity-50"
            >
              <Eye className="w-3.5 h-3.5 text-sky-400" /> Acknowledge Alert
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void triggerAction('start_investigation')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600/80 hover:bg-sky-500 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" /> Start Investigation
            </button>
            {!incident.isolated_endpoint ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => void triggerAction('isolate_endpoint')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-orange-600/80 hover:bg-orange-500 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                <ShieldOff className="w-3.5 h-3.5" /> Simulate Endpoint Isolation
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void triggerAction('restore_endpoint')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600/80 hover:bg-emerald-500 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Restore Endpoint
              </button>
            )}
            <button
              type="button"
              disabled={busy}
              onClick={() => void triggerAction('quarantine_file')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-600/75 hover:bg-purple-500 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
            >
              <FileWarning className="w-3.5 h-3.5" /> Simulate File Quarantine
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void triggerAction('mark_false_positive')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-600 text-xs cursor-pointer disabled:opacity-50"
            >
              <Ban className="w-3.5 h-3.5 text-slate-400" /> Mark False Positive
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void triggerAction('resolve_incident')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
            >
              <CheckCircle2 className="w-3.5 h-3.5" /> Resolve Incident
            </button>
          </div>
        </section>

        {/* Correlation Rationale & Underlying Suppressed/Raw Events */}
        <section className="bg-slate-900/70 border border-slate-800 rounded-2xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-amber-400 flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" /> Alert Correlation &amp; Duplicate Suppression
            </h3>
            <span className="text-[11px] font-mono text-slate-400">
              {incident.raw_event_count} raw alert(s) • {incident.suppressed_duplicates} duplicate(s) suppressed
            </span>
          </div>
          <p className="text-xs text-slate-200 leading-relaxed">{incident.correlation_reason}</p>

          <button
            type="button"
            onClick={() => setShowRawEvents((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300 cursor-pointer"
          >
            {showRawEvents ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            {showRawEvents ? 'Hide' : 'Show'} Original Underlying Synthetic Events ({incident.raw_events.length})
          </button>

          {showRawEvents && (
            <div className="space-y-2 pt-1">
              {incident.raw_events.map((ev) => (
                <div key={ev.event_id} className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100">
                      <span className="font-mono text-sky-300 mr-2">{ev.event_id}</span>
                      {ev.title}
                    </span>
                    <span className={`px-2 py-0.5 rounded-full border text-[10px] ${SEV_BADGE[ev.severity] || SEV_BADGE.Medium}`}>
                      {ev.severity}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{ev.detail}</div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-500 pt-1">
                    <span>Artifact: {ev.artifact}</span>
                    <span>Event: {new Date(ev.timestamp).toLocaleString()} • Latency: {ev.detect_latency_minutes}m</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Interactive Chronological Investigation Timeline */}
        <section className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-sky-400" /> Chronological Investigation Timeline (7 Stages)
          </h3>
          <div className="relative pl-5 border-l-2 border-slate-800 space-y-3">
            {incident.timeline.map((st) => {
              const isExpanded = expandedStage === st.stage_key;
              const dotClass = st.completed ? STAGE_DOT[st.color] || 'bg-sky-500 border-sky-300' : 'bg-slate-800 border-slate-600';
              return (
                <div key={st.stage_key} className="relative">
                  <span className={`w-3 h-3 rounded-full border-2 absolute -left-[27px] top-3 ${dotClass}`} />
                  <button
                    type="button"
                    onClick={() => setExpandedStage(isExpanded ? null : st.stage_key)}
                    className={`w-full text-left rounded-xl p-3 border text-xs transition-colors cursor-pointer ${
                      st.completed
                        ? 'bg-slate-900/80 border-slate-700/80 hover:border-sky-500/40'
                        : 'bg-slate-900/30 border-slate-800/60 opacity-75'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100">{st.label}</span>
                      <span className="text-[11px] font-mono text-slate-400">
                        {st.timestamp ? new Date(st.timestamp).toLocaleString() : 'Pending stage'}
                      </span>
                    </div>
                    <p className={`text-slate-400 mt-1 ${isExpanded ? '' : 'line-clamp-1'}`}>{st.detail}</p>
                  </button>
                </div>
              );
            })}
          </div>
        </section>

        {/* Analyst Notes & Response Audit History */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Analyst Notes</h3>
            <div className="flex gap-2">
              <input
                type="text"
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Add investigation note..."
                className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100"
              />
              <button
                type="button"
                disabled={busy || !noteInput.trim()}
                onClick={() => void triggerAction('add_note', { note: noteInput })}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium cursor-pointer disabled:opacity-40"
              >
                <MessageSquarePlus className="w-3.5 h-3.5" /> Add
              </button>
            </div>
            <div className="space-y-2 max-h-40 overflow-y-auto text-xs">
              {incident.analyst_notes.length === 0 ? (
                <div className="text-slate-500 italic">No analyst notes logged yet.</div>
              ) : (
                incident.analyst_notes.map((n, idx) => (
                  <div key={`${n.timestamp}-${idx}`} className="bg-slate-950/60 border border-slate-800 rounded-lg p-2.5">
                    <div className="flex justify-between text-[10px] text-slate-500 font-mono">
                      <span>{n.author}</span>
                      <span>{new Date(n.timestamp).toLocaleTimeString()}</span>
                    </div>
                    <div className="text-slate-200 mt-1">{n.note}</div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Defensive Response History
            </h3>
            <div className="space-y-2 max-h-48 overflow-y-auto text-xs">
              {incident.response_history.length === 0 ? (
                <div className="text-slate-500 italic">Awaiting first analyst triage action.</div>
              ) : (
                [...incident.response_history].reverse().map((h, idx) => (
                  <div key={`${h.timestamp}-${idx}`} className="bg-slate-950/60 border border-slate-800 rounded-lg p-2.5">
                    <div className="flex justify-between text-[11px] font-semibold text-sky-300">
                      <span>{h.action}</span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {new Date(h.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{h.detail}</div>
                  </div>
                ))
              )}
            </div>
          </div>
        </section>

        {/* Recommendations */}
        <section className="bg-emerald-950/20 border border-emerald-500/30 rounded-xl p-4 space-y-2 text-xs">
          <div className="font-semibold text-emerald-300 flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4" /> Recommended Defensive Actions
          </div>
          <ul className="list-disc list-inside space-y-1 text-slate-200">
            {incident.recommendations.map((rec) => (
              <li key={rec}>{rec}</li>
            ))}
          </ul>
          {incident.quarantined_files.length > 0 && (
            <div className="pt-1 text-[11px] text-purple-300">
              Simulated Quarantined Artifacts: <span className="font-mono">{incident.quarantined_files.join(', ')}</span>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
