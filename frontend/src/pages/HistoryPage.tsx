import React, { useEffect, useState } from 'react';
import { ArrowRightLeft, History, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import type { AssessmentComparison, AssessmentListItem } from '../types';

export const HistoryPage: React.FC = () => {
  const [assessments, setAssessments] = useState<AssessmentListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [baselineId, setBaselineId] = useState<string>('');
  const [currentId, setCurrentId] = useState<string>('');
  const [comparison, setComparison] = useState<AssessmentComparison | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);

  const loadHistory = async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const rows = await api.listAssessments();
      setAssessments(rows);
      if (rows.length >= 2) {
        setBaselineId(String(rows[1].id));
        setCurrentId(String(rows[0].id));
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load assessment history');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadHistory();
  }, []);

  const handleCompare = async () => {
    if (!baselineId || !currentId) return;
    setCompareError(null);
    try {
      const res = await api.compareAssessments(Number(baselineId), Number(currentId));
      setComparison(res);
    } catch (err) {
      setCompareError(err instanceof Error ? err.message : 'Comparison failed');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Assessment History &amp; Comparison</h1>
          <p className="text-sm text-slate-400 mt-1">
            Audit past runs and compare baseline vs current assessments to track posture improvements.
          </p>
        </div>
        <button
          onClick={() => void loadHistory()}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-200 border border-slate-700 cursor-pointer"
        >
          <RefreshCw className="w-4 h-4" />
          Refresh
        </button>
      </div>

      {/* Historical Posture Comparison */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
          <ArrowRightLeft className="w-4 h-4 text-sky-400" />
          Compare Two Assessments
        </div>
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[220px]">
            <label className="block text-xs text-slate-400 mb-1">Baseline Assessment</label>
            <select
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
            >
              <option value="">Select baseline...</option>
              {assessments.map((a) => (
                <option key={a.id} value={String(a.id)}>
                  #{a.id} — {a.target} ({a.findings_count} findings)
                </option>
              ))}
            </select>
          </div>
          <div className="flex-1 min-w-[220px]">
            <label className="block text-xs text-slate-400 mb-1">Current Assessment</label>
            <select
              value={currentId}
              onChange={(e) => setCurrentId(e.target.value)}
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-200"
            >
              <option value="">Select current...</option>
              {assessments.map((a) => (
                <option key={a.id} value={String(a.id)}>
                  #{a.id} — {a.target} ({a.findings_count} findings)
                </option>
              ))}
            </select>
          </div>
          <button
            onClick={() => void handleCompare()}
            disabled={!baselineId || !currentId}
            className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-sm font-medium text-white cursor-pointer"
          >
            Compare Posture
          </button>
        </div>

        {compareError && <p className="text-xs text-red-400">{compareError}</p>}

        {comparison && (
          <div className="pt-3 border-t border-slate-800 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
              {Object.entries(comparison.severity_delta).map(([sev, delta]) => (
                <div key={sev} className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 min-w-0">
                  <div className="text-xs text-slate-400 truncate" title={`${sev} Delta`}>
                    {sev} Delta
                  </div>
                  <div
                    className={`text-lg font-bold mt-1 ${
                      delta > 0 ? 'text-red-400' : delta < 0 ? 'text-emerald-400' : 'text-slate-300'
                    }`}
                  >
                    {delta > 0 ? `+${delta}` : delta}
                  </div>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
              <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-3.5">
                <div className="font-semibold text-red-400 mb-2">
                  New Findings ({comparison.new_findings.length})
                </div>
                {comparison.new_findings.length === 0 ? (
                  <p className="text-slate-500">None</p>
                ) : (
                  <ul className="space-y-1 text-slate-300 list-disc list-inside">
                    {comparison.new_findings.map((t) => (
                      <li key={t}>{t}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-3.5">
                <div className="font-semibold text-emerald-400 mb-2">
                  Resolved / Not Present ({comparison.resolved_findings.length})
                </div>
                {comparison.resolved_findings.length === 0 ? (
                  <p className="text-slate-500">None</p>
                ) : (
                  <ul className="space-y-1 text-slate-300 list-disc list-inside">
                    {comparison.resolved_findings.map((t) => (
                      <li key={t}>{t}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-3.5">
                <div className="font-semibold text-slate-300 mb-2">
                  Persisting ({comparison.persisting_findings.length})
                </div>
                {comparison.persisting_findings.length === 0 ? (
                  <p className="text-slate-500">None</p>
                ) : (
                  <ul className="space-y-1 text-slate-400 list-disc list-inside">
                    {comparison.persisting_findings.map((t) => (
                      <li key={t}>{t}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {loadError && (
        <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-4 text-sm text-red-300">
          {loadError}
        </div>
      )}

      {/* History Table */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-10 text-center text-slate-400 text-sm">Loading assessment history...</div>
        ) : assessments.length === 0 ? (
          <div className="p-12 text-center text-slate-500 text-sm flex flex-col items-center">
            <History className="w-9 h-9 mb-2 text-slate-600" />
            No assessments recorded yet.
          </div>
        ) : (
          <>
            {/* Mobile Card Layout */}
            <div className="md:hidden divide-y divide-slate-800/70">
              {assessments.map((a) => {
                const sc = a.summary?.severity_counts || {};
                return (
                  <div key={a.id} className="p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-sky-400 font-semibold">#{a.id}</span>
                      <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                        {a.status}
                      </span>
                    </div>
                    <div className="font-medium text-sm text-slate-100 break-all">{a.target}</div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                      <span>{a.assessment_types.join(', ').toUpperCase()}</span>
                      <span>{a.duration_ms ?? 0} ms • {a.findings_count} findings</span>
                    </div>
                    <div className="flex flex-wrap gap-2 text-xs">
                      <span className="text-red-400">C:{sc.Critical ?? 0}</span>
                      <span className="text-orange-400">H:{sc.High ?? 0}</span>
                      <span className="text-yellow-300">M:{sc.Medium ?? 0}</span>
                      <span className="text-blue-400">L:{sc.Low ?? 0}</span>
                    </div>
                    <div className="text-[11px] text-slate-500">
                      {new Date(a.started_at).toLocaleString()}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Responsive Desktop Table */}
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900/90 border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3 py-3">ID</th>
                    <th className="px-3 py-3">Target Asset</th>
                    <th className="px-3 py-3">Modules</th>
                    <th className="px-3 py-3">Timestamp</th>
                    <th className="px-3 py-3">Duration</th>
                    <th className="px-3 py-3">Findings</th>
                    <th className="px-3 py-3">Severity</th>
                    <th className="px-3 py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {assessments.map((a) => {
                    const sc = a.summary?.severity_counts || {};
                    return (
                      <tr key={a.id} className="hover:bg-slate-800/40">
                        <td className="px-3 py-3 font-mono text-xs text-sky-400 whitespace-nowrap">
                          #{a.id}
                        </td>
                        <td className="px-3 py-3 font-medium text-slate-100 max-w-[220px] truncate" title={a.target}>
                          {a.target}
                        </td>
                        <td className="px-3 py-3 text-xs text-slate-300">
                          {a.assessment_types.join(', ').toUpperCase()}
                        </td>
                        <td className="px-3 py-3 text-xs text-slate-400 whitespace-nowrap">
                          {new Date(a.started_at).toLocaleDateString()}
                        </td>
                        <td className="px-3 py-3 text-xs text-slate-300 whitespace-nowrap">
                          {a.duration_ms ?? 0} ms
                        </td>
                        <td className="px-3 py-3 text-xs font-semibold text-slate-100">
                          {a.findings_count}
                        </td>
                        <td className="px-3 py-3 text-xs whitespace-nowrap space-x-1.5">
                          <span className="text-red-400">C:{sc.Critical ?? 0}</span>
                          <span className="text-orange-400">H:{sc.High ?? 0}</span>
                          <span className="text-yellow-300">M:{sc.Medium ?? 0}</span>
                          <span className="text-blue-400">L:{sc.Low ?? 0}</span>
                        </td>
                        <td className="px-3 py-3 whitespace-nowrap">
                          <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                            {a.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
