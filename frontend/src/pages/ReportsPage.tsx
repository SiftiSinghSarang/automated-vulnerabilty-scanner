import React, { useEffect, useState } from 'react';
import { Download, FileJson, FileSpreadsheet, FileText, RefreshCw } from 'lucide-react';
import { api } from '../services/api';
import type { AssessmentListItem, GeneratedReport } from '../types';

export const ReportsPage: React.FC = () => {
  const [reports, setReports] = useState<GeneratedReport[]>([]);
  const [assessments, setAssessments] = useState<AssessmentListItem[]>([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>('');
  const [customTitle, setCustomTitle] = useState('');
  const [generating, setGenerating] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [repList, assessList] = await Promise.all([
        api.listReports(),
        api.listAssessments(),
      ]);
      setReports(repList);
      setAssessments(assessList);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reports');
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleGenerate = async (format: 'pdf' | 'csv' | 'json') => {
    setError(null);
    setGenerating(format);
    try {
      const assessmentId = selectedAssessmentId ? Number(selectedAssessmentId) : undefined;
      const created = await api.generateReport(format, assessmentId, customTitle.trim() || undefined);
      setReports((prev) => [created, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report generation failed');
    } finally {
      setGenerating(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Security Assessment Reports &amp; Exports</h1>
        <p className="text-sm text-slate-400 mt-1">
          Generate executive-grade PDF reports with charts and remediation plans, or export structured CSV/JSON data.
        </p>
      </div>

      {/* Generator Card */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
              Report Scope
            </label>
            <select
              value={selectedAssessmentId}
              onChange={(e) => setSelectedAssessmentId(e.target.value)}
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3 py-2.5 text-sm text-slate-100"
            >
              <option value="">Consolidated Report (All Findings)</option>
              {assessments.map((a) => (
                <option key={a.id} value={String(a.id)}>
                  Assessment #{a.id} — {a.target} ({a.findings_count} findings)
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
              Custom Report Title (Optional)
            </label>
            <input
              type="text"
              value={customTitle}
              onChange={(e) => setCustomTitle(e.target.value)}
              placeholder="e.g., Q4 Lab Hardening Verification Report"
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-slate-100"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-3 pt-2">
          <button
            onClick={() => void handleGenerate('pdf')}
            disabled={generating !== null}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-sm font-medium text-white cursor-pointer"
          >
            {generating === 'pdf' ? (
              <RefreshCw className="w-4 h-4 animate-spin" />
            ) : (
              <FileText className="w-4 h-4" />
            )}
            Generate PDF Report
          </button>

          <button
            onClick={() => void handleGenerate('csv')}
            disabled={generating !== null}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-sm font-medium text-slate-100 border border-slate-700 cursor-pointer"
          >
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
            Export CSV Findings
          </button>

          <button
            onClick={() => void handleGenerate('json')}
            disabled={generating !== null}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-sm font-medium text-slate-100 border border-slate-700 cursor-pointer"
          >
            <FileJson className="w-4 h-4 text-amber-400" />
            Export JSON Data
          </button>
        </div>

        {error && <p className="text-sm text-red-400">{error}</p>}
      </div>

      {/* Previous Reports */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">Generated Report Archive</h2>
          <span className="text-xs text-slate-400">{reports.length} file(s)</span>
        </div>

        {reports.length === 0 ? (
          <div className="p-10 text-center text-slate-500 text-sm">
            No reports generated yet. Choose a format above to generate your first report.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/70">
            {reports.map((r) => (
              <div
                key={r.report_uid}
                className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 hover:bg-slate-800/30"
              >
                <div>
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-xs text-sky-400">{r.report_uid}</span>
                    <span className="text-xs uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                      {r.format}
                    </span>
                    <span className="text-sm font-medium text-slate-100">{r.title}</span>
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    Generated {new Date(r.created_at).toLocaleString()} •{' '}
                    {(r.file_size_bytes / 1024).toFixed(1)} KB
                  </div>
                </div>

                <a
                  href={r.download_url}
                  download={`${r.report_uid}.${r.format}`}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-sky-300 border border-slate-700"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download {r.format.toUpperCase()}
                </a>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
