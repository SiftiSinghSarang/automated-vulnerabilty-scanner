import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Cloud,
  Download,
  RefreshCw,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { FindingModal } from '../components/FindingModal';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { CloudAssessmentResult, CloudSampleInfo, Finding } from '../types';

export const CloudSecurityPage: React.FC = () => {
  const [samples, setSamples] = useState<CloudSampleInfo[]>([]);
  const [history, setHistory] = useState<CloudAssessmentResult[]>([]);
  const [activeResult, setActiveResult] = useState<CloudAssessmentResult | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const loadCloudData = async () => {
    try {
      const [sampleList, pastRuns] = await Promise.all([
        api.listCloudSamples(),
        api.listCloudAssessments(),
      ]);
      setSamples(sampleList);
      setHistory(pastRuns);
      if (pastRuns.length > 0 && !activeResult) {
        setActiveResult(pastRuns[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load cloud security data');
    }
  };

  useEffect(() => {
    void loadCloudData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleFileUpload = async (file: File | undefined) => {
    if (!file) return;
    setError(null);
    setUploading(true);
    try {
      const res = await api.assessCloudConfig(file);
      setActiveResult(res);
      setHistory((prev) => [res, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud config assessment failed');
    } finally {
      setUploading(false);
    }
  };

  const handleEvaluateSample = async (filename: string) => {
    setError(null);
    setUploading(true);
    try {
      const res = await fetch(api.getCloudSampleUrl(filename));
      if (!res.ok) throw new Error('Failed to fetch sample configuration');
      const blob = await res.blob();
      const file = new File([blob], filename, { type: 'application/json' });
      const assessed = await api.assessCloudConfig(file);
      setActiveResult(assessed);
      setHistory((prev) => [assessed, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sample assessment failed');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Cloud Security Configuration Assessment</h1>
        <p className="text-sm text-slate-400 mt-1">
          Analyze synthetic AWS JSON configurations against Least Privilege, S3 Public Access Block,
          encryption, and CloudTrail monitoring controls—no live AWS credentials required.
        </p>
      </div>

      {/* Upload + Sample Templates */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <UploadCloud className="w-5 h-5 text-sky-400" />
              Upload Synthetic AWS JSON Config
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Maximum size 1 MB. Strictly validated as UTF-8 JSON (.json only).
            </p>
          </div>

          <label className="mt-4 border-2 border-dashed border-slate-700 hover:border-sky-500/60 rounded-xl p-8 text-center cursor-pointer transition-colors bg-slate-900/40">
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleFileUpload(e.target.files?.[0])}
              className="hidden"
            />
            {uploading ? (
              <div className="flex flex-col items-center gap-2 text-sky-400 text-sm">
                <RefreshCw className="w-6 h-6 animate-spin" />
                Analyzing AWS configuration policies...
              </div>
            ) : (
              <div className="flex flex-col items-center gap-2 text-slate-300 text-sm">
                <Cloud className="w-8 h-8 text-sky-400" />
                <span className="font-medium">
                  Click to select synthetic AWS <code className="text-sky-300">.json</code> file
                </span>
                <span className="text-xs text-slate-500">
                  Evaluates S3 buckets, IAM policies, Security Groups, CloudTrail, and monitoring defaults
                </span>
              </div>
            )}
          </label>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-3">
          <h2 className="text-base font-semibold text-slate-100">
            Downloadable Sample AWS Configurations
          </h2>
          <p className="text-xs text-slate-400">
            Compare insecure vs hardened configurations to observe least-privilege and CIS control checks.
          </p>
          <div className="space-y-3 pt-1">
            {samples.map((s) => (
              <div
                key={s.filename}
                className="bg-slate-900/80 border border-slate-800 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-medium text-slate-100">{s.label}</div>
                  <div className="text-xs text-slate-400 mt-0.5">{s.description}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <a
                    href={api.getCloudSampleUrl(s.filename)}
                    download={s.filename}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700"
                  >
                    <Download className="w-3.5 h-3.5" />
                    JSON
                  </a>
                  <button
                    onClick={() => void handleEvaluateSample(s.filename)}
                    disabled={uploading}
                    className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-medium text-white cursor-pointer"
                  >
                    Analyze Now
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-4 flex items-center gap-2.5 text-sm text-red-300">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Active Cloud Result */}
      {activeResult && (
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                Configuration Results: {activeResult.filename}
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Account Label: {activeResult.account_label} • Assessed{' '}
                {new Date(activeResult.created_at).toLocaleString()}
              </p>
            </div>
            <div className="flex items-center gap-3 text-xs">
              <span className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">
                Total Checks: <strong>{activeResult.total_checks}</strong>
              </span>
              <span className="px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                Passed: <strong>{activeResult.passed_checks}</strong>
              </span>
              <span className="px-3 py-1.5 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300">
                Failed: <strong>{activeResult.failed_checks}</strong>
              </span>
            </div>
          </div>

          {activeResult.findings.length === 0 ? (
            <div className="py-8 text-center text-emerald-400 text-sm flex flex-col items-center gap-2">
              <CheckCircle2 className="w-8 h-8" />
              All evaluated AWS configuration checks passed! No misconfigurations detected.
            </div>
          ) : (
            <div className="space-y-2.5">
              {activeResult.findings.map((f) => (
                <button
                  key={f.id}
                  onClick={() => setSelectedFinding(f)}
                  className="w-full text-left flex items-center justify-between gap-4 bg-slate-900/70 hover:bg-slate-800/80 border border-slate-800 rounded-lg px-4 py-3 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100">{f.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5 truncate">
                      {f.category} • {f.evidence}
                    </div>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Past Runs Selector */}
      {history.length > 1 && (
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-3 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-400" />
            Previous Cloud Assessments
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {history.slice(0, 6).map((run) => (
              <button
                key={run.id}
                onClick={() => setActiveResult(run)}
                className={`text-left p-3 rounded-lg border cursor-pointer ${
                  activeResult?.id === run.id
                    ? 'bg-sky-500/10 border-sky-500/40'
                    : 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="text-sm font-medium text-slate-100 truncate">{run.filename}</div>
                <div className="text-xs text-slate-400 mt-1">
                  {run.passed_checks}/{run.total_checks} checks passed • {run.failed_checks} failed
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      <FindingModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
};
