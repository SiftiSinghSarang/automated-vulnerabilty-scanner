import React, { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Lock,
  Play,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { FindingModal } from '../components/FindingModal';
import { SeverityBadge } from '../components/SeverityBadge';
import type { NavPage } from '../components/Sidebar';
import { api } from '../services/api';
import type { AssessmentDetail, Finding } from '../types';

interface NewAssessmentPageProps {
  onNavigate: (page: NavPage) => void;
}

const DEMO_PRESETS = [
  { label: 'Demo Insecure Web App (8081)', target: 'http://lab-insecure-app.demo:8081', types: ['network', 'web'] },
  { label: 'Demo Hardened Web App (8082)', target: 'http://lab-hardened-app.demo:8082', types: ['network', 'web'] },
  { label: 'Demo TLS Lab Service (8444)', target: 'https://lab-tls-service.demo:8444', types: ['web', 'tls'] },
  { label: 'Test Scope Block (example.com)', target: 'https://example.com', types: ['web'] },
];

export const NewAssessmentPage: React.FC<NewAssessmentPageProps> = ({ onNavigate }) => {
  const [target, setTarget] = useState('http://lab-insecure-app.demo:8081');
  const [assetName, setAssetName] = useState('');
  const [selectedTypes, setSelectedTypes] = useState<string[]>(['network', 'web']);
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AssessmentDetail | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const toggleType = (mod: string) => {
    setSelectedTypes((prev) =>
      prev.includes(mod) ? prev.filter((item) => item !== mod) : [...prev, mod]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);

    if (selectedTypes.length === 0) {
      setError('Select at least one assessment module (Network, Web, or TLS).');
      return;
    }

    setRunning(true);
    try {
      const response = await api.createAssessment({
        target: target.trim(),
        assessment_types: selectedTypes,
        authorization_confirmed: authConfirmed,
        asset_name: assetName.trim() || undefined,
      });
      setResult(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assessment execution failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">New Authorized Assessment</h1>
        <p className="text-sm text-slate-400 mt-1">
          Execute non-intrusive checks against localhost or explicitly permitted laboratory targets.
        </p>
      </div>

      {/* Quick Presets */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
        <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2.5">
          Controlled Demo Lab Presets
        </div>
        <div className="flex flex-wrap gap-2.5">
          {DEMO_PRESETS.map((preset) => (
            <button
              key={preset.target}
              type="button"
              onClick={() => {
                setTarget(preset.target);
                setSelectedTypes(preset.types);
              }}
              className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-sky-300 cursor-pointer"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      <form
        onSubmit={handleSubmit}
        className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-5"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
              Authorized Target Host / URL
            </label>
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="http://lab-insecure-app.demo:8081"
              required
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
            />
            <p className="text-[11px] text-slate-500 mt-1.5">
              Simulated lab execution only. Public targets and metadata IPs (169.254.169.254) are rejected by SSRF scope guards.
            </p>
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
              Asset Label (Optional)
            </label>
            <input
              type="text"
              value={assetName}
              onChange={(e) => setAssetName(e.target.value)}
              placeholder="e.g., Local Insecure Demo App"
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2.5">
            Assessment Modules
          </label>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {[
              {
                id: 'network',
                title: 'Network Assessment',
                desc: 'Bounded TCP port inventory & service exposure checks',
              },
              {
                id: 'web',
                title: 'Web Configuration',
                desc: 'CSP, HSTS, XFO, cookies, server disclosure & HTTPS',
              },
              {
                id: 'tls',
                title: 'TLS & Certificate',
                desc: 'Expiration, SAN match, self-signed check, TLS version',
              },
            ].map((mod) => {
              const checked = selectedTypes.includes(mod.id);
              return (
                <label
                  key={mod.id}
                  className={`flex items-start gap-3 p-3.5 rounded-xl border cursor-pointer transition-colors ${
                    checked
                      ? 'bg-sky-500/10 border-sky-500/40'
                      : 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleType(mod.id)}
                    className="mt-1 accent-sky-500"
                  />
                  <div>
                    <div className="text-sm font-medium text-slate-100">{mod.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5">{mod.desc}</div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>

        <label className="flex items-start gap-3 p-4 rounded-xl bg-slate-900/80 border border-slate-700/80 cursor-pointer">
          <input
            type="checkbox"
            checked={authConfirmed}
            onChange={(e) => setAuthConfirmed(e.target.checked)}
            className="mt-0.5 accent-sky-500"
          />
          <div className="text-xs text-slate-300 leading-relaxed">
            <span className="font-semibold text-slate-100 inline-flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-sky-400" />
              Authorization Confirmation:
            </span>{' '}
            I confirm that this target is an explicitly authorized localhost or controlled laboratory asset
            owned or approved for defensive configuration assessment. (Enforced server-side.)
          </div>
        </label>

        {error && (
          <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-3.5 flex items-start gap-2.5 text-sm text-red-300">
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="flex items-center justify-between pt-2">
          <div className="text-xs text-slate-400">
            {running ? 'Executing defensive checks with conservative timeouts...' : 'Ready to run'}
          </div>
          <button
            type="submit"
            disabled={running}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-semibold cursor-pointer"
          >
            {running ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                Running Assessment...
              </>
            ) : (
              <>
                <Play className="w-4 h-4" />
                Start Assessment
              </>
            )}
          </button>
        </div>
      </form>

      {/* Assessment Results Summary */}
      {result && (
        <div className="bg-[#0f172a] border border-emerald-500/30 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <CheckCircle2 className="w-6 h-6 text-emerald-400" />
              <div>
                <h2 className="text-lg font-semibold text-slate-100">
                  Assessment #{result.id} Completed
                </h2>
                <p className="text-xs text-slate-400">
                  Target: {result.target} • Status: {result.status} • Duration: {result.duration_ms} ms
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              <button
                onClick={() => onNavigate('reports')}
                className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700 cursor-pointer"
              >
                Export Report
              </button>
              <button
                onClick={() => onNavigate('findings')}
                className="px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs text-white font-medium cursor-pointer"
              >
                Open Findings Table
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            {(['Critical', 'High', 'Medium', 'Low', 'Informational'] as const).map((sev) => (
              <div key={sev} className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
                <div className="text-xs text-slate-400">{sev}</div>
                <div className="text-xl font-bold text-slate-100 mt-1">
                  {result.summary?.severity_counts?.[sev] ?? 0}
                </div>
              </div>
            ))}
          </div>

          <div>
            <h3 className="text-sm font-semibold text-slate-200 mb-3 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-sky-400" />
              Findings Discovered ({result.findings.length})
            </h3>
            <div className="space-y-2">
              {result.findings.map((f) => (
                <button
                  key={f.id}
                  onClick={() => setSelectedFinding(f)}
                  className="w-full text-left flex items-center justify-between gap-4 bg-slate-900/70 hover:bg-slate-800/80 border border-slate-800 rounded-lg px-4 py-3 transition-colors cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100 truncate">{f.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      {f.finding_uid} • {f.category} • Confidence: {f.confidence}
                    </div>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      <FindingModal finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
};
