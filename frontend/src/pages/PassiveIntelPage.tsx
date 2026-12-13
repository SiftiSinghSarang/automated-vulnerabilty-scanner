import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  Eye,
  FileCheck2,
  Globe,
  Info,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { PassiveAnalysisResult } from '../types';

const EXAMPLE_DOMAINS = ['google.com', 'github.com', 'python.org'];

const PROVENANCE_LABELS: Record<string, { text: string; cls: string }> = {
  passive_live: {
    text: 'Live Public DNS + CT Logs',
    cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  },
  passive_partial: {
    text: 'Partial Public OSINT',
    cls: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  },
  demo_fixture: {
    text: 'Offline Demo Fixture',
    cls: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  },
  passive_partial_or_offline: {
    text: 'Public OSINT Unavailable / Offline',
    cls: 'bg-slate-700/60 text-slate-300 border-slate-600',
  },
};

export const PassiveIntelPage: React.FC = () => {
  const [domainInput, setDomainInput] = useState('google.com');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<PassiveAnalysisResult | null>(null);
  const [history, setHistory] = useState<PassiveAnalysisResult[]>([]);

  const loadHistory = async () => {
    try {
      const rows = await api.listPassiveHistory();
      setHistory(rows);
      if (rows.length > 0 && !activeResult) {
        setActiveResult(rows[0]);
      }
    } catch {
      // Keep clean empty state if initial fetch fails
    }
  };

  useEffect(() => {
    void loadHistory();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.analyzePassiveDomain(domainInput.trim());
      setActiveResult(res);
      setHistory((prev) => [res, ...prev.filter((item) => item.id !== res.id)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passive analysis failed');
    } finally {
      setLoading(false);
    }
  };

  const provBadge = activeResult
    ? PROVENANCE_LABELS[activeResult.provenance] || {
        text: activeResult.provenance,
        cls: 'bg-slate-800 text-slate-300 border-slate-700',
      }
    : null;

  const dnsEntries = activeResult ? Object.entries(activeResult.dns_records || {}) : [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Passive Website Analysis (OSINT)</h1>
        <p className="text-sm text-slate-400 mt-1">
          Inspect public DNS records, Certificate Transparency logs, and contextual CVE intelligence for
          public domains without contacting or probing the target website.
        </p>
      </div>

      {/* Passive-Only Guardrail Banner */}
      <div className="bg-sky-950/30 border border-sky-500/30 rounded-xl p-4 flex items-start gap-3 text-xs text-sky-200 leading-relaxed">
        <Eye className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
        <div>
          <strong className="text-sky-300">Strictly Passive Reconnaissance:</strong> This module queries
          third-party public records (Google DNS-over-HTTPS, crt.sh Certificate Transparency logs, and
          NIST NVD) only. It performs <strong>zero port scans, zero HTTP requests to the target</strong>,
          and zero intrusive probing. Active assessments remain restricted to authorized local lab targets.
        </div>
      </div>

      {/* Domain Query Form */}
      <form
        onSubmit={handleAnalyze}
        className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3"
      >
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="Enter public domain (e.g., google.com)"
              required
              className="w-full bg-[#080d1a] border border-slate-700 rounded-lg pl-9 pr-3 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-sm font-semibold text-white cursor-pointer"
          >
            {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
            {loading ? 'Collecting Public Records...' : 'Analyze Public Domain'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Examples:</span>
          {EXAMPLE_DOMAINS.map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => setDomainInput(d)}
              className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-sky-300 cursor-pointer"
            >
              {d}
            </button>
          ))}
        </div>

        {error && (
          <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-3 flex items-center gap-2 text-sm text-red-300">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </form>

      {activeResult && (
        <div className="space-y-6">
          {/* Domain Overview Card */}
          <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs uppercase tracking-wider text-slate-400">Public Domain</div>
                <h2 className="text-xl font-bold text-slate-100 font-mono mt-0.5">
                  {activeResult.domain}
                </h2>
              </div>
              <div className="flex items-center gap-3">
                {provBadge && (
                  <span className={`text-xs px-3 py-1 rounded-full border ${provBadge.cls}`}>
                    {provBadge.text}
                  </span>
                )}
                <span className="text-xs text-slate-400">
                  {new Date(activeResult.analyzed_at).toLocaleString()}
                </span>
              </div>
            </div>
            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3 flex items-start gap-2 text-xs text-slate-300">
              <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>{activeResult.disclaimer}</span>
            </div>
          </div>

          {/* DNS & Certificate Transparency Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* DNS Records */}
            <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-4">
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <Server className="w-4 h-4 text-sky-400" />
                Public DNS Records
              </h3>
              <div className="space-y-3 max-h-96 overflow-y-auto pr-1">
                {dnsEntries.map(([rtype, records]) => (
                  <div key={rtype} className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="font-mono text-xs font-bold text-sky-400">{rtype}</span>
                      <span className="text-[11px] text-slate-400">{records.length} record(s)</span>
                    </div>
                    {records.length === 0 ? (
                      <div className="text-xs text-slate-500">None observed</div>
                    ) : (
                      <ul className="space-y-1">
                        {records.map((rec, idx) => (
                          <li
                            key={`${rtype}-${idx}`}
                            className="text-xs font-mono text-slate-200 break-all bg-[#070b14] px-2.5 py-1.5 rounded border border-slate-800/80"
                          >
                            {rec.value}
                            {rec.ttl !== null && (
                              <span className="text-slate-500 ml-2">(TTL {rec.ttl}s)</span>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Certificate Transparency */}
            <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-4">
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <FileCheck2 className="w-4 h-4 text-emerald-400" />
                Certificate Transparency (CT) Public Records
              </h3>

              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
                  <div className="text-lg font-bold text-slate-100">
                    {activeResult.certificate_summary.total_ct_records_sampled ?? 0}
                  </div>
                  <div className="text-[11px] text-slate-400">CT Logs Sampled</div>
                </div>
                <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
                  <div className="text-lg font-bold text-slate-100">
                    {activeResult.certificate_summary.observed_subdomains_count ?? 0}
                  </div>
                  <div className="text-[11px] text-slate-400">SANs / Names</div>
                </div>
                <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
                  <div className="text-lg font-bold text-slate-100">
                    {activeResult.certificate_summary.wildcard_certs_observed ?? 0}
                  </div>
                  <div className="text-[11px] text-slate-400">Wildcard Certs</div>
                </div>
              </div>

              {(activeResult.certificate_summary.distinct_issuers?.length ?? 0) > 0 && (
                <div>
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    Observed Certificate Authorities
                  </div>
                  <div className="space-y-1.5">
                    {activeResult.certificate_summary.distinct_issuers?.map((ca) => (
                      <div
                        key={ca.issuer}
                        className="flex items-center justify-between text-xs bg-slate-900/70 border border-slate-800 rounded px-3 py-1.5"
                      >
                        <span className="text-slate-200 truncate pr-3">{ca.issuer}</span>
                        <span className="font-mono text-sky-400 shrink-0">{ca.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(activeResult.certificate_summary.observed_subdomains_sample?.length ?? 0) > 0 && (
                <div>
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                    Public SAN / Subdomain Sample (CT Logs)
                  </div>
                  <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                    {activeResult.certificate_summary.observed_subdomains_sample?.map((name) => (
                      <span
                        key={name}
                        className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300"
                      >
                        {name}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Passive Observations & Recommendations */}
          <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-sky-400" />
                Passive Security Observations &amp; Recommendations
              </h3>
              <span className="text-xs px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30">
                Passive Observations — Not Confirmed Vulnerabilities
              </span>
            </div>

            <div className="space-y-3">
              {activeResult.observations.map((obs) => (
                <div
                  key={obs.observation_id}
                  className="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono text-xs text-sky-400">{obs.observation_id}</span>
                      <span className="text-sm font-semibold text-slate-100">{obs.title}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        {obs.classification}
                      </span>
                      <SeverityBadge severity={obs.severity} />
                    </div>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{obs.summary}</p>
                  <div className="text-xs font-mono text-emerald-300 bg-[#070b14] border border-slate-800 rounded px-3 py-2 break-all">
                    Evidence: {obs.evidence}
                  </div>
                  <div className="text-xs text-sky-200 bg-sky-950/20 border border-sky-500/20 rounded px-3 py-2">
                    <strong>Recommendation:</strong> {obs.recommendation}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Contextual Vulnerability Intelligence */}
          {activeResult.vulnerability_context.length > 0 && (
            <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3">
              <div>
                <h3 className="text-base font-semibold text-slate-100">
                  Contextual Public Vulnerability Intelligence (Reference Only)
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  General public TLS/transport CVE references from NIST NVD. Passive DNS/CT inspection does
                  not identify target server software versions or confirm applicability to {activeResult.domain}.
                </p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {activeResult.vulnerability_context.map((cve) => (
                  <div
                    key={cve.cve_id}
                    className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-sky-400">{cve.cve_id}</span>
                      <SeverityBadge severity={cve.severity} />
                    </div>
                    <p className="text-xs text-slate-300 line-clamp-3">{cve.description}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* History Strip */}
      {history.length > 1 && (
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Recent Passive Domain Lookups</h3>
          <div className="flex flex-wrap gap-2.5">
            {history.map((item) => (
              <button
                key={item.id}
                onClick={() => setActiveResult(item)}
                className={`px-3 py-2 rounded-lg border text-xs cursor-pointer ${
                  activeResult?.id === item.id
                    ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                    : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:border-slate-700'
                }`}
              >
                <span className="font-mono font-semibold">{item.domain}</span>{' '}
                <span className="text-slate-400">• {item.provenance}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
