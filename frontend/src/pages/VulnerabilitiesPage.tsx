import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Database,
  ExternalLink,
  Globe,
  Info,
  PackageSearch,
  RefreshCw,
  Search,
} from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { SoftwareCveMatchResult, VulnerabilitySearchResult } from '../types';

const SOURCE_BADGES: Record<string, { label: string; style: string }> = {
  simulated_demo: {
    label: 'Simulated Demo Dataset',
    style: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  },
  nvd_live: {
    label: 'Simulated NIST NVD Mirror',
    style: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  },
  local_cache: {
    label: 'Local Demo Cache',
    style: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  },
  demo_fixture: {
    label: 'Offline Demo Fixture',
    style: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  },
};

export const VulnerabilitiesPage: React.FC = () => {
  const [mode, setMode] = useState<'search' | 'version'>('search');
  const [query, setQuery] = useState('');
  const [forceRefresh, setForceRefresh] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<VulnerabilitySearchResult | null>(null);

  const [productInput, setProductInput] = useState('OpenSSL');
  const [versionInput, setVersionInput] = useState('3.0.2');
  const [matching, setMatching] = useState(false);
  const [matchError, setMatchError] = useState<string | null>(null);
  const [matchData, setMatchData] = useState<SoftwareCveMatchResult | null>(null);

  const runSearch = async (q: string, refresh = false) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.searchVulnerabilities(q, refresh);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to query vulnerability intelligence');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void runSearch('');
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runSearch(query, forceRefresh);
  };

  const runVersionMatch = async (prod = productInput, ver = versionInput) => {
    if (!prod.trim()) return;
    setMatching(true);
    setMatchError(null);
    try {
      const res = await api.matchSoftwareCves(prod.trim(), ver.trim());
      setMatchData(res);
    } catch (err) {
      setMatchError(err instanceof Error ? err.message : 'Software version CVE matching failed');
    } finally {
      setMatching(false);
    }
  };

  const handleMatchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runVersionMatch();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Vulnerability Intelligence (NIST NVD)</h1>
          <p className="text-sm text-slate-400 mt-1">
            Research official CVE advisories, CVSS scores, and software-version candidate matching with backport disclaimers.
          </p>
        </div>

        <div className="inline-flex rounded-xl bg-slate-900 border border-slate-800 p-1">
          <button
            type="button"
            onClick={() => setMode('search')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
              mode === 'search' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Search className="w-3.5 h-3.5" />
            CVE / Keyword Lookup
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('version');
              if (!matchData) void runVersionMatch();
            }}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
              mode === 'version' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <PackageSearch className="w-3.5 h-3.5" />
            Software Version Matcher
          </button>
        </div>
      </div>

      {mode === 'version' && (
        <div className="space-y-4">
          <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-4 flex items-start gap-3 text-xs text-amber-200 leading-relaxed">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong>False-Positive Protection Notice:</strong> Software banner matching identifies{' '}
              <em>potential historical CVE candidates</em> only. Linux distributions (Debian/Ubuntu/Alpine/RHEL) frequently backport security fixes without bumping upstream version strings; confirm exact package patch revisions before treating matches as confirmed vulnerabilities.
            </div>
          </div>

          <form
            onSubmit={handleMatchSubmit}
            className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-3"
          >
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="text-slate-400 self-center">Quick Presets:</span>
              {[
                { p: 'OpenSSL', v: '3.0.2' },
                { p: 'xz', v: '5.6.0' },
                { p: 'OpenSSH', v: '9.2p1' },
                { p: 'Werkzeug', v: '3.0.1' },
              ].map((preset) => (
                <button
                  key={`${preset.p}-${preset.v}`}
                  type="button"
                  onClick={() => {
                    setProductInput(preset.p);
                    setVersionInput(preset.v);
                    void runVersionMatch(preset.p, preset.v);
                  }}
                  className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 cursor-pointer"
                >
                  {preset.p} {preset.v}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input
                type="text"
                value={productInput}
                onChange={(e) => setProductInput(e.target.value)}
                placeholder="Product (e.g., OpenSSL, OpenSSH, xz)"
                required
                className="bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
              />
              <input
                type="text"
                value={versionInput}
                onChange={(e) => setVersionInput(e.target.value)}
                placeholder="Version (e.g., 3.0.2, 9.2p1)"
                className="bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2 text-sm font-mono text-slate-100 focus:outline-none focus:border-sky-500"
              />
              <button
                type="submit"
                disabled={matching}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-sm font-medium text-white cursor-pointer"
              >
                {matching ? <RefreshCw className="w-4 h-4 animate-spin" /> : <PackageSearch className="w-4 h-4" />}
                Match Software Version
              </button>
            </div>
          </form>

          {matchError && (
            <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-4 text-sm text-red-300">
              {matchError}
            </div>
          )}

          {matchData && (
            <div className="space-y-3">
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
                <span>
                  Normalized Query: <code className="text-sky-300">{matchData.normalized_query}</code> •{' '}
                  {matchData.total_matches} potential advisory candidate(s) found
                </span>
                <span className="px-2.5 py-0.5 rounded-full border bg-slate-800 text-slate-200 border-slate-700">
                  Source: {SOURCE_BADGES[matchData.source_summary]?.label || matchData.source_summary}
                </span>
              </div>

              {matchData.matches.length === 0 ? (
                <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-8 text-center text-slate-400 text-sm">
                  No historical CVE advisories matched this software product keyword.
                </div>
              ) : (
                matchData.matches.map((m) => (
                  <div
                    key={m.cve_id}
                    className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="font-mono text-base font-bold text-sky-400">{m.cve_id}</span>
                        <SeverityBadge severity={m.severity} />
                        {m.cvss_score !== null && (
                          <span className="text-xs font-semibold px-2.5 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700">
                            CVSS: {m.cvss_score}
                          </span>
                        )}
                        <span
                          className={`text-xs px-2.5 py-0.5 rounded-full border font-semibold ${
                            m.confidence === 'Medium'
                              ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                              : 'bg-slate-700/50 text-slate-300 border-slate-600'
                          }`}
                        >
                          Confidence: {m.confidence}
                        </span>
                      </div>
                      <span className="text-[11px] px-2.5 py-0.5 rounded bg-amber-950/60 text-amber-200 border border-amber-800/60">
                        {m.verification_status}
                      </span>
                    </div>
                    <p className="text-xs text-sky-300/90">{m.match_reason}</p>
                    <p className="text-sm text-slate-200 leading-relaxed">{m.description}</p>
                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-slate-400">
                      <span>Published: {m.published_date ? m.published_date.slice(0, 10) : 'N/A'}</span>
                      <div className="flex gap-3">
                        {m.references.slice(0, 3).map((url) => (
                          <a
                            key={url}
                            href={url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-sky-400 hover:underline"
                          >
                            <ExternalLink className="w-3 h-3" />
                            Advisory
                          </a>
                        ))}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      )}

      {mode === 'search' && (
        <>
      <form
        onSubmit={handleSubmit}
        className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 flex flex-wrap items-center gap-3"
      >
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search CVE ID (e.g., CVE-2024-3094) or keyword (e.g., openssl, apache)..."
            className="w-full bg-[#080d1a] border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
          />
        </div>
        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer px-2">
          <input
            type="checkbox"
            checked={forceRefresh}
            onChange={(e) => setForceRefresh(e.target.checked)}
            className="accent-sky-500"
          />
          Refresh Simulated NVD Mirror
        </label>
        <button
          type="submit"
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-sm font-medium text-white cursor-pointer"
        >
          {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
          Search CVEs
        </button>
      </form>

      {error && (
        <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {data && (
        <div className="space-y-4">
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-xs text-slate-300">
              <Info className="w-4 h-4 text-sky-400 shrink-0" />
              <span>{data.notice}</span>
            </div>
            <div className="flex items-center gap-2">
              <Database className="w-3.5 h-3.5 text-slate-400" />
              <span className="text-xs text-slate-400">
                Provenance:{' '}
                <strong className="text-slate-200">
                  {SOURCE_BADGES[data.source_summary]?.label || data.source_summary}
                </strong>
              </span>
            </div>
          </div>

          {data.items.length === 0 ? (
            <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-10 text-center text-slate-500 text-sm">
              No CVE entries matched your search query.
            </div>
          ) : (
            <div className="space-y-3">
              {data.items.map((item) => {
                const badge = SOURCE_BADGES[item.source] || {
                  label: item.source,
                  style: 'bg-slate-800 text-slate-300 border-slate-700',
                };
                return (
                  <div
                    key={item.cve_id}
                    className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex items-center gap-3">
                        <span className="font-mono text-base font-bold text-sky-400">
                          {item.cve_id}
                        </span>
                        <SeverityBadge severity={item.severity} />
                        {item.cvss_score !== null && (
                          <span className="text-xs font-semibold px-2.5 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700">
                            CVSS v{item.cvss_version || '3.x'}: {item.cvss_score}
                          </span>
                        )}
                      </div>
                      <span className={`text-xs px-2.5 py-0.5 rounded-full border ${badge.style}`}>
                        {badge.label}
                      </span>
                    </div>

                    <p className="text-sm text-slate-200 leading-relaxed">{item.description}</p>

                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-slate-400">
                      <div>
                        Published: {item.published_date ? item.published_date.slice(0, 10) : 'N/A'} • Last
                        Modified: {item.last_modified_date ? item.last_modified_date.slice(0, 10) : 'N/A'}
                      </div>
                      <div className="flex flex-wrap gap-3">
                        {item.references.slice(0, 3).map((url) => (
                          <a
                            key={url}
                            href={url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-sky-400 hover:underline"
                          >
                            <ExternalLink className="w-3 h-3" />
                            Advisory
                          </a>
                        ))}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
        </>
      )}
    </div>
  );
};
