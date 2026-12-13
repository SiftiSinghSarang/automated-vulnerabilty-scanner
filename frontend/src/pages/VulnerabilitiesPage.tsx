import React, { useEffect, useState } from 'react';
import { Database, ExternalLink, Globe, Info, RefreshCw, Search } from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { VulnerabilitySearchResult } from '../types';

const SOURCE_BADGES: Record<string, { label: string; style: string }> = {
  nvd_live: {
    label: 'Live NIST NVD API',
    style: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  },
  local_cache: {
    label: 'Local SQLite Cache',
    style: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  },
  demo_fixture: {
    label: 'Offline Demo Fixture',
    style: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  },
};

export const VulnerabilitiesPage: React.FC = () => {
  const [query, setQuery] = useState('');
  const [forceRefresh, setForceRefresh] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<VulnerabilitySearchResult | null>(null);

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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Vulnerability Intelligence (NIST NVD)</h1>
        <p className="text-sm text-slate-400 mt-1">
          Research official CVE advisories, CVSS scores, and references with transparent source provenance.
        </p>
      </div>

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
          Bypass Cache (Query Live NVD)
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
    </div>
  );
};
