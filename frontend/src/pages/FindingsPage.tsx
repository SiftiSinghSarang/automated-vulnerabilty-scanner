import React, { useEffect, useState } from 'react';
import { RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { FindingModal } from '../components/FindingModal';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { AssetItem, Finding, FindingStatus } from '../types';

export const FindingsPage: React.FC = () => {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [moduleFilter, setModuleFilter] = useState('');
  const [assetId, setAssetId] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [dateFrom, setDateFrom] = useState('');

  const loadFindings = async () => {
    setLoading(true);
    setError(null);
    try {
      const [rows, assetRows] = await Promise.all([
        api.listFindings({
          search: search || undefined,
          severity: severity || undefined,
          module: moduleFilter || undefined,
          asset_id: assetId || undefined,
          status: statusFilter || undefined,
          date_from: dateFrom ? `${dateFrom}T00:00:00` : undefined,
        }),
        api.listAssets(),
      ]);
      setFindings(rows);
      setAssets(assetRows);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load findings');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFindings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, moduleFilter, assetId, statusFilter, dateFrom]);

  const handleStatusChange = async (id: number, newStatus: FindingStatus) => {
    const updated = await api.updateFindingStatus(id, newStatus);
    setFindings((prev) => prev.map((f) => (f.id === id ? updated : f)));
    setSelectedFinding(updated);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Security Findings</h1>
          <p className="text-sm text-slate-400 mt-1">
            Click any finding to inspect observed evidence, risk classification, and remediation steps.
          </p>
        </div>
        <button
          onClick={() => void loadFindings()}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-200 border border-slate-700 cursor-pointer"
        >
          <RefreshCw className="w-4 h-4" />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-3 items-center">
        <div className="sm:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void loadFindings()}
            placeholder="Search ID, title, category..."
            className="w-full h-10 bg-[#080d1a] border border-slate-700 rounded-lg pl-9 pr-3 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
          />
        </div>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="h-10 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Informational">Informational</option>
        </select>

        <select
          value={moduleFilter}
          onChange={(e) => setModuleFilter(e.target.value)}
          className="h-10 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
        >
          <option value="">All Modules</option>
          <option value="network">Network</option>
          <option value="web">Web Config</option>
          <option value="tls">TLS / Cert</option>
          <option value="cloud">Cloud AWS</option>
        </select>

        <select
          value={assetId}
          onChange={(e) => setAssetId(e.target.value)}
          className="h-10 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
        >
          <option value="">All Assets</option>
          {assets.map((a) => (
            <option key={a.id} value={String(a.id)}>
              {a.name}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="h-10 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
        >
          <option value="">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Acknowledged">Acknowledged</option>
          <option value="Resolved">Resolved</option>
          <option value="False Positive">False Positive</option>
        </select>

        <input
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
          title="Discovered from date"
          aria-label="Discovered from date"
          className="h-10 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-300"
        />
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Table */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-10 text-center text-slate-400 text-sm">Loading findings...</div>
        ) : findings.length === 0 ? (
          <div className="p-12 text-center text-slate-500 text-sm flex flex-col items-center">
            <ShieldAlert className="w-9 h-9 mb-2 text-slate-600" />
            No findings match the current filter criteria.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead className="bg-slate-900/90 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-3">Finding ID</th>
                  <th className="px-3 py-3">Title</th>
                  <th className="px-3 py-3">Severity</th>
                  <th className="px-3 py-3">Asset</th>
                  <th className="px-3 py-3">Category</th>
                  <th className="px-3 py-3">Discovered</th>
                  <th className="px-3 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {findings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                  >
                    <td className="px-3 py-3 font-mono text-xs text-sky-400 whitespace-nowrap">
                      {f.finding_uid}
                    </td>
                    <td className="px-3 py-3 font-medium text-slate-100 max-w-[200px] truncate" title={f.title}>
                      {f.title}
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-3 py-3 text-xs text-slate-300 max-w-[140px] truncate" title={f.asset_target || `#${f.asset_id}`}>
                      {f.asset_target || `#${f.asset_id}`}
                    </td>
                    <td className="px-3 py-3 text-xs text-slate-400 max-w-[130px] truncate" title={f.category}>
                      {f.category}
                    </td>
                    <td className="px-3 py-3 text-xs text-slate-400 whitespace-nowrap">
                      {new Date(f.discovered_at).toLocaleDateString()}
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap">
                      <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        {f.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <FindingModal
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onStatusChange={handleStatusChange}
      />
    </div>
  );
};
