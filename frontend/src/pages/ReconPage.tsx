import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Eye,
  GitBranch,
  Globe,
  Lock,
  Play,
  Radar,
  RefreshCw,
  Search,
} from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { DomainTreeNode, NmapReconResult, SubdomainDiscoveryResult } from '../types';

type ReconTab = 'nmap' | 'subdomains';

const NMAP_PRESETS = [
  { label: 'Demo Insecure App (8081)', target: 'http://insecure-app:8081', ports: '22,80,443,5432,8081,8082,8444' },
  { label: 'Demo Secure App (8082)', target: 'http://secure-app:8082', ports: '22,80,443,8081,8082,8444' },
  { label: 'Demo TLS Service (8444)', target: 'https://demo-tls:8444', ports: '443,8081,8082,8444' },
  { label: 'Localhost 8081', target: 'http://127.0.0.1:8081', ports: '22,80,443,8000,8081,8082,8444' },
];

const STATE_STYLES: Record<string, string> = {
  open: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  closed: 'bg-slate-700/40 text-slate-300 border-slate-600',
  filtered: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
};

const TreeNodeView: React.FC<{ node: DomainTreeNode; depth?: number }> = ({ node, depth = 0 }) => {
  const [expanded, setExpanded] = useState(depth < 2);
  const hasChildren = node.children && node.children.length > 0;

  const badge =
    node.status === 'verified_current'
      ? { text: 'Verified Current', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' }
      : node.status === 'historical_or_unresolved'
      ? { text: 'Historical / Unresolved', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' }
      : node.status === 'root'
      ? { text: 'Root Domain', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/30' }
      : { text: 'Branch', cls: 'bg-slate-800 text-slate-400 border-slate-700' };

  return (
    <div className={depth > 0 ? 'ml-5 pl-3 border-l border-slate-800' : ''}>
      <div className="flex flex-wrap items-center gap-2 py-1.5">
        {hasChildren ? (
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="p-0.5 rounded hover:bg-slate-800 text-slate-400 cursor-pointer"
          >
            {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
          </button>
        ) : (
          <span className="w-5 inline-block" />
        )}
        <span className="font-mono text-xs font-semibold text-slate-100">{node.full_domain}</span>
        <span className={`text-[10px] px-2 py-0.5 rounded-full border ${badge.cls}`}>{badge.text}</span>
        {node.dns_summary && (
          <span className="text-[11px] font-mono text-sky-300 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
            {node.dns_summary}
          </span>
        )}
      </div>
      {hasChildren && expanded && (
        <div className="space-y-0.5">
          {node.children.map((child) => (
            <TreeNodeView key={child.full_domain} node={child} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
};

export const ReconPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<ReconTab>('nmap');

  // Nmap state
  const [target, setTarget] = useState('http://insecure-app:8081');
  const [portsInput, setPortsInput] = useState('22,80,443,5432,8081,8082,8444');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [nmapRunning, setNmapRunning] = useState(false);
  const [nmapError, setNmapError] = useState<string | null>(null);
  const [nmapResult, setNmapResult] = useState<NmapReconResult | null>(null);
  const [nmapHistory, setNmapHistory] = useState<NmapReconResult[]>([]);
  const [stateFilter, setStateFilter] = useState<string>('all');
  const [selectedPort, setSelectedPort] = useState<number | null>(null);

  // Subdomain state
  const [domainInput, setDomainInput] = useState('google.com');
  const [subRunning, setSubRunning] = useState(false);
  const [subError, setSubError] = useState<string | null>(null);
  const [subResult, setSubResult] = useState<SubdomainDiscoveryResult | null>(null);
  const [subHistory, setSubHistory] = useState<SubdomainDiscoveryResult[]>([]);
  const [subStatusFilter, setSubStatusFilter] = useState<string>('all');
  const [subSearch, setSubSearch] = useState('');

  useEffect(() => {
    const loadHistories = async () => {
      try {
        const [nList, sList] = await Promise.all([
          api.listNmapHistory(),
          api.listSubdomainHistory(),
        ]);
        setNmapHistory(nList);
        if (nList.length > 0) setNmapResult(nList[0]);
        setSubHistory(sList);
        if (sList.length > 0) setSubResult(sList[0]);
      } catch {
        // Non-blocking initial history load
      }
    };
    void loadHistories();
  }, []);

  const handleNmapSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setNmapError(null);

    const parsedPorts = portsInput
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);

    if (portsInput.trim() && parsedPorts.length === 0) {
      setNmapError('Enter valid comma-separated TCP ports (1–65535).');
      return;
    }

    setNmapRunning(true);
    try {
      const res = await api.runNmapRecon({
        target: target.trim(),
        authorization_confirmed: authConfirmed,
        ports: parsedPorts.length > 0 ? parsedPorts : undefined,
      });
      setNmapResult(res);
      setNmapHistory((prev) => [res, ...prev]);
      setSelectedPort(null);
    } catch (err) {
      setNmapError(err instanceof Error ? err.message : 'Nmap reconnaissance failed');
    } finally {
      setNmapRunning(false);
    }
  };

  const handleSubdomainSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubError(null);
    setSubRunning(true);
    try {
      const res = await api.discoverSubdomains(domainInput.trim());
      setSubResult(res);
      setSubHistory((prev) => [res, ...prev]);
    } catch (err) {
      setSubError(err instanceof Error ? err.message : 'Subdomain discovery failed');
    } finally {
      setSubRunning(false);
    }
  };

  const filteredPorts = (nmapResult?.port_results || []).filter((p) =>
    stateFilter === 'all' ? true : p.state === stateFilter
  );

  const filteredSubdomains = (subResult?.subdomains || []).filter((s) => {
    if (subStatusFilter !== 'all' && s.status !== subStatusFilter) return false;
    if (subSearch.trim() && !s.subdomain.toLowerCase().includes(subSearch.trim().toLowerCase())) {
      return false;
    }
    return true;
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Network Reconnaissance &amp; Asset Discovery</h1>
        <p className="text-sm text-slate-400 mt-1">
          Simulated laboratory Nmap service identification &amp; banner CVE correlation paired with simulated passive Certificate Transparency subdomain discovery (zero live scans or outbound requests).
        </p>
      </div>

      {/* Mode Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setActiveTab('nmap')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border cursor-pointer transition-colors ${
            activeTab === 'nmap'
              ? 'bg-sky-500/15 text-sky-300 border-sky-500/40'
              : 'bg-slate-900/60 text-slate-400 border-slate-800 hover:text-slate-200'
          }`}
        >
          <Radar className="w-4 h-4" />
          Authorized Nmap Service Scan
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('subdomains')}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border cursor-pointer transition-colors ${
            activeTab === 'subdomains'
              ? 'bg-sky-500/15 text-sky-300 border-sky-500/40'
              : 'bg-slate-900/60 text-slate-400 border-slate-800 hover:text-slate-200'
          }`}
        >
          <GitBranch className="w-4 h-4" />
          Passive Subdomain Discovery (crt.sh)
        </button>
      </div>

      {/* TAB 1: AUTHORIZED NMAP RECON */}
      {activeTab === 'nmap' && (
        <div className="space-y-6">
          <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2.5">
              Authorized Laboratory Targets
            </div>
            <div className="flex flex-wrap gap-2">
              {NMAP_PRESETS.map((p) => (
                <button
                  key={p.target}
                  type="button"
                  onClick={() => {
                    setTarget(p.target);
                    setPortsInput(p.ports);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-sky-300 cursor-pointer"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <form
            onSubmit={handleNmapSubmit}
            className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-5"
          >
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <div>
                <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                  Authorized Lab Target
                </label>
                <input
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  placeholder="http://insecure-app:8081"
                  required
                  className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
                />
                <p className="text-[11px] text-slate-500 mt-1.5">
                  Executes unprivileged Nmap (`-sT -sV`) strictly against validated loopback/lab IPs.
                </p>
              </div>

              <div>
                <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                  Bounded TCP Ports (Max 25)
                </label>
                <input
                  type="text"
                  value={portsInput}
                  onChange={(e) => setPortsInput(e.target.value)}
                  placeholder="22,80,443,8081,8082,8444"
                  className="w-full bg-[#080d1a] border border-slate-700 rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-sky-500"
                />
                <p className="text-[11px] text-slate-500 mt-1.5">
                  Displays open, closed, and filtered states plus service version detection.
                </p>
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
                I confirm this target is an explicitly authorized localhost or Docker laboratory service. Public internet targets are rejected server-side (`HTTP 403`).
              </div>
            </label>

            {nmapError && (
              <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-3.5 flex items-start gap-2.5 text-sm text-red-300">
                <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                <span>{nmapError}</span>
              </div>
            )}

            <div className="flex items-center justify-end">
              <button
                type="submit"
                disabled={nmapRunning}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-semibold cursor-pointer"
              >
                {nmapRunning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                {nmapRunning ? 'Running Nmap Scan...' : 'Run Authorized Nmap Scan'}
              </button>
            </div>
          </form>

          {nmapResult && (
            <div className="space-y-5">
              {/* Summary Dashboard Cards */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
                  <div className="text-xs text-slate-400">Ports Scanned</div>
                  <div className="text-xl font-bold text-slate-100 mt-1">
                    {nmapResult.summary.total_ports ?? nmapResult.port_results.length}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-emerald-500/30 rounded-xl p-4">
                  <div className="text-xs text-emerald-400">Open Ports</div>
                  <div className="text-xl font-bold text-emerald-300 mt-1">
                    {nmapResult.summary.open_count ?? 0}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-slate-700 rounded-xl p-4">
                  <div className="text-xs text-slate-400">Closed Ports</div>
                  <div className="text-xl font-bold text-slate-200 mt-1">
                    {nmapResult.summary.closed_count ?? 0}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-amber-500/30 rounded-xl p-4">
                  <div className="text-xs text-amber-400">Filtered Ports</div>
                  <div className="text-xl font-bold text-amber-300 mt-1">
                    {nmapResult.summary.filtered_count ?? 0}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-sky-500/30 rounded-xl p-4">
                  <div className="text-xs text-sky-400">Versions Detected</div>
                  <div className="text-xl font-bold text-sky-300 mt-1">
                    {nmapResult.summary.versions_identified ?? 0}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
                  <div className="text-xs text-slate-400 flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" /> Duration
                  </div>
                  <div className="text-xl font-bold text-slate-100 mt-1">
                    {nmapResult.duration_ms} ms
                  </div>
                </div>
              </div>

              {/* Interactive Port & Service Table */}
              <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-slate-100">
                      Nmap Port &amp; Service Results — {nmapResult.target}
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Resolved IP: {nmapResult.resolved_ip} • Nmap {nmapResult.nmap_version || 'engine'} • Click a row for security guidance
                    </p>
                  </div>
                  <div className="flex gap-1.5">
                    {['all', 'open', 'closed', 'filtered'].map((st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => setStateFilter(st)}
                        className={`px-2.5 py-1 rounded text-xs capitalize border cursor-pointer ${
                          stateFilter === st
                            ? 'bg-sky-500/20 text-sky-300 border-sky-500/40'
                            : 'bg-slate-900 text-slate-400 border-slate-700 hover:text-slate-200'
                        }`}
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-slate-900/90 border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-4 py-3">Port</th>
                        <th className="px-4 py-3">State</th>
                        <th className="px-4 py-3">Reason</th>
                        <th className="px-4 py-3">Service</th>
                        <th className="px-4 py-3">Product &amp; Version</th>
                        <th className="px-4 py-3">Risk Level</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {filteredPorts.map((p) => {
                        const isSelected = selectedPort === p.port;
                        return (
                          <React.Fragment key={p.port}>
                            <tr
                              onClick={() => setSelectedPort(isSelected ? null : p.port)}
                              className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                            >
                              <td className="px-4 py-3 font-mono text-xs text-sky-400">
                                {p.port}/{p.protocol}
                              </td>
                              <td className="px-4 py-3">
                                <span
                                  className={`text-xs px-2.5 py-0.5 rounded-full border font-medium ${
                                    STATE_STYLES[p.state] || STATE_STYLES.filtered
                                  }`}
                                >
                                  {p.state}
                                </span>
                              </td>
                              <td className="px-4 py-3 text-xs font-mono text-slate-400">
                                {p.reason || '—'}
                              </td>
                              <td className="px-4 py-3 text-sm font-medium text-slate-100">
                                {p.service}
                              </td>
                              <td className="px-4 py-3 text-xs text-slate-300">
                                {[p.product, p.version, p.extrainfo].filter(Boolean).join(' ') || '—'}
                              </td>
                              <td className="px-4 py-3">
                                <SeverityBadge severity={p.risk_level} />
                              </td>
                            </tr>
                            {isSelected && (
                              <tr className="bg-slate-900/80">
                                <td colSpan={6} className="px-5 py-4 space-y-2.5 text-xs">
                                  <div className="text-slate-200">
                                    <strong className="text-amber-300">Security Concern:</strong>{' '}
                                    {p.security_concern}
                                  </div>
                                  <div className="text-sky-200">
                                    <strong className="text-sky-400">Remediation:</strong>{' '}
                                    {p.remediation}
                                  </div>
                                  {p.cve_candidates && p.cve_candidates.length > 0 && (
                                    <div className="mt-2 pt-2 border-t border-slate-800 space-y-1.5">
                                      <div className="text-amber-300 font-semibold">
                                        Potential Software-Version CVE Candidates (Unverified — Verify Patch Backports):
                                      </div>
                                      {p.cve_candidates.map((c) => (
                                        <div
                                          key={c.cve_id}
                                          className="flex flex-wrap items-center gap-2 bg-slate-950/70 border border-slate-800 rounded-lg px-3 py-2"
                                        >
                                          <span className="font-mono font-bold text-sky-400">{c.cve_id}</span>
                                          <SeverityBadge severity={c.severity} />
                                          <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                            Confidence: {c.confidence}
                                          </span>
                                          <span className="text-slate-300">{c.match_reason}</span>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {nmapHistory.length > 1 && (
            <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Recent Nmap Recon Runs
              </div>
              <div className="flex flex-wrap gap-2">
                {nmapHistory.slice(0, 6).map((h) => (
                  <button
                    key={h.id}
                    type="button"
                    onClick={() => setNmapResult(h)}
                    className={`px-3 py-1.5 rounded-lg border text-xs cursor-pointer ${
                      nmapResult?.id === h.id
                        ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                        : 'bg-slate-900 border-slate-800 text-slate-300'
                    }`}
                  >
                    #{h.id} {h.target} ({h.summary.open_count ?? 0} open)
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: PASSIVE SUBDOMAIN DISCOVERY */}
      {activeTab === 'subdomains' && (
        <div className="space-y-6">
          <div className="bg-sky-950/30 border border-sky-500/30 rounded-xl p-4 flex items-start gap-3 text-xs text-sky-200 leading-relaxed">
            <Eye className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
            <div>
              <strong className="text-sky-300">Passive Certificate Transparency &amp; DNS Discovery:</strong>{' '}
              Discovers public subdomains from `crt.sh` and verifies current DNS existence via Google
              DNS-over-HTTPS (`A`, `AAAA`, `CNAME`) without sending any traffic to discovered hosts.
              Historical certificates without live DNS records are clearly separated from verified active subdomains.
            </div>
          </div>

          <form
            onSubmit={handleSubdomainSubmit}
            className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3"
          >
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative flex-1 min-w-[240px]">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="Enter root domain (e.g., google.com)"
                  required
                  className="w-full bg-[#080d1a] border border-slate-700 rounded-lg pl-9 pr-3 py-2.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
                />
              </div>
              <button
                type="submit"
                disabled={subRunning}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-sm font-semibold text-white cursor-pointer"
              >
                {subRunning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
                {subRunning ? 'Discovering Subdomains...' : 'Discover Subdomains'}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>Examples:</span>
              {['google.com', 'github.com', 'python.org'].map((d) => (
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

            {subError && (
              <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-3 flex items-center gap-2 text-sm text-red-300">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{subError}</span>
              </div>
            )}
          </form>

          {subResult && (
            <div className="space-y-6">
              {/* Metrics */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
                  <div className="text-xs text-slate-400">Unique Subdomains</div>
                  <div className="text-2xl font-bold text-slate-100 mt-1">
                    {subResult.unique_subdomains}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-emerald-500/30 rounded-xl p-4">
                  <div className="text-xs text-emerald-400 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Verified Current (Live DNS)
                  </div>
                  <div className="text-2xl font-bold text-emerald-300 mt-1">
                    {subResult.verified_count}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-amber-500/30 rounded-xl p-4">
                  <div className="text-xs text-amber-300">Historical / Unresolved (CT Only)</div>
                  <div className="text-2xl font-bold text-amber-300 mt-1">
                    {subResult.historical_count}
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
                  <div className="text-xs text-slate-400">CT Records Sampled</div>
                  <div className="text-2xl font-bold text-slate-100 mt-1">
                    {subResult.total_ct_entries}
                  </div>
                </div>
              </div>

              {/* Interactive Domain Tree */}
              <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                    <GitBranch className="w-4 h-4 text-sky-400" />
                    Interactive Domain Hierarchy Tree
                  </h2>
                  <span className="text-xs text-slate-400">
                    Provenance: <strong className="text-slate-200">{subResult.provenance}</strong>
                  </span>
                </div>
                <div className="bg-[#080d1a] border border-slate-800 rounded-lg p-4 max-h-96 overflow-y-auto">
                  <TreeNodeView node={subResult.domain_tree} />
                </div>
              </div>

              {/* Deduplicated Subdomain Table */}
              <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-base font-semibold text-slate-100">
                    Discovered Subdomains ({filteredSubdomains.length})
                  </h2>
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={subSearch}
                      onChange={(e) => setSubSearch(e.target.value)}
                      placeholder="Filter subdomain..."
                      className="bg-[#080d1a] border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100"
                    />
                    <select
                      value={subStatusFilter}
                      onChange={(e) => setSubStatusFilter(e.target.value)}
                      className="bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
                    >
                      <option value="all">All Records</option>
                      <option value="verified_current">Verified Current (Live DNS)</option>
                      <option value="historical_or_unresolved">Historical / Unresolved</option>
                    </select>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-slate-900/90 border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-4 py-3">Subdomain</th>
                        <th className="px-4 py-3">Verification Status</th>
                        <th className="px-4 py-3">Public DNS Records (A / AAAA / CNAME)</th>
                        <th className="px-4 py-3">CT Window &amp; Count</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {filteredSubdomains.map((s) => (
                        <tr key={s.subdomain} className="hover:bg-slate-800/40">
                          <td className="px-4 py-3 font-mono text-xs text-sky-300">
                            {s.subdomain}
                          </td>
                          <td className="px-4 py-3 whitespace-nowrap">
                            {s.status === 'verified_current' ? (
                              <span className="text-xs px-2.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                                Verified Current
                              </span>
                            ) : (
                              <span className="text-xs px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                Historical / Unresolved
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-3 text-xs font-mono text-slate-300">
                            {[
                              ...s.dns_a.map((v) => `A:${v}`),
                              ...s.dns_aaaa.map((v) => `AAAA:${v}`),
                              ...s.dns_cname.map((v) => `CNAME:${v}`),
                            ].join(', ') || 'No active DNS record'}
                          </td>
                          <td className="px-4 py-3 text-xs text-slate-400">
                            {s.first_seen ? s.first_seen.slice(0, 10) : '?'} →{' '}
                            {s.last_seen ? s.last_seen.slice(0, 10) : '?'} ({s.cert_count} cert
                            {s.cert_count === 1 ? '' : 's'})
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {subHistory.length > 1 && (
            <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Recent Subdomain Discovery Runs
              </div>
              <div className="flex flex-wrap gap-2">
                {subHistory.slice(0, 6).map((h) => (
                  <button
                    key={h.id}
                    type="button"
                    onClick={() => setSubResult(h)}
                    className={`px-3 py-1.5 rounded-lg border text-xs cursor-pointer ${
                      subResult?.id === h.id
                        ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                        : 'bg-slate-900 border-slate-800 text-slate-300'
                    }`}
                  >
                    {h.root_domain} ({h.verified_count} live / {h.historical_count} historical)
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
