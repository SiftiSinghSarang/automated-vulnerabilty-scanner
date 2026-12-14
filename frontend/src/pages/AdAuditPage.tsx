import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  Building2,
  ChevronDown,
  ChevronRight,
  Download,
  FileText,
  FolderTree,
  GitFork,
  KeyRound,
  Lock,
  Play,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { FindingModal } from '../components/FindingModal';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';
import type { AdAuditResult, AdOuTreeNode, Finding, FindingStatus } from '../types';

type AdSubTab = 'findings' | 'users' | 'computers' | 'groups' | 'ou-tree' | 'gpos-trusts';
type UserFilter = 'all' | 'privileged' | 'service' | 'inactive' | 'disabled';

const OuNodeCard: React.FC<{ node: AdOuTreeNode; depth?: number; searchQuery: string }> = ({
  node,
  depth = 0,
  searchQuery,
}) => {
  const [expanded, setExpanded] = useState(true);
  const q = searchQuery.trim().toLowerCase();
  const hasChildren = node.children && node.children.length > 0;

  const matchesSearch =
    !q ||
    node.name.toLowerCase().includes(q) ||
    node.dn.toLowerCase().includes(q) ||
    node.users.some((u) => u.toLowerCase().includes(q)) ||
    node.computers.some((c) => c.toLowerCase().includes(q)) ||
    node.groups.some((g) => g.toLowerCase().includes(q));

  if (!matchesSearch && !hasChildren) return null;

  return (
    <div className={depth > 0 ? 'ml-5 pl-4 border-l border-slate-800 mt-2' : 'mt-2'}>
      <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3 hover:border-slate-700 transition">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {hasChildren ? (
              <button
                type="button"
                onClick={() => setExpanded((prev) => !prev)}
                className="p-0.5 rounded hover:bg-slate-800 text-slate-400"
                aria-label={`Toggle ${node.name}`}
              >
                {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
              </button>
            ) : (
              <FolderTree className="w-4 h-4 text-sky-400 ml-0.5" />
            )}
            <span className="font-mono text-sm font-semibold text-slate-100">{node.name}</span>
            {node.description && (
              <span className="text-xs text-slate-400 hidden sm:inline">— {node.description}</span>
            )}
          </div>
          <div className="flex items-center gap-2 text-xs">
            <span className="px-2 py-0.5 rounded bg-sky-500/10 text-sky-300 border border-sky-500/30">
              {node.user_count} users
            </span>
            <span className="px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/30">
              {node.computer_count} computers
            </span>
            <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
              {node.group_count} groups
            </span>
          </div>
        </div>
        <p className="text-[11px] font-mono text-slate-500 mt-1">{node.dn}</p>
        {(node.users.length > 0 || node.computers.length > 0 || node.groups.length > 0) && (
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {node.users.map((u) => (
              <span
                key={`u-${node.dn}-${u}`}
                className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700"
              >
                user:{u}
              </span>
            ))}
            {node.computers.map((c) => (
              <span
                key={`c-${node.dn}-${c}`}
                className="text-[11px] font-mono px-2 py-0.5 rounded bg-indigo-950/60 text-indigo-200 border border-indigo-800/60"
              >
                host:{c}
              </span>
            ))}
            {node.groups.map((g) => (
              <span
                key={`g-${node.dn}-${g}`}
                className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-200 border border-emerald-800/60"
              >
                grp:{g}
              </span>
            ))}
          </div>
        )}
      </div>

      {expanded &&
        hasChildren &&
        node.children.map((child) => (
          <OuNodeCard key={child.dn} node={child} depth={depth + 1} searchQuery={searchQuery} />
        ))}
    </div>
  );
};

export const AdAuditPage: React.FC = () => {
  const [host, setHost] = useState('ad-lab-dc');
  const [port, setPort] = useState(3389);
  const [baseDn, setBaseDn] = useState('dc=vulnscope,dc=lab');
  const [inactiveDays, setInactiveDays] = useState(90);
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
  const [useDemoFixture, setUseDemoFixture] = useState(false);

  const [audits, setAudits] = useState<AdAuditResult[]>([]);
  const [activeAudit, setActiveAudit] = useState<AdAuditResult | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [subTab, setSubTab] = useState<AdSubTab>('findings');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [userFilter, setUserFilter] = useState<UserFilter>('all');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const loadAudits = async () => {
    setLoadingHistory(true);
    try {
      const list = await api.listAdAudits();
      setAudits(list);
      if (list.length > 0 && !activeAudit) {
        setActiveAudit(list[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Active Directory audit history');
    } finally {
      setLoadingHistory(false);
    }
  };

  useEffect(() => {
    void loadAudits();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRunAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setRunning(true);
    try {
      const result = await api.runAdAudit({
        host: host.trim(),
        port,
        base_dn: baseDn.trim(),
        authorization_confirmed: authorizationConfirmed,
        inactive_days_threshold: inactiveDays,
        use_demo_fixture: useDemoFixture,
      });
      setActiveAudit(result);
      setAudits((prev) => [result, ...prev.filter((item) => item.id !== result.id)]);
      setSubTab('findings');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Active Directory audit request failed');
    } finally {
      setRunning(false);
    }
  };

  const handleFindingStatusChange = async (id: number, status: FindingStatus) => {
    const updated = await api.updateFindingStatus(id, status);
    setSelectedFinding(updated);
    if (activeAudit) {
      const nextFindings = activeAudit.findings.map((f) => (f.id === id ? updated : f));
      const nextAudit = { ...activeAudit, findings: nextFindings };
      setActiveAudit(nextAudit);
      setAudits((prev) => prev.map((a) => (a.id === nextAudit.id ? nextAudit : a)));
    }
  };

  const filteredFindings = useMemo(() => {
    if (!activeAudit) return [];
    const q = searchQuery.trim().toLowerCase();
    return activeAudit.findings.filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.category.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q) ||
        f.finding_uid.toLowerCase().includes(q)
      );
    });
  }, [activeAudit, searchQuery, severityFilter]);

  const filteredUsers = useMemo(() => {
    if (!activeAudit) return [];
    const q = searchQuery.trim().toLowerCase();
    return activeAudit.users.filter((u) => {
      if (userFilter === 'privileged' && !u.is_privileged) return false;
      if (userFilter === 'service' && !u.is_service_account) return false;
      if (userFilter === 'inactive' && !u.is_inactive) return false;
      if (userFilter === 'disabled' && u.enabled) return false;
      if (!q) return true;
      return (
        u.sam_account_name.toLowerCase().includes(q) ||
        u.cn.toLowerCase().includes(q) ||
        u.title.toLowerCase().includes(q) ||
        u.groups.some((g) => g.toLowerCase().includes(q)) ||
        u.spns.some((s) => s.toLowerCase().includes(q))
      );
    });
  }, [activeAudit, searchQuery, userFilter]);

  const filteredComputers = useMemo(() => {
    if (!activeAudit) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return activeAudit.computers;
    return activeAudit.computers.filter(
      (c) =>
        c.sam_account_name.toLowerCase().includes(q) ||
        c.dns_hostname.toLowerCase().includes(q) ||
        c.operating_system.toLowerCase().includes(q)
    );
  }, [activeAudit, searchQuery]);

  const filteredGroups = useMemo(() => {
    if (!activeAudit) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return activeAudit.groups;
    return activeAudit.groups.filter(
      (g) =>
        g.name.toLowerCase().includes(q) ||
        g.privilege_tier.toLowerCase().includes(q) ||
        g.description.toLowerCase().includes(q)
    );
  }, [activeAudit, searchQuery]);

  const counts = activeAudit?.summary?.ad_counts;
  const pwdPolicy = activeAudit?.password_policy;

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <Building2 className="w-6 h-6 text-sky-400" />
            <h1 className="text-2xl font-bold text-slate-100">
              Active Directory Asset Discovery &amp; Security Audit
            </h1>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Simulated read-only Active Directory security model of an isolated{' '}
            <code className="text-sky-300">vulnscope.lab</code> directory (client-side simulation; zero live LDAP connections).
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setHost('ad-lab-dc');
              setPort(3389);
              setBaseDn('dc=vulnscope,dc=lab');
              setUseDemoFixture(false);
              setError(null);
            }}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
          >
            Preset: Authorized Lab DC
          </button>
          <button
            type="button"
            onClick={() => {
              setHost('example.com');
              setPort(389);
              setAuthorizationConfirmed(true);
              setError(null);
            }}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-amber-300 border border-amber-500/30 transition"
          >
            Test Scope Block (example.com)
          </button>
        </div>
      </div>

      {/* Authorized Audit Configuration Form */}
      <form
        onSubmit={handleRunAudit}
        className="bg-[#0d1526] border border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Lock className="w-4 h-4 text-emerald-400" />
            Read-Only Lab Directory Connection (`svc-vulnscope-ro`)
          </div>
          <span className="text-xs px-2.5 py-0.5 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
            Least-Privilege Read-Only Bind • Scope Enforced
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              Directory Host (Authorized Lab Only)
            </label>
            <input
              type="text"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="ad-lab-dc"
              required
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-sky-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">LDAP Port</label>
            <input
              type="number"
              value={port}
              min={1}
              max={65535}
              onChange={(e) => setPort(Number(e.target.value) || 3389)}
              required
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-sky-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Base DN</label>
            <input
              type="text"
              value={baseDn}
              onChange={(e) => setBaseDn(e.target.value)}
              placeholder="dc=vulnscope,dc=lab"
              required
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-sky-500"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              Inactive Threshold (Days)
            </label>
            <input
              type="number"
              value={inactiveDays}
              min={7}
              max={3650}
              onChange={(e) => setInactiveDays(Number(e.target.value) || 90)}
              required
              className="w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-sky-500"
            />
          </div>
        </div>

        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pt-2 border-t border-slate-800/80">
          <div className="space-y-2">
            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
                className="mt-0.5 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500"
              />
              <span>
                I confirm this directory is an authorized local laboratory environment and permit
                authenticated read-only LDAP queries.
              </span>
            </label>

            <label className="flex items-center gap-2.5 text-xs text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={useDemoFixture}
                onChange={(e) => setUseDemoFixture(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500"
              />
              <span>
                Use offline synthetic LDIF fixture if running locally without the `ad-lab-dc` Docker
                container
              </span>
            </label>
          </div>

          <button
            type="submit"
            disabled={running}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-semibold transition shadow-lg shadow-sky-900/30"
          >
            <Play className="w-4 h-4" />
            {running ? 'Auditing Directory…' : 'Run Read-Only AD Audit'}
          </button>
        </div>

        {error && (
          <div className="flex items-start gap-2.5 p-3.5 rounded-lg bg-red-500/10 border border-red-500/40 text-red-300 text-sm">
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
            <div>
              <p className="font-semibold">Authorization or Audit Error</p>
              <p className="text-xs text-red-200/90 mt-0.5">{error}</p>
            </div>
          </div>
        )}
      </form>

      {/* Previous Audits Selector */}
      {audits.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0d1526] border border-slate-800 rounded-xl px-4 py-3">
          <div className="flex items-center gap-3 flex-wrap">
            <span className="text-xs uppercase tracking-wider text-slate-400 font-semibold">
              Audit Run:
            </span>
            <select
              value={activeAudit?.id ?? ''}
              onChange={(e) => {
                const chosen = audits.find((a) => a.id === Number(e.target.value));
                if (chosen) setActiveAudit(chosen);
              }}
              className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 font-mono"
            >
              {audits.map((a) => (
                <option key={a.id} value={a.id}>
                  #{a.id} • {a.target_host}:{a.target_port} ({a.provenance}) —{' '}
                  {new Date(a.created_at).toLocaleString()}
                </option>
              ))}
            </select>
            {activeAudit && (
              <span
                className={`text-xs px-2.5 py-0.5 rounded-full border font-medium ${
                  activeAudit.provenance === 'ldap_live'
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                    : 'bg-sky-500/15 text-sky-300 border-sky-500/40'
                }`}
              >
                Source: {activeAudit.provenance === 'ldap_live' ? 'Simulated Read-Only LDAP Model' : 'Simulated LDIF Lab Dataset'}
              </span>
            )}
          </div>

          {activeAudit && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => api.downloadAdExport(activeAudit.id, 'pdf')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5 text-red-400" />
                PDF Report
              </button>
              <button
                type="button"
                onClick={() => api.downloadAdExport(activeAudit.id, 'csv')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-emerald-400" />
                CSV Inventory
              </button>
              <button
                type="button"
                onClick={() => api.downloadAdExport(activeAudit.id, 'json')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-sky-400" />
                JSON Export
              </button>
            </div>
          )}
        </div>
      )}

      {!activeAudit ? (
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-10 text-center">
          <Building2 className="w-10 h-10 text-slate-600 mx-auto mb-3" />
          <h3 className="text-base font-semibold text-slate-200">
            {loadingHistory ? 'Loading AD audit history…' : 'No Active Directory Audits Yet'}
          </h3>
          <p className="text-sm text-slate-400 max-w-xl mx-auto mt-1">
            Confirm authorization above and audit <code className="text-sky-300">ad-lab-dc</code> to
            inspect Domain Controllers, users, privileged groups, OU hierarchy, GPOs, password
            policy, and domain trusts.
          </p>
        </div>
      ) : (
        <>
          {/* KPI Summary Grid */}
          <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
            {[
              { label: 'Domain Controllers', value: counts?.domain_controllers ?? activeAudit.domain_controllers.length, tone: 'text-sky-400' },
              { label: 'Users Discovered', value: counts?.users ?? activeAudit.users.length, tone: 'text-slate-100' },
              { label: 'Computers', value: counts?.computers ?? activeAudit.computers.length, tone: 'text-indigo-300' },
              { label: 'Security Groups', value: counts?.groups ?? activeAudit.groups.length, tone: 'text-emerald-300' },
              { label: 'Privileged Accts', value: counts?.privileged_accounts ?? 0, tone: 'text-orange-400' },
              { label: 'Service Accounts', value: counts?.service_accounts ?? 0, tone: 'text-amber-300' },
              { label: 'Inactive Accts', value: counts?.inactive_accounts ?? 0, tone: 'text-yellow-300' },
              {
                label: 'Findings',
                value: activeAudit.findings.length,
                tone: 'text-red-400',
              },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5"
              >
                <p className="text-[11px] uppercase tracking-wider text-slate-400">{kpi.label}</p>
                <p className={`text-2xl font-bold mt-1 ${kpi.tone}`}>{kpi.value}</p>
              </div>
            ))}
          </div>

          {/* Search Bar & Sub-navigation Tabs */}
          <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex flex-wrap gap-1.5">
                {[
                  { id: 'findings' as AdSubTab, label: `Findings (${activeAudit.findings.length})`, icon: ShieldAlert },
                  { id: 'users' as AdSubTab, label: `Users & Privileges (${activeAudit.users.length})`, icon: Users },
                  { id: 'computers' as AdSubTab, label: `Computers & DCs (${activeAudit.computers.length})`, icon: Server },
                  { id: 'groups' as AdSubTab, label: `Groups (${activeAudit.groups.length})`, icon: Shield },
                  { id: 'ou-tree' as AdSubTab, label: `OU Tree (${activeAudit.organizational_units.length})`, icon: FolderTree },
                  {
                    id: 'gpos-trusts' as AdSubTab,
                    label: `GPOs & Trusts (${activeAudit.gpos.length + activeAudit.trusts.length})`,
                    icon: GitFork,
                  },
                ].map((tab) => {
                  const Icon = tab.icon;
                  const active = subTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setSubTab(tab.id)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition border ${
                        active
                          ? 'bg-sky-500/15 text-sky-300 border-sky-500/40'
                          : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      <Icon className="w-3.5 h-3.5" />
                      {tab.label}
                    </button>
                  );
                })}
              </div>

              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search users, SPNs, hosts, groups, or findings…"
                className="w-full lg:w-72 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>

            {/* Tab 1: Findings & Password Policy */}
            {subTab === 'findings' && (
              <div className="space-y-4">
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 bg-slate-900/60 border border-slate-800 rounded-lg p-3.5">
                  <div>
                    <p className="text-[11px] text-slate-400 flex items-center gap-1">
                      <KeyRound className="w-3.5 h-3.5 text-sky-400" /> Min Password Length
                    </p>
                    <p
                      className={`text-lg font-bold mt-0.5 ${
                        (pwdPolicy?.min_pwd_length ?? 0) < 12 ? 'text-orange-400' : 'text-emerald-400'
                      }`}
                    >
                      {pwdPolicy?.min_pwd_length ?? 'N/A'} chars
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] text-slate-400">Account Lockout Threshold</p>
                    <p
                      className={`text-lg font-bold mt-0.5 ${
                        (pwdPolicy?.lockout_threshold ?? 0) === 0 ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      {pwdPolicy?.lockout_threshold === 0
                        ? '0 (Disabled)'
                        : `${pwdPolicy?.lockout_threshold ?? 'N/A'} attempts`}
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] text-slate-400">Password History</p>
                    <p
                      className={`text-lg font-bold mt-0.5 ${
                        (pwdPolicy?.pwd_history_length ?? 0) < 24 ? 'text-yellow-300' : 'text-emerald-400'
                      }`}
                    >
                      {pwdPolicy?.pwd_history_length ?? 'N/A'} remembered
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] text-slate-400">Max Password Age</p>
                    <p className="text-lg font-bold text-slate-200 mt-0.5">
                      {pwdPolicy?.max_pwd_age_days ?? 'N/A'} days
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {['ALL', 'Critical', 'High', 'Medium', 'Low', 'Informational'].map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-2.5 py-1 rounded text-xs font-medium border transition ${
                        severityFilter === sev
                          ? 'bg-sky-600 text-white border-sky-500'
                          : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2.5 px-3">ID</th>
                        <th className="py-2.5 px-3">Severity</th>
                        <th className="py-2.5 px-3">Finding Title</th>
                        <th className="py-2.5 px-3">Category</th>
                        <th className="py-2.5 px-3">Confidence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {filteredFindings.map((f) => (
                        <tr
                          key={f.finding_uid}
                          onClick={() => setSelectedFinding(f)}
                          className="hover:bg-slate-800/40 cursor-pointer transition"
                        >
                          <td className="py-2.5 px-3 font-mono text-sky-300">{f.finding_uid}</td>
                          <td className="py-2.5 px-3">
                            <SeverityBadge severity={f.severity} />
                          </td>
                          <td className="py-2.5 px-3 font-medium text-slate-100">{f.title}</td>
                          <td className="py-2.5 px-3 text-slate-300">{f.category}</td>
                          <td className="py-2.5 px-3 text-slate-400">{f.confidence}</td>
                        </tr>
                      ))}
                      {filteredFindings.length === 0 && (
                        <tr>
                          <td colSpan={5} className="py-6 text-center text-slate-400">
                            No findings match the current filter.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Tab 2: Users & Privilege Audit */}
            {subTab === 'users' && (
              <div className="space-y-3">
                <div className="flex flex-wrap gap-2">
                  {[
                    { id: 'all' as UserFilter, label: 'All Users' },
                    { id: 'privileged' as UserFilter, label: 'Privileged / AdminCount' },
                    { id: 'service' as UserFilter, label: 'Service Accounts / SPNs' },
                    { id: 'inactive' as UserFilter, label: 'Inactive Accounts' },
                    { id: 'disabled' as UserFilter, label: 'Disabled' },
                  ].map((chip) => (
                    <button
                      key={chip.id}
                      type="button"
                      onClick={() => setUserFilter(chip.id)}
                      className={`px-2.5 py-1 rounded text-xs font-medium border transition ${
                        userFilter === chip.id
                          ? 'bg-sky-600 text-white border-sky-500'
                          : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {chip.label}
                    </button>
                  ))}
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2.5 px-3">Account</th>
                        <th className="py-2.5 px-3">Role / Classification</th>
                        <th className="py-2.5 px-3">Groups</th>
                        <th className="py-2.5 px-3">SPNs / UAC Flags</th>
                        <th className="py-2.5 px-3">Last Logon</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {filteredUsers.map((u) => (
                        <tr key={u.dn} className="hover:bg-slate-800/30">
                          <td className="py-2.5 px-3">
                            <div className="font-mono font-semibold text-slate-100">
                              {u.sam_account_name}
                            </div>
                            <div className="text-[11px] text-slate-400">
                              {u.cn} {u.title ? `• ${u.title}` : ''}
                            </div>
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="flex flex-wrap gap-1">
                              {u.is_privileged && (
                                <span className="px-2 py-0.5 rounded bg-red-500/15 text-red-300 border border-red-500/30">
                                  Privileged
                                </span>
                              )}
                              {u.is_service_account && (
                                <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                  Service
                                </span>
                              )}
                              {u.is_inactive && (
                                <span className="px-2 py-0.5 rounded bg-yellow-500/15 text-yellow-300 border border-yellow-500/30">
                                  Inactive ({u.inactive_days}d)
                                </span>
                              )}
                              {!u.enabled && (
                                <span className="px-2 py-0.5 rounded bg-slate-700 text-slate-300">
                                  Disabled
                                </span>
                              )}
                              {u.enabled && !u.is_privileged && !u.is_service_account && !u.is_inactive && (
                                <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                                  Standard Active
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-slate-300 font-mono">
                            {u.groups.length > 0 ? u.groups.join(', ') : 'Domain Users'}
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="space-y-1">
                              {u.spns.map((spn) => (
                                <div key={spn} className="font-mono text-[11px] text-orange-300">
                                  SPN: {spn}
                                </div>
                              ))}
                              <div className="flex flex-wrap gap-1">
                                {u.uac_flags
                                  .filter((fl) => fl !== 'NORMAL_ACCOUNT')
                                  .map((fl) => (
                                    <span
                                      key={fl}
                                      className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700"
                                    >
                                      {fl}
                                    </span>
                                  ))}
                              </div>
                            </div>
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-400">
                            {u.last_logon ? u.last_logon.slice(0, 10) : 'Never / N/A'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Tab 3: Computers & Domain Controllers */}
            {subTab === 'computers' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {filteredComputers.map((comp) => (
                  <div
                    key={comp.dn}
                    className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <Server
                            className={`w-4 h-4 ${
                              comp.is_domain_controller ? 'text-sky-400' : 'text-indigo-400'
                            }`}
                          />
                          <span className="font-mono font-semibold text-sm text-slate-100">
                            {comp.sam_account_name}
                          </span>
                        </div>
                        <p className="text-xs font-mono text-slate-400 mt-0.5">{comp.dns_hostname}</p>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {comp.is_domain_controller && (
                          <span className="text-[11px] px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/40 font-semibold">
                            Domain Controller
                          </span>
                        )}
                        {comp.unconstrained_delegation && (
                          <span className="text-[11px] px-2 py-0.5 rounded-full bg-red-500/15 text-red-300 border border-red-500/40 font-semibold">
                            Unconstrained Delegation
                          </span>
                        )}
                      </div>
                    </div>
                    <p className="text-xs text-slate-300">
                      OS: {comp.operating_system}{' '}
                      {comp.os_version ? `(${comp.os_version})` : ''}
                    </p>
                    {comp.fsmo_roles.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-1">
                        {comp.fsmo_roles.map((role) => (
                          <span
                            key={role}
                            className="text-[11px] px-2 py-0.5 rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/30"
                          >
                            FSMO: {role}
                          </span>
                        ))}
                      </div>
                    )}
                    <p className="text-[11px] font-mono text-slate-500">{comp.dn}</p>
                  </div>
                ))}
              </div>
            )}

            {/* Tab 4: Security Groups */}
            {subTab === 'groups' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {filteredGroups.map((grp) => (
                  <div
                    key={grp.dn}
                    className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-sm text-slate-100">{grp.name}</span>
                      <span
                        className={`text-xs px-2 py-0.5 rounded-full border font-medium ${
                          grp.privilege_tier.includes('Tier 0')
                            ? 'bg-red-500/15 text-red-300 border-red-500/40'
                            : grp.privilege_tier.includes('Tier 1')
                            ? 'bg-orange-500/15 text-orange-300 border-orange-500/40'
                            : 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}
                      >
                        {grp.privilege_tier}
                      </span>
                    </div>
                    {grp.description && <p className="text-xs text-slate-400">{grp.description}</p>}
                    <p className="text-xs text-slate-300">
                      Members ({grp.member_count}):
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {grp.members.map((m) => (
                        <span
                          key={m}
                          className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700"
                        >
                          {m.split(',')[0]}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Tab 5: Organizational Unit Tree */}
            {subTab === 'ou-tree' && (
              <div>
                <p className="text-xs text-slate-400 mb-2">
                  Hierarchical Organizational Unit structure discovered under{' '}
                  <code className="text-sky-300">{activeAudit.base_dn}</code>:
                </p>
                <OuNodeCard node={activeAudit.ou_tree} searchQuery={searchQuery} />
              </div>
            )}

            {/* Tab 6: GPOs & Domain Trusts */}
            {subTab === 'gpos-trusts' && (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-sky-400" />
                    Group Policy Objects ({activeAudit.gpos.length})
                  </h3>
                  {activeAudit.gpos.map((gpo) => (
                    <div
                      key={gpo.dn}
                      className="bg-slate-900/70 border border-slate-800 rounded-xl p-3.5 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-sm text-slate-100">
                          {gpo.display_name}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">
                          v{gpo.version} • flags={gpo.flags}
                        </span>
                      </div>
                      {gpo.description && (
                        <p className="text-xs text-slate-400">{gpo.description}</p>
                      )}
                      <p className="text-[11px] font-mono text-sky-300/90 break-all">
                        {gpo.sysvol_path}
                      </p>
                    </div>
                  ))}
                </div>

                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                    <GitFork className="w-4 h-4 text-amber-400" />
                    Domain Trust Relationships ({activeAudit.trusts.length})
                  </h3>
                  {activeAudit.trusts.map((trust) => {
                    const sidFilteringOff = trust.attributes
                      .toLowerCase()
                      .includes('disabled');
                    return (
                      <div
                        key={trust.dn}
                        className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="flex items-center gap-2 font-mono text-xs text-slate-100">
                            <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700">
                              vulnscope.lab
                            </span>
                            <span className="text-sky-400">⇄</span>
                            <span className="px-2 py-0.5 rounded bg-indigo-950/70 border border-indigo-700/60 text-indigo-200">
                              {trust.partner}
                            </span>
                          </div>
                          <span
                            className={`text-[11px] px-2 py-0.5 rounded-full border font-semibold ${
                              sidFilteringOff
                                ? 'bg-orange-500/15 text-orange-300 border-orange-500/40'
                                : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                            }`}
                          >
                            {sidFilteringOff ? 'SID Filtering Disabled' : 'SID Filtering Enforced'}
                          </span>
                        </div>
                        <div className="text-xs text-slate-300">
                          Direction: <span className="font-semibold">{trust.direction}</span> • Type:{' '}
                          <span className="font-semibold">{trust.trust_type}</span>
                        </div>
                        {trust.description && (
                          <p className="text-xs text-slate-400">{trust.description}</p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </>
      )}

      <FindingModal
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onStatusChange={handleFindingStatusChange}
      />
    </div>
  );
};
