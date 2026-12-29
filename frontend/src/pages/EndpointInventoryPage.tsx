import React, { useEffect, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Download,
  Laptop,
  RefreshCw,
  RotateCcw,
  Search,
} from 'lucide-react';
import { EndpointProfileDrawer } from '../components/EndpointProfileDrawer';
import { api } from '../services/api';
import type { EndpointDevice, EndpointListResponse } from '../types';

const PROTECTION_BADGES: Record<string, string> = {
  Protected: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  'At Risk': 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  'Critical Exposure': 'bg-red-500/15 text-red-300 border-red-500/40',
};

const RISK_TEXT: Record<string, string> = {
  Critical: 'text-red-400 font-bold',
  High: 'text-orange-400 font-bold',
  Medium: 'text-yellow-300 font-semibold',
  Low: 'text-blue-400 font-semibold',
  Minimal: 'text-emerald-400 font-semibold',
};

export const EndpointInventoryPage: React.FC = () => {
  const [data, setData] = useState<EndpointListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedDevice, setSelectedDevice] = useState<EndpointDevice | null>(null);

  const [search, setSearch] = useState('');
  const [osFilter, setOsFilter] = useState('');
  const [department, setDepartment] = useState('');
  const [category, setCategory] = useState('');
  const [protection, setProtection] = useState('');
  const [compliance, setCompliance] = useState('');
  const [onlineStatus, setOnlineStatus] = useState('');

  const [sortBy, setSortBy] = useState('risk_score');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);

  const loadInventory = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listEndpoints({
        search: search || undefined,
        os: osFilter || undefined,
        department: department || undefined,
        category: category || undefined,
        protection: protection || undefined,
        compliance: compliance || undefined,
        online: onlineStatus || undefined,
        sort_by: sortBy,
        sort_dir: sortDir,
        page,
        page_size: pageSize,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load device inventory');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadInventory();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [osFilter, department, category, protection, compliance, onlineStatus, sortBy, sortDir, page, pageSize]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    void loadInventory();
  };

  const handleSort = (col: string) => {
    if (sortBy === col) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(col);
      setSortDir(col === 'hostname' || col === 'department' || col === 'operating_system' ? 'asc' : 'desc');
    }
    setPage(1);
  };

  const handleClearFilters = () => {
    setSearch('');
    setOsFilter('');
    setDepartment('');
    setCategory('');
    setProtection('');
    setCompliance('');
    setOnlineStatus('');
    setSortBy('risk_score');
    setSortDir('desc');
    setPage(1);
  };

  // Trigger reload cleanly when search becomes empty via clear button
  useEffect(() => {
    if (
      search === '' &&
      osFilter === '' &&
      department === '' &&
      category === '' &&
      protection === '' &&
      compliance === '' &&
      onlineStatus === ''
    ) {
      void loadInventory();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  const renderSortIcon = (col: string) => {
    if (sortBy !== col) return <ArrowUpDown className="w-3.5 h-3.5 text-slate-500" />;
    return sortDir === 'asc' ? (
      <ArrowUp className="w-3.5 h-3.5 text-sky-400" />
    ) : (
      <ArrowDown className="w-3.5 h-3.5 text-sky-400" />
    );
  };

  const exportUrl = api.getEndpointExportCsvUrl({
    search: search || undefined,
    os: osFilter || undefined,
    department: department || undefined,
    category: category || undefined,
    protection: protection || undefined,
    compliance: compliance || undefined,
    online: onlineStatus || undefined,
  });

  const hasActiveFilters = Boolean(
    search || osFilter || department || category || protection || compliance || onlineStatus
  );

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold text-slate-100">Device Inventory</h1>
            <span className="text-xs px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30 font-semibold">
              Simulated Enterprise Environment
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Search, filter, sort, and inspect all managed endpoints. Click any device row to open its full security profile.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => void loadInventory()}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-200 border border-slate-700 cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" />
            Refresh
          </button>
          <a
            href={exportUrl}
            download
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-sm font-medium text-white"
          >
            <Download className="w-4 h-4" />
            Export CSV
          </a>
        </div>
      </div>

      {/* Search & Filter Controls */}
      <form
        onSubmit={handleSearchSubmit}
        className="bg-[#0f172a] border border-slate-800 rounded-xl p-4 space-y-3"
      >
        <div className="flex flex-wrap gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search hostname, EP-ID, assigned employee, OS, or department..."
              className="w-full h-10 bg-[#080d1a] border border-slate-700 rounded-lg pl-9 pr-3 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
            />
          </div>
          <button
            type="submit"
            className="px-4 h-10 rounded-lg bg-sky-600 hover:bg-sky-500 text-sm font-medium text-white cursor-pointer"
          >
            Search
          </button>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={handleClearFilters}
              className="inline-flex items-center gap-1.5 px-3.5 h-10 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Clear All Filters
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
          <select
            value={osFilter}
            onChange={(e) => {
              setOsFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by Operating System"
            className="h-9 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
          >
            <option value="">All Operating Systems</option>
            <option value="Windows">Windows</option>
            <option value="macOS">macOS</option>
            <option value="Linux">Linux</option>
          </select>

          <select
            value={department}
            onChange={(e) => {
              setDepartment(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by Department"
            className="h-9 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
          >
            <option value="">All Departments</option>
            <option value="Engineering">Engineering</option>
            <option value="Finance">Finance</option>
            <option value="Human Resources">Human Resources</option>
            <option value="Marketing">Marketing</option>
            <option value="IT Operations">IT Operations</option>
            <option value="Executive Management">Executive Management</option>
          </select>

          <select
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by Device Category"
            className="h-9 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
          >
            <option value="">All Categories</option>
            <option value="Laptop">Laptop</option>
            <option value="Desktop">Desktop</option>
            <option value="Workstation">Workstation</option>
            <option value="Server">Server</option>
          </select>

          <select
            value={protection}
            onChange={(e) => {
              setProtection(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by Protection Status"
            className="h-9 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
          >
            <option value="">All Protection States</option>
            <option value="Protected">Protected</option>
            <option value="At Risk">At Risk</option>
            <option value="Critical Exposure">Critical Exposure</option>
          </select>

          <select
            value={compliance}
            onChange={(e) => {
              setCompliance(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by Compliance Status"
            className="h-9 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
          >
            <option value="">All Compliance States</option>
            <option value="Compliant">Compliant</option>
            <option value="Partially Compliant">Partially Compliant</option>
            <option value="Non-Compliant">Non-Compliant</option>
          </select>

          <select
            value={onlineStatus}
            onChange={(e) => {
              setOnlineStatus(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by Online Status"
            className="h-9 bg-[#080d1a] border border-slate-700 rounded-lg px-2.5 text-xs text-slate-200"
          >
            <option value="">Online &amp; Offline</option>
            <option value="Online">Online</option>
            <option value="Offline">Offline</option>
          </select>
        </div>
      </form>

      {error && (
        <div className="bg-red-500/10 border border-red-500/40 rounded-lg p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Inventory Table / Mobile Cards */}
      <div className="bg-[#0f172a] border border-slate-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-10 text-center text-slate-400 text-sm">Loading device inventory...</div>
        ) : !data || data.items.length === 0 ? (
          <div className="p-12 text-center text-slate-500 text-sm space-y-2">
            <Laptop className="w-9 h-9 mx-auto text-slate-600" />
            <p>No simulated endpoints match the active filters.</p>
          </div>
        ) : (
          <>
            {/* Mobile Cards */}
            <div className="md:hidden divide-y divide-slate-800/70">
              {data.items.map((dev) => (
                <button
                  key={dev.endpoint_id}
                  type="button"
                  onClick={() => setSelectedDevice(dev)}
                  className="w-full text-left p-4 space-y-2 hover:bg-slate-800/40 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-sky-400 font-semibold">
                      {dev.endpoint_id} • {dev.hostname}
                    </span>
                    <span
                      className={`text-[11px] px-2 py-0.5 rounded-full border ${
                        PROTECTION_BADGES[dev.protection_status] || PROTECTION_BADGES['At Risk']
                      }`}
                    >
                      {dev.protection_status}
                    </span>
                  </div>
                  <div className="text-xs text-slate-300">
                    {dev.operating_system} ({dev.device_category}) • {dev.department}
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-400">Compliance: {dev.compliance_percentage}%</span>
                    <span className={RISK_TEXT[dev.risk_level] || 'text-slate-200'}>
                      Risk: {dev.risk_score} ({dev.risk_level})
                    </span>
                  </div>
                </button>
              ))}
            </div>

            {/* Desktop Table */}
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900/90 border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('hostname')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Device Name {renderSortIcon('hostname')}
                      </button>
                    </th>
                    <th className="px-3 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('operating_system')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Operating System {renderSortIcon('operating_system')}
                      </button>
                    </th>
                    <th className="px-3 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('department')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Department {renderSortIcon('department')}
                      </button>
                    </th>
                    <th className="px-3 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('protection_status')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Protection Status {renderSortIcon('protection_status')}
                      </button>
                    </th>
                    <th className="px-3 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('compliance_percentage')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Compliance % {renderSortIcon('compliance_percentage')}
                      </button>
                    </th>
                    <th className="px-3 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('risk_score')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Risk Score {renderSortIcon('risk_score')}
                      </button>
                    </th>
                    <th className="px-3 py-3">
                      <button
                        type="button"
                        onClick={() => handleSort('last_checkin')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 cursor-pointer"
                      >
                        Last Check-In {renderSortIcon('last_checkin')}
                      </button>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.items.map((dev) => (
                    <tr
                      key={dev.endpoint_id}
                      onClick={() => setSelectedDevice(dev)}
                      className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono text-xs font-semibold text-sky-400">
                          {dev.hostname}
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {dev.endpoint_id} • {dev.assigned_employee}
                        </div>
                      </td>
                      <td className="px-3 py-3 text-xs text-slate-200">
                        <div>{dev.operating_system}</div>
                        <div className="text-[11px] text-slate-400">{dev.device_category}</div>
                      </td>
                      <td className="px-3 py-3 text-xs text-slate-300">{dev.department}</td>
                      <td className="px-3 py-3">
                        <span
                          className={`inline-flex items-center text-xs px-2.5 py-0.5 rounded-full border font-medium ${
                            PROTECTION_BADGES[dev.protection_status] || PROTECTION_BADGES['At Risk']
                          }`}
                        >
                          {dev.protection_status}
                        </span>
                      </td>
                      <td className="px-3 py-3 text-xs">
                        <div className="flex items-center gap-2">
                          <div className="w-14 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                            <div
                              className={`h-full ${
                                dev.compliance_percentage >= 85
                                  ? 'bg-emerald-400'
                                  : dev.compliance_percentage >= 65
                                  ? 'bg-yellow-400'
                                  : 'bg-red-400'
                              }`}
                              style={{ width: `${dev.compliance_percentage}%` }}
                            />
                          </div>
                          <span className="font-mono text-slate-200">{dev.compliance_percentage}%</span>
                        </div>
                      </td>
                      <td className="px-3 py-3 text-xs">
                        <span className={RISK_TEXT[dev.risk_level] || 'text-slate-200'}>
                          {dev.risk_score}
                        </span>{' '}
                        <span className="text-slate-400">({dev.risk_level})</span>
                      </td>
                      <td className="px-3 py-3 text-xs whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`w-2 h-2 rounded-full ${
                              dev.online_status === 'Online' ? 'bg-emerald-400' : 'bg-slate-500'
                            }`}
                          />
                          <span className="text-slate-300">{dev.online_status}</span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {new Date(dev.last_checkin).toLocaleDateString()}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination Footer */}
            <div className="px-4 py-3 border-t border-slate-800 bg-slate-900/50 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
              <div>
                Showing{' '}
                <strong className="text-slate-200">
                  {(data.page - 1) * data.page_size + 1}–
                  {Math.min(data.page * data.page_size, data.total)}
                </strong>{' '}
                of <strong className="text-slate-200">{data.total}</strong> endpoints
              </div>

              <div className="flex items-center gap-3">
                <select
                  value={pageSize}
                  onChange={(e) => {
                    setPageSize(Number(e.target.value));
                    setPage(1);
                  }}
                  aria-label="Rows per page"
                  className="bg-[#080d1a] border border-slate-700 rounded-lg px-2 py-1 text-xs text-slate-200"
                >
                  <option value={10}>10 / page</option>
                  <option value={15}>15 / page</option>
                  <option value={25}>25 / page</option>
                  <option value={50}>50 / page</option>
                </select>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={data.page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 cursor-pointer"
                    aria-label="Previous page"
                  >
                    <ChevronLeft className="w-4 h-4" />
                  </button>
                  <span className="px-2 font-mono text-slate-200">
                    Page {data.page} / {data.total_pages}
                  </span>
                  <button
                    type="button"
                    disabled={data.page >= data.total_pages}
                    onClick={() => setPage((p) => Math.min(data.total_pages, p + 1))}
                    className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 cursor-pointer"
                    aria-label="Next page"
                  >
                    <ChevronRight className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          </>
        )}
      </div>

      <EndpointProfileDrawer
        device={selectedDevice}
        onClose={() => setSelectedDevice(null)}
        onDeviceUpdated={(updated) => setSelectedDevice(updated)}
        onSimulationUpdated={() => void loadInventory()}
      />
    </div>
  );
};
