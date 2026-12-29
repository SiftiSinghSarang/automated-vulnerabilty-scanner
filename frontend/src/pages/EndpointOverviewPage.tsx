import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  HardDrive,
  Laptop,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EndpointProfileDrawer } from '../components/EndpointProfileDrawer';
import type { NavPage } from '../components/Sidebar';
import { api } from '../services/api';
import type { EndpointDevice, EndpointOverviewData } from '../types';

interface EndpointOverviewPageProps {
  onNavigate: (page: NavPage) => void;
}

const EVENT_SEV_STYLES: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
  Low: 'bg-blue-500/15 text-blue-300 border-blue-500/40',
  Informational: 'bg-slate-700/40 text-slate-300 border-slate-600',
};

export const EndpointOverviewPage: React.FC<EndpointOverviewPageProps> = ({ onNavigate }) => {
  const [data, setData] = useState<EndpointOverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedDevice, setSelectedDevice] = useState<EndpointDevice | null>(null);

  const loadOverview = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getEndpointOverview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load endpoint security overview');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadOverview();
  }, []);

  const handleOpenDeviceById = async (endpointId: string) => {
    try {
      const profile = await api.getEndpointProfile(endpointId);
      setSelectedDevice(profile);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load device profile');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin text-sky-400" />
        <span>Loading simulated enterprise endpoint telemetry...</span>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="bg-red-500/10 border border-red-500/40 rounded-xl p-5 text-red-300 flex items-center justify-between">
        <div>
          <h3 className="font-semibold">Unable to load endpoint overview</h3>
          <p className="text-sm text-red-200/80 mt-1">{error || 'Unknown error'}</p>
        </div>
        <button
          onClick={() => void loadOverview()}
          className="px-3 py-1.5 rounded-lg bg-red-500/20 hover:bg-red-500/30 text-sm cursor-pointer"
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-bold text-slate-100">Endpoint Security Overview</h1>
            <span className="text-xs px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30 font-semibold">
              {data.simulated_label}
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Dynamically computed posture telemetry across {data.total_endpoints} reproducible fictional enterprise devices (Windows, macOS, Linux &amp; Servers).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadOverview()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => onNavigate('endpoint-inventory')}
            className="px-3.5 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white cursor-pointer"
          >
            Device Inventory
          </button>
          <button
            type="button"
            onClick={() => onNavigate('endpoint-compliance')}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 cursor-pointer"
          >
            Compliance &amp; Simulator
          </button>
          <button
            type="button"
            onClick={() => onNavigate('endpoint-policies')}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 cursor-pointer"
          >
            Policies
          </button>
          <button
            type="button"
            onClick={() => onNavigate('endpoint-events')}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-sky-300 border border-sky-500/30 cursor-pointer"
          >
            Simulated EDR
          </button>
        </div>
      </div>

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Managed Endpoints</span>
            <Laptop className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 mt-2">{data.total_endpoints}</div>
          <div className="text-[11px] text-slate-500 mt-1">6 enterprise departments</div>
        </div>

        <div className="bg-[#0f172a] border border-emerald-500/30 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-emerald-300">
            <span>Compliant Devices</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-300 mt-2">{data.compliant_devices}</div>
          <div className="text-[11px] text-slate-400 mt-1">
            {((data.compliant_devices / Math.max(1, data.total_endpoints)) * 100).toFixed(1)}% compliant fleet
          </div>
        </div>

        <div className="bg-[#0f172a] border border-orange-500/30 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-orange-300">
            <span>Non-Compliant</span>
            <AlertTriangle className="w-4 h-4 text-orange-400" />
          </div>
          <div className="text-2xl font-bold text-orange-300 mt-2">{data.non_compliant_devices}</div>
          <div className="text-[11px] text-slate-400 mt-1">
            + {data.partially_compliant_devices} partially compliant
          </div>
        </div>

        <div className="bg-[#0f172a] border border-red-500/30 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-red-400">
            <span>High-Risk Endpoints</span>
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-2xl font-bold text-red-400 mt-2">{data.high_risk_endpoints}</div>
          <div className="text-[11px] text-slate-400 mt-1">Critical or High risk tier</div>
        </div>

        <div className="bg-[#0f172a] border border-sky-500/30 rounded-xl p-4 col-span-2 sm:col-span-1">
          <div className="flex items-center justify-between text-xs text-sky-300">
            <span>Endpoint Security Score</span>
            <ShieldCheck className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-sky-300 mt-2">
            {data.overall_security_score}
            <span className="text-xs font-normal text-slate-400"> / 100</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1">Composite posture rating</div>
        </div>
      </div>

      {/* Control Coverage & Inactive Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        {[
          { label: 'Antivirus Coverage', value: `${data.antivirus_coverage_pct}%`, icon: Shield, color: 'text-emerald-400' },
          { label: 'Firewall Coverage', value: `${data.firewall_coverage_pct}%`, icon: ShieldCheck, color: 'text-sky-400' },
          { label: 'Disk Encryption', value: `${data.disk_encryption_coverage_pct}%`, icon: HardDrive, color: 'text-indigo-400' },
          { label: 'Patch Compliance', value: `${data.patch_compliance_pct}%`, icon: CheckCircle2, color: 'text-amber-300' },
          { label: 'Inactive Devices (>14d)', value: String(data.inactive_devices), icon: WifiOff, color: 'text-rose-400' },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>{card.label}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className={`text-xl font-bold mt-1.5 ${card.color}`}>{card.value}</div>
            </div>
          );
        })}
      </div>

      {/* Charts Row 1: OS Distribution Donut & Risk Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-base font-semibold text-slate-100">Operating System Distribution</h2>
          <p className="text-xs text-slate-400 mt-0.5">Fleet breakdown across Windows, macOS, and Linux platforms</p>

          <div className="h-64 flex flex-col sm:flex-row items-center justify-center gap-4 mt-2">
            <div className="w-full sm:w-1/2 h-full min-h-[200px]">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.os_distribution}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={56}
                    outerRadius={84}
                    paddingAngle={3}
                  >
                    {data.os_distribution.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '0.5rem',
                      color: '#f8fafc',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="space-y-2.5 text-sm">
              {data.os_distribution.map((item) => (
                <div key={item.name} className="flex items-center justify-between gap-6">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                    <span className="text-slate-200">{item.name}</span>
                  </div>
                  <span className="font-mono font-semibold text-slate-100">
                    {item.value} ({((item.value / Math.max(1, data.total_endpoints)) * 100).toFixed(0)}%)
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-base font-semibold text-slate-100">Endpoint Risk Distribution</h2>
          <p className="text-xs text-slate-400 mt-0.5">Endpoints grouped by calculated multi-factor risk level</p>
          <div className="h-64 mt-3">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.risk_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="level" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    color: '#f8fafc',
                  }}
                />
                <Bar dataKey="count" name="Endpoints" radius={[6, 6, 0, 0]}>
                  {data.risk_distribution.map((entry) => (
                    <Cell key={entry.level} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Charts Row 2: 30-Day Compliance Trend & Department-wise Security Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-base font-semibold text-slate-100">30-Day Compliance Trend</h2>
          <p className="text-xs text-slate-400 mt-0.5">Fleet compliant rate (%) vs average policy check adherence</p>
          <div className="h-64 mt-3">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.compliance_trend_30d}>
                <defs>
                  <linearGradient id="epCompGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} interval={4} />
                <YAxis domain={[40, 100]} stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    color: '#f8fafc',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="avg_compliance_pct"
                  name="Avg Control Compliance %"
                  stroke="#34d399"
                  strokeWidth={2}
                  fill="none"
                />
                <Area
                  type="monotone"
                  dataKey="compliant_pct"
                  name="Fully Compliant Devices %"
                  stroke="#0ea5e9"
                  strokeWidth={2}
                  fill="url(#epCompGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-base font-semibold text-slate-100">Department-Wise Security Comparison</h2>
          <p className="text-xs text-slate-400 mt-0.5">Average compliance %, risk score, and high-risk endpoints per department</p>
          {/* Mobile Cards for Department Comparison */}
          <div className="mt-3 space-y-2.5 sm:hidden">
            {data.department_comparison.map((dept) => (
              <div key={dept.department} className="bg-slate-900/70 border border-slate-800 rounded-lg p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{dept.department}</span>
                  <span className="font-mono text-slate-400">{dept.device_count} devices</span>
                </div>
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-400">Compliance: <strong className="text-sky-300 font-mono">{dept.avg_compliance_pct}%</strong></span>
                  <span className="text-slate-400">Risk: <strong className="text-slate-200 font-mono">{dept.avg_risk_score}</strong></span>
                  <span className={dept.high_risk_count > 0 ? 'text-red-300 font-mono' : 'text-emerald-300 font-mono'}>
                    High Risk: {dept.high_risk_count}
                  </span>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-3 overflow-x-auto hidden sm:block">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3">Department</th>
                  <th className="py-2 px-2">Devices</th>
                  <th className="py-2 px-2">Avg Compliance</th>
                  <th className="py-2 px-2">Avg Risk</th>
                  <th className="py-2 pl-2">High Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.department_comparison.map((dept) => (
                  <tr key={dept.department} className="hover:bg-slate-800/40">
                    <td className="py-2.5 pr-3 font-medium text-slate-100">{dept.department}</td>
                    <td className="py-2.5 px-2 font-mono text-slate-300">{dept.device_count}</td>
                    <td className="py-2.5 px-2">
                      <div className="flex items-center gap-2">
                        <div className="w-16 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className="h-full bg-sky-400"
                            style={{ width: `${Math.min(100, dept.avg_compliance_pct)}%` }}
                          />
                        </div>
                        <span className="font-mono text-slate-200">{dept.avg_compliance_pct}%</span>
                      </div>
                    </td>
                    <td className="py-2.5 px-2 font-mono text-slate-300">{dept.avg_risk_score}</td>
                    <td className="py-2.5 pl-2">
                      <span
                        className={`px-2 py-0.5 rounded font-mono ${
                          dept.high_risk_count > 0
                            ? 'bg-red-500/15 text-red-300 border border-red-500/30'
                            : 'bg-emerald-500/10 text-emerald-300 border border-emerald-500/30'
                        }`}
                      >
                        {dept.high_risk_count}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Bottom Grid: Devices Requiring Attention & Recent Synthetic Security Events */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Devices Requiring Attention</h2>
              <p className="text-xs text-slate-400">Click any endpoint to inspect its detailed compliance profile</p>
            </div>
            <button
              onClick={() => onNavigate('endpoint-inventory')}
              className="text-xs text-sky-400 hover:underline cursor-pointer"
            >
              View inventory →
            </button>
          </div>

          <div className="space-y-2.5">
            {data.attention_devices.map((dev) => (
              <button
                key={dev.endpoint_id}
                type="button"
                onClick={() => setSelectedDevice(dev)}
                className="w-full text-left flex items-center justify-between gap-3 bg-slate-900/70 hover:bg-slate-800/80 border border-slate-800/90 rounded-lg px-3.5 py-2.5 transition cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-sky-400">{dev.endpoint_id}</span>
                    <span className="text-sm font-medium text-slate-100 truncate">{dev.hostname}</span>
                  </div>
                  <div className="text-xs text-slate-400 mt-0.5">
                    {dev.operating_system} • {dev.department} • {dev.compliance_percentage}% compliant
                  </div>
                </div>
                <span
                  className={`text-xs px-2.5 py-0.5 rounded-full border font-semibold shrink-0 ${
                    EVENT_SEV_STYLES[dev.risk_level] || EVENT_SEV_STYLES.Medium
                  }`}
                >
                  Risk {dev.risk_score}
                </span>
              </button>
            ))}
          </div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Recent Synthetic Security Events</h2>
              <p className="text-xs text-slate-400">Latest telemetry alerts across simulated corporate devices</p>
            </div>
          </div>

          <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
            {data.recent_events.slice(0, 8).map((ev) => (
              <button
                key={ev.event_id}
                type="button"
                onClick={() => void handleOpenDeviceById(ev.endpoint_id)}
                className="w-full text-left bg-slate-900/70 hover:bg-slate-800/80 border border-slate-800/90 rounded-lg px-3.5 py-2.5 transition cursor-pointer"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-100 truncate">{ev.title}</span>
                  <span
                    className={`text-[11px] px-2 py-0.5 rounded-full border shrink-0 ${
                      EVENT_SEV_STYLES[ev.severity] || EVENT_SEV_STYLES.Informational
                    }`}
                  >
                    {ev.severity}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400 mt-1">
                  <span className="font-mono text-sky-300">{ev.hostname}</span>
                  <span>{ev.department}</span>
                </div>
              </button>
            ))}
          </div>
        </div>
      </div>

      <EndpointProfileDrawer
        device={selectedDevice}
        onClose={() => setSelectedDevice(null)}
        onDeviceUpdated={(updated) => setSelectedDevice(updated)}
        onSimulationUpdated={() => void loadOverview()}
      />
    </div>
  );
};
