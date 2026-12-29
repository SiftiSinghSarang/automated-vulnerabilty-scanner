import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  BellRing,
  ChevronLeft,
  ChevronRight,
  Download,
  Kanban,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Sparkles,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EdrIncidentDrawer } from '../components/EdrIncidentDrawer';
import { api } from '../services/api';
import type { EdrDashboardData, EdrEventListResponse, EdrIncident } from '../types';

type EdrSubTab = 'analytics' | 'investigations' | 'kanban' | 'events';

const SEV_BADGE: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
  Low: 'bg-blue-500/15 text-blue-300 border-blue-500/40',
  Informational: 'bg-slate-700/40 text-slate-300 border-slate-600',
};

const KANBAN_STATUSES = ['New', 'Investigating', 'Contained', 'Remediated', 'Closed'] as const;

const ALLOWED_NEXT: Record<string, string[]> = {
  New: ['Investigating', 'Closed'],
  Investigating: ['Contained', 'Remediated', 'Closed'],
  Contained: ['Remediated', 'Investigating', 'Closed'],
  Remediated: ['Closed', 'Investigating'],
  Closed: ['Investigating'],
};

export const EndpointEventsPage: React.FC = () => {
  const [tab, setTab] = useState<EdrSubTab>('analytics');
  const [data, setData] = useState<EdrDashboardData | null>(null);
  const [eventsData, setEventsData] = useState<EdrEventListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<EdrIncident | null>(null);

  // Filters
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [department, setDepartment] = useState('');
  const [osFilter, setOsFilter] = useState('');
  const [status, setStatus] = useState('');
  const [dateRange, setDateRange] = useState('all');
  const [incPage, setIncPage] = useState(1);
  const [evPage, setEvPage] = useState(1);

  // Correlation config
  const [timeWindow, setTimeWindow] = useState(60);
  const [deduplicate, setDeduplicate] = useState(true);

  // Live Interactive Incident Simulation Demo Player
  const [demoPanelOpen, setDemoPanelOpen] = useState(false);
  const [selectedScenario, setSelectedScenario] = useState('ransomware_chain');
  const [demoPlaying, setDemoPlaying] = useState(false);
  const [demoLastEventTitle, setDemoLastEventTitle] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  const loadDashboard = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getEdrOverview({
        search: search || undefined,
        severity: severity || undefined,
        category: category || undefined,
        department: department || undefined,
        os: osFilter || undefined,
        status: status || undefined,
        date_range: dateRange,
        page: incPage,
        page_size: 12,
      });
      setData(res);
      setTimeWindow(res.correlation_config.time_window_minutes);
      setDeduplicate(res.correlation_config.deduplicate_alerts);

      const evRes = await api.listEdrEvents({
        search: search || undefined,
        severity: severity || undefined,
        category: category || undefined,
        department: department || undefined,
        os: osFilter || undefined,
        date_range: dateRange,
        page: evPage,
        page_size: 15,
      });
      setEventsData(evRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load Simulated EDR Operations');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDashboard();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, category, department, osFilter, status, dateRange, incPage, evPage]);

  // Timed sequence player for Demo Experience
  useEffect(() => {
    if (!demoPlaying) {
      if (timerRef.current) window.clearInterval(timerRef.current);
      timerRef.current = null;
      return;
    }

    const advanceOne = async () => {
      try {
        const res = await api.stepEdrDemo(selectedScenario);
        setData(res.overview);
        if (res.injected_event) {
          setDemoLastEventTitle(`${res.injected_event.severity}: ${res.injected_event.title}`);
        }
        if (res.completed) {
          setDemoPlaying(false);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Demo step failed');
        setDemoPlaying(false);
      }
    };

    void advanceOne();
    timerRef.current = window.setInterval(() => {
      void advanceOne();
    }, 2000);

    return () => {
      if (timerRef.current) window.clearInterval(timerRef.current);
    };
  }, [demoPlaying, selectedScenario]);

  const handleStartSimulationClick = () => {
    setDemoPanelOpen(true);
    setDemoPlaying(true);
  };

  const handleRestartDemo = async () => {
    setDemoPlaying(false);
    const resetOv = await api.resetEdrDemo();
    setData(resetOv);
    setDemoLastEventTitle(null);
    setDemoPlaying(true);
  };

  const handleResetDemo = async () => {
    setDemoPlaying(false);
    const resetOv = await api.resetEdrDemo();
    setData(resetOv);
    setDemoLastEventTitle(null);
  };

  const handleResetAllEdr = async () => {
    setDemoPlaying(false);
    setError(null);
    const res = await api.resetEdrAll();
    setData(res);
    setDemoLastEventTitle(null);
    setSelectedIncident(null);
    await loadDashboard();
  };

  const handleCorrelationApply = async (nextWindow: number, nextDedup: boolean) => {
    setError(null);
    try {
      const res = await api.updateEdrCorrelation({
        time_window_minutes: nextWindow,
        deduplicate_alerts: nextDedup,
      });
      setData(res);
      setTimeWindow(res.correlation_config.time_window_minutes);
      setDeduplicate(res.correlation_config.deduplicate_alerts);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update correlation config');
    }
  };

  const handleKanbanTransition = async (incidentId: string, targetStatus: string) => {
    setError(null);
    try {
      await api.transitionEdrIncident(incidentId, { status: targetStatus });
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Transition blocked');
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setIncPage(1);
    setEvPage(1);
    void loadDashboard();
  };

  if (loading && !data) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin text-sky-400" />
        <span>Correlating 540+ synthetic EDR security alerts...</span>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-6 text-red-200 text-sm">
        {error || 'Unable to load EDR dashboard.'}
      </div>
    );
  }

  const { kpis, charts, correlation_config: corr } = data;
  const activeScenarioMeta = data.demo_state.scenarios.find((s) => s.scenario_id === selectedScenario) || data.demo_state.scenarios[0];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-1.5">
            <span className="text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30">
              {data.simulated_label}
            </span>
            <span className="text-[11px] font-semibold px-2.5 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30">
              Educational Simulation • {corr.raw_event_count} Events Correlated
            </span>
            <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700 font-mono">
              {corr.time_window_minutes}m window • {corr.suppressed_duplicates} duplicates suppressed
            </span>
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <BellRing className="w-6 h-6 text-sky-400" />
            Simulated Endpoint Detection &amp; Response (EDR)
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Reproducible synthetic security alert stream, incident correlation, interactive response timelines, and Kanban SOC triage.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleStartSimulationClick}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer shadow-md shadow-sky-950/50"
          >
            <Sparkles className="w-4 h-4" /> Start Incident Simulation
          </button>
          <a
            href={api.getEdrEventsCsvUrl({
              search: search || undefined,
              severity: severity || undefined,
              category: category || undefined,
              department: department || undefined,
              os: osFilter || undefined,
              date_range: dateRange,
            })}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium"
          >
            <Download className="w-3.5 h-3.5 text-sky-400" /> Export Events CSV
          </a>
          <button
            type="button"
            onClick={() => void handleResetAllEdr()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Reset Baseline
          </button>
        </div>
      </div>

      {/* Live Demo Experience Player Panel */}
      {(demoPanelOpen || data.demo_state.current_step > 0) && activeScenarioMeta && (
        <section className="bg-gradient-to-r from-[#0f1d38] to-[#0d1526] border border-sky-500/40 rounded-2xl p-4 space-y-3">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded bg-sky-500/20 text-sky-300 border border-sky-500/40">
                  Educational Simulation Player
                </span>
                <span className="text-xs font-mono text-slate-300">
                  Step {data.demo_state.active_scenario_id === selectedScenario ? data.demo_state.current_step : 0} / {activeScenarioMeta.total_steps}
                </span>
              </div>
              <p className="text-xs text-slate-300 mt-1">{activeScenarioMeta.description}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedScenario}
                onChange={(e) => {
                  setDemoPlaying(false);
                  setSelectedScenario(e.target.value);
                }}
                aria-label="Select simulated attack scenario"
                className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-100"
              >
                {data.demo_state.scenarios.map((s) => (
                  <option key={s.scenario_id} value={s.scenario_id}>
                    {s.title}
                  </option>
                ))}
              </select>

              {!demoPlaying ? (
                <button
                  type="button"
                  onClick={() => setDemoPlaying(true)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" /> Play
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setDemoPlaying(false)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer"
                >
                  <Pause className="w-3.5 h-3.5" /> Pause
                </button>
              )}

              <button
                type="button"
                onClick={() => void handleRestartDemo()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" /> Restart
              </button>
              <button
                type="button"
                onClick={() => void handleResetDemo()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Reset
              </button>
            </div>
          </div>

          {demoLastEventTitle && (
            <div className="bg-slate-950/80 border border-sky-500/30 rounded-lg px-3.5 py-2 text-xs text-sky-200 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>
                Latest Simulated Alert Injected: <strong>{demoLastEventTitle}</strong>
              </span>
            </div>
          )}
        </section>
      )}

      {error && (
        <div className="bg-red-950/30 border border-red-500/40 rounded-xl px-4 py-3 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* 8 Operational KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-3">
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Total Security Alerts</div>
          <div className="text-xl font-bold text-slate-100 mt-1">{kpis.total_security_alerts}</div>
          <div className="text-[10px] text-slate-500">{kpis.deduplicated_alerts} after dedup</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Critical Incidents</div>
          <div className="text-xl font-bold text-red-400 mt-1">{kpis.critical_incidents}</div>
          <div className="text-[10px] text-slate-500">Across {kpis.total_incidents} correlated</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Active Investigations</div>
          <div className="text-xl font-bold text-amber-300 mt-1">{kpis.active_investigations}</div>
          <div className="text-[10px] text-slate-500">New / Inv / Contained</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Resolved Incidents</div>
          <div className="text-xl font-bold text-emerald-400 mt-1">{kpis.resolved_incidents}</div>
          <div className="text-[10px] text-slate-500">Remediated &amp; Closed</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Isolated (Sim)</div>
          <div className="text-xl font-bold text-cyan-300 mt-1">{kpis.simulated_isolated_endpoints}</div>
          <div className="text-[10px] text-slate-500">Virtual quarantine only</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Mean Time to Detect</div>
          <div className="text-xl font-bold text-sky-400 mt-1">{kpis.mttd_minutes}m</div>
          <div className="text-[10px] text-slate-500">Synthetic latency avg</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Mean Time to Respond</div>
          <div className="text-xl font-bold text-purple-300 mt-1">{kpis.mttr_minutes}m</div>
          <div className="text-[10px] text-slate-500">From resolved records</div>
        </div>
        <div className="bg-[#0d1526] border border-slate-800 rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Protection Coverage</div>
          <div className="text-xl font-bold text-emerald-400 mt-1">{kpis.endpoint_protection_coverage_pct}%</div>
          <div className="text-[10px] text-slate-500">150-device fleet</div>
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-2">
        {[
          { id: 'analytics' as EdrSubTab, label: 'SOC Analytics & Correlation', icon: BarChart3 },
          { id: 'investigations' as EdrSubTab, label: `Incident Investigation Centre (${data.incidents.total})`, icon: ShieldAlert },
          { id: 'kanban' as EdrSubTab, label: 'Incident Kanban Board', icon: Kanban },
          { id: 'events' as EdrSubTab, label: `Synthetic Event Stream (${kpis.total_security_alerts})`, icon: Activity },
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold cursor-pointer transition-colors ${
                active
                  ? 'bg-sky-500/20 text-sky-300 border border-sky-500/40'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: SOC ANALYTICS (6 Charts + Correlation Configurator) */}
      {tab === 'analytics' && (
        <div className="space-y-6">
          {/* Correlation Controls */}
          <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <SlidersHorizontal className="w-4 h-4 text-sky-400" />
                Alert Correlation &amp; Duplicate Suppression Engine
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Groups related alerts on identical endpoints &amp; kill-chain categories within{' '}
                <strong className="text-sky-300">{timeWindow} minutes</strong> → consolidated{' '}
                <strong>{corr.raw_event_count}</strong> raw events into <strong>{corr.incident_count}</strong> incidents.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs">
              <div className="flex items-center gap-2">
                <label className="text-slate-400">Time Window:</label>
                <select
                  value={timeWindow}
                  onChange={(e) => void handleCorrelationApply(Number(e.target.value), deduplicate)}
                  aria-label="Correlation time window minutes"
                  className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-100"
                >
                  <option value={15}>15 minutes</option>
                  <option value={30}>30 minutes</option>
                  <option value={60}>60 minutes</option>
                  <option value={120}>120 minutes</option>
                  <option value={240}>240 minutes</option>
                </select>
              </div>
              <label className="inline-flex items-center gap-2 text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={deduplicate}
                  onChange={(e) => void handleCorrelationApply(timeWindow, e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900 text-sky-500"
                />
                Duplicate Alert Suppression ({corr.suppressed_duplicates} suppressed)
              </label>
            </div>
          </section>

          {/* 6 Interactive Charts Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-5">
            {/* 1. Alert Severity Distribution */}
            <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Alert Severity Distribution</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={charts.severity_distribution}
                      dataKey="count"
                      nameKey="severity"
                      innerRadius={48}
                      outerRadius={80}
                      paddingAngle={3}
                    >
                      {charts.severity_distribution.map((e) => (
                        <Cell key={e.severity} fill={e.color} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 2. Incident Trends Over 30 Days */}
            <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Incident Trends (30 Days)</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={charts.incidents_trend_30d}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="date" stroke="#64748b" fontSize={10} interval={6} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Area type="monotone" dataKey="incidents" name="Total Incidents" stroke="#38bdf8" fill="#0284c7" fillOpacity={0.25} />
                    <Area type="monotone" dataKey="critical_high" name="Critical/High" stroke="#f97316" fill="#ea580c" fillOpacity={0.2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 3. Alerts by Operating System */}
            <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Alerts by Operating System</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={charts.alerts_by_os}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Bar dataKey="count" name="Alerts" radius={[6, 6, 0, 0]}>
                      {charts.alerts_by_os.map((e) => (
                        <Cell key={e.name} fill={e.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 4. Alerts by Department */}
            <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Alerts by Department</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={charts.alerts_by_department} layout="vertical" margin={{ left: 10 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" stroke="#64748b" fontSize={11} />
                    <YAxis type="category" dataKey="department" width={115} stroke="#94a3b8" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Bar dataKey="count" name="Alerts" fill="#38bdf8" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 5. Incident Resolution Trends */}
            <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Incident Resolution Trends</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={charts.resolution_trend_30d}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="date" stroke="#64748b" fontSize={10} interval={6} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Line type="monotone" dataKey="opened" name="Opened" stroke="#f59e0b" strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="resolved" name="Resolved" stroke="#10b981" strokeWidth={2} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* 6. Endpoint Security Status */}
            <div className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">Endpoint Security Status</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={charts.endpoint_security_status}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="status" stroke="#94a3b8" fontSize={10} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Bar dataKey="count" name="Endpoints" radius={[6, 6, 0, 0]}>
                      {charts.endpoint_security_status.map((e) => (
                        <Cell key={e.status} fill={e.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: INCIDENT INVESTIGATION CENTRE */}
      {tab === 'investigations' && (
        <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-4">
          <form onSubmit={handleSearchSubmit} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-2.5 text-xs">
            <div className="relative lg:col-span-2">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search incident, host, employee..."
                className="w-full bg-slate-900 border border-slate-700 rounded-lg pl-8 pr-3 py-1.5 text-slate-100"
              />
            </div>
            <select value={severity} onChange={(e) => { setSeverity(e.target.value); setIncPage(1); }} aria-label="Filter incidents by severity" className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200">
              <option value="">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select value={status} onChange={(e) => { setStatus(e.target.value); setIncPage(1); }} aria-label="Filter incidents by status" className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200">
              <option value="">All Statuses</option>
              {KANBAN_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <select value={department} onChange={(e) => { setDepartment(e.target.value); setIncPage(1); }} aria-label="Filter incidents by department" className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200">
              <option value="">All Departments</option>
              <option value="Engineering">Engineering</option>
              <option value="Finance">Finance</option>
              <option value="Human Resources">Human Resources</option>
              <option value="Marketing">Marketing</option>
              <option value="IT Operations">IT Operations</option>
              <option value="Executive Management">Executive Management</option>
            </select>
            <select value={osFilter} onChange={(e) => { setOsFilter(e.target.value); setIncPage(1); }} aria-label="Filter incidents by OS" className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200">
              <option value="">All OS</option>
              <option value="Windows">Windows</option>
              <option value="macOS">macOS</option>
              <option value="Linux">Linux</option>
            </select>
            <select value={dateRange} onChange={(e) => { setDateRange(e.target.value); setIncPage(1); setEvPage(1); }} aria-label="Filter incidents by date range" className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200">
              <option value="all">All Dates (30d)</option>
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="14d">Last 14 Days</option>
            </select>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="text-slate-400 border-b border-slate-800">
                  <th className="py-2.5 pr-3">Incident ID</th>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Endpoint / Employee</th>
                  <th className="py-2.5 px-3">Alert Category &amp; Source</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 pl-3">Recommended Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.incidents.items.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    onClick={() => setSelectedIncident(inc)}
                    className="hover:bg-slate-900/60 cursor-pointer transition-colors"
                  >
                    <td className="py-3 pr-3 font-mono font-semibold text-sky-300 whitespace-nowrap">
                      <div>{inc.incident_id}</div>
                      <div className="text-[10px] text-slate-500">{inc.raw_event_count} alerts</div>
                    </td>
                    <td className="py-3 px-3 text-slate-400 whitespace-nowrap font-mono text-[11px]">
                      {new Date(inc.timestamp).toLocaleString()}
                    </td>
                    <td className="py-3 px-3">
                      <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                        {inc.hostname}
                        {inc.isolated_endpoint && <ShieldOff className="w-3.5 h-3.5 text-cyan-300" />}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {inc.assigned_employee} • {inc.department}
                      </div>
                    </td>
                    <td className="py-3 px-3">
                      <div className="text-slate-200 font-medium">{inc.category}</div>
                      <div className="text-[11px] text-slate-500">{inc.detection_source}</div>
                    </td>
                    <td className="py-3 px-3">
                      <span className={`px-2 py-0.5 rounded-full border text-[11px] font-semibold ${SEV_BADGE[inc.severity] || SEV_BADGE.Medium}`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700 text-[11px]">
                        {inc.status}
                      </span>
                    </td>
                    <td className="py-3 pl-3 text-slate-400 max-w-xs truncate" title={inc.recommended_action}>
                      {inc.recommended_action}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
            <span>
              Showing {(data.incidents.page - 1) * data.incidents.page_size + 1}–
              {Math.min(data.incidents.page * data.incidents.page_size, data.incidents.total)} of {data.incidents.total} incidents
            </span>
            <div className="flex items-center gap-2">
              <button type="button" disabled={incPage <= 1} onClick={() => setIncPage((p) => Math.max(1, p - 1))} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 cursor-pointer">
                <ChevronLeft className="w-3.5 h-3.5" /> Prev
              </button>
              <span className="font-mono">Page {data.incidents.page} / {data.incidents.total_pages}</span>
              <button type="button" disabled={incPage >= data.incidents.total_pages} onClick={() => setIncPage((p) => Math.min(data.incidents.total_pages, p + 1))} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 cursor-pointer">
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </section>
      )}

      {/* TAB 3: INTERACTIVE KANBAN BOARD */}
      {tab === 'kanban' && (
        <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-4">
          {KANBAN_STATUSES.map((colStatus) => {
            const colItems = data.kanban_board[colStatus] || [];
            return (
              <div key={colStatus} className="bg-[#0d1526] border border-slate-800 rounded-2xl p-3.5 flex flex-col space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-200">{colStatus}</span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-slate-800 text-sky-300 border border-slate-700">
                    {colItems.length}
                  </span>
                </div>
                <div className="space-y-2.5 max-h-[540px] overflow-y-auto pr-1">
                  {colItems.slice(0, 12).map((inc) => (
                    <div
                      key={inc.incident_id}
                      className="bg-slate-900/80 border border-slate-800 hover:border-sky-500/40 rounded-xl p-3 space-y-2 text-xs"
                    >
                      <button
                        type="button"
                        onClick={() => setSelectedIncident(inc)}
                        className="w-full text-left cursor-pointer space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-bold text-sky-300">{inc.incident_id}</span>
                          <span className={`px-1.5 py-0.5 rounded-full border text-[10px] ${SEV_BADGE[inc.severity] || SEV_BADGE.Medium}`}>
                            {inc.severity}
                          </span>
                        </div>
                        <div className="font-semibold text-slate-100 line-clamp-2">{inc.title}</div>
                        <div className="text-[11px] text-slate-400 truncate">{inc.hostname}</div>
                        <div className="flex items-center justify-between text-[10px] text-slate-500">
                          <span>{inc.assigned_analyst || 'Unassigned'}</span>
                          <span>{inc.analyst_notes.length} notes</span>
                        </div>
                      </button>

                      <div className="flex flex-wrap gap-1 pt-1 border-t border-slate-800/80">
                        {(ALLOWED_NEXT[colStatus] || []).map((nxt) => (
                          <button
                            key={nxt}
                            type="button"
                            onClick={() => void handleKanbanTransition(inc.incident_id, nxt)}
                            className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded bg-slate-800 hover:bg-sky-600 text-slate-300 hover:text-white border border-slate-700 cursor-pointer"
                          >
                            <ArrowRight className="w-2.5 h-2.5" /> {nxt}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </section>
      )}

      {/* TAB 4: RAW SYNTHETIC EVENT STREAM (540+ EVENTS) */}
      {tab === 'events' && eventsData && (
        <section className="bg-[#0d1526] border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Reproducible Synthetic Event Stream</h2>
              <p className="text-xs text-slate-400">
                Showing underlying synthetic alerts before deduplication &amp; incident clustering.
              </p>
            </div>
            <select
              value={category}
              onChange={(e) => { setCategory(e.target.value); setEvPage(1); setIncPage(1); }}
              aria-label="Filter events by alert category"
              className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All 8 Alert Categories</option>
              {data.categories.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead>
                <tr className="text-slate-400 border-b border-slate-800">
                  <th className="py-2 pr-3">Event ID</th>
                  <th className="py-2 px-3">Timestamp</th>
                  <th className="py-2 px-3">Endpoint</th>
                  <th className="py-2 px-3">Category</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Latency</th>
                  <th className="py-2 pl-3">Event Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {eventsData.items.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-slate-900/50">
                    <td className="py-2.5 pr-3 font-mono text-sky-300">{ev.event_id}</td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">{new Date(ev.timestamp).toLocaleString()}</td>
                    <td className="py-2.5 px-3 text-slate-200">{ev.hostname}</td>
                    <td className="py-2.5 px-3 text-slate-300">{ev.category}</td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded-full border text-[10px] ${SEV_BADGE[ev.severity] || SEV_BADGE.Medium}`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-400">{ev.detect_latency_minutes}m</td>
                    <td className="py-2.5 pl-3 text-slate-300">{ev.title}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
            <span>
              Showing {(eventsData.page - 1) * eventsData.page_size + 1}–
              {Math.min(eventsData.page * eventsData.page_size, eventsData.total)} of {eventsData.total} synthetic events
            </span>
            <div className="flex items-center gap-2">
              <button type="button" disabled={evPage <= 1} onClick={() => setEvPage((p) => Math.max(1, p - 1))} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 cursor-pointer">
                <ChevronLeft className="w-3.5 h-3.5" /> Prev
              </button>
              <span className="font-mono">Page {eventsData.page} / {eventsData.total_pages}</span>
              <button type="button" disabled={evPage >= eventsData.total_pages} onClick={() => setEvPage((p) => Math.min(eventsData.total_pages, p + 1))} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 disabled:opacity-40 cursor-pointer">
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Disclaimer Footer */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3 text-[11px] text-slate-400 flex items-center gap-2">
        <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
        <span>{data.educational_disclaimer}</span>
      </div>

      {selectedIncident && (
        <EdrIncidentDrawer
          incident={selectedIncident}
          analysts={data.analysts}
          onClose={() => setSelectedIncident(null)}
          onIncidentUpdated={(updated) => {
            setSelectedIncident(updated);
            void loadDashboard();
          }}
        />
      )}
    </div>
  );
};
