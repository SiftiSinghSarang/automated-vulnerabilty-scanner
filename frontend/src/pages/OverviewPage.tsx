import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  Server,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SeverityBadge } from '../components/SeverityBadge';
import type { NavPage } from '../components/Sidebar';
import { api } from '../services/api';
import type { DashboardOverview } from '../types';

interface OverviewPageProps {
  onNavigate: (page: NavPage) => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({ onNavigate }) => {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDashboardOverview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard overview');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin text-sky-400" />
        <span>Loading security posture metrics...</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-red-500/10 border border-red-500/40 rounded-xl p-5 text-red-300 flex items-center justify-between">
        <div>
          <h3 className="font-semibold">Unable to load dashboard data</h3>
          <p className="text-sm text-red-200/80 mt-1">{error}</p>
        </div>
        <button
          onClick={loadData}
          className="px-3 py-1.5 rounded-lg bg-red-500/20 hover:bg-red-500/30 text-sm cursor-pointer"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!data) return null;

  const nonZeroDistribution = data.severity_distribution.filter((d) => d.value > 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Security Posture Overview</h1>
          <p className="text-sm text-slate-400 mt-1">
            Real-time telemetry from authorized laboratory assessments and synthetic cloud audits
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={loadData}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm border border-slate-700 cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" />
            Refresh
          </button>
          <button
            onClick={() => onNavigate('new-assessment')}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-sm font-medium cursor-pointer"
          >
            Run New Assessment
          </button>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-4">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Assessed Assets</span>
            <Server className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 mt-2">{data.total_assets}</div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Assessments</span>
            <Clock className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 mt-2">{data.total_assessments}</div>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Total Findings</span>
            <ShieldAlert className="w-4 h-4 text-slate-300" />
          </div>
          <div className="text-2xl font-bold text-slate-100 mt-2">{data.total_findings}</div>
        </div>

        <div className="bg-[#0f172a] border border-red-500/30 rounded-xl p-4">
          <div className="text-xs text-red-400 font-medium">Critical</div>
          <div className="text-2xl font-bold text-red-400 mt-2">{data.critical_findings}</div>
        </div>

        <div className="bg-[#0f172a] border border-orange-500/30 rounded-xl p-4">
          <div className="text-xs text-orange-400 font-medium">High Risk</div>
          <div className="text-2xl font-bold text-orange-400 mt-2">{data.high_findings}</div>
        </div>

        <div className="bg-[#0f172a] border border-yellow-500/30 rounded-xl p-4">
          <div className="text-xs text-yellow-300 font-medium">Medium Risk</div>
          <div className="text-2xl font-bold text-yellow-300 mt-2">{data.medium_findings}</div>
        </div>

        <div className="bg-[#0f172a] border border-sky-500/30 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Overall Risk</span>
            <TrendingUp className="w-4 h-4 text-sky-400" />
          </div>
          <div className="flex items-baseline gap-2 mt-2">
            <span className="text-2xl font-bold text-slate-100">{data.overall_risk_score}</span>
            <span className="text-xs text-slate-400">/ 100 ({data.overall_risk_rating})</span>
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-base font-semibold text-slate-100 mb-1">Severity Distribution</h2>
          <p className="text-xs text-slate-400 mb-4">Breakdown of all recorded security findings</p>
          {nonZeroDistribution.length === 0 ? (
            <div className="h-60 flex flex-col items-center justify-center text-slate-500 text-sm">
              <CheckCircle2 className="w-8 h-8 mb-2 text-slate-600" />
              No findings recorded yet. Run an authorized lab assessment to populate metrics.
            </div>
          ) : (
            <div className="h-64 flex items-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={nonZeroDistribution}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={58}
                    outerRadius={90}
                    paddingAngle={3}
                  >
                    {nonZeroDistribution.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-2 pr-4 shrink-0">
                {data.severity_distribution.map((item) => (
                  <div key={item.name} className="flex items-center justify-between gap-4 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                      <span className="text-slate-300">{item.name}</span>
                    </div>
                    <span className="font-semibold text-slate-100">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <h2 className="text-base font-semibold text-slate-100 mb-1">Historical Risk Trend</h2>
          <p className="text-xs text-slate-400 mb-4">Overall risk score across recent assessment runs</p>
          {data.historical_trend.length === 0 ? (
            <div className="h-60 flex flex-col items-center justify-center text-slate-500 text-sm">
              <AlertTriangle className="w-8 h-8 mb-2 text-slate-600" />
              Run at least one assessment to visualize historical risk trends.
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.historical_trend}>
                  <defs>
                    <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="risk_score"
                    stroke="#38bdf8"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#riskGrad)"
                    name="Risk Score"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Tables */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-semibold text-slate-100">Recent Assessment Activity</h2>
            <button
              onClick={() => onNavigate('history')}
              className="text-xs text-sky-400 hover:underline cursor-pointer"
            >
              View all
            </button>
          </div>
          {data.recent_assessments.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No assessments executed yet.</p>
          ) : (
            <div className="space-y-3">
              {data.recent_assessments.map((a) => (
                <div
                  key={a.id}
                  className="flex items-center justify-between bg-slate-900/70 border border-slate-800 rounded-lg px-3.5 py-2.5 text-sm"
                >
                  <div>
                    <div className="font-medium text-slate-100 truncate max-w-xs">{a.target}</div>
                    <div className="text-xs text-slate-400 mt-0.5">
                      {a.assessment_types.join(', ').toUpperCase()} • {a.duration_ms ?? 0} ms
                    </div>
                  </div>
                  <div className="text-right">
                    <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                      {a.findings_count} findings
                    </span>
                    <div className="text-[11px] text-slate-500 mt-1">
                      {new Date(a.started_at).toLocaleString()}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-semibold text-slate-100">Most Frequent Security Issues</h2>
            <button
              onClick={() => onNavigate('findings')}
              className="text-xs text-sky-400 hover:underline cursor-pointer"
            >
              Explore findings
            </button>
          </div>
          {data.top_issues.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">
              No actionable security issues discovered yet.
            </p>
          ) : (
            <div className="space-y-3">
              {data.top_issues.map((issue) => (
                <div
                  key={`${issue.title}-${issue.module}`}
                  className="flex items-center justify-between gap-3 bg-slate-900/70 border border-slate-800 rounded-lg px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100 truncate">{issue.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5">Module: {issue.module.toUpperCase()}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <SeverityBadge severity={issue.severity} />
                    <span className="text-xs font-mono text-slate-300 bg-slate-800 px-2 py-0.5 rounded">
                      ×{issue.occurrences}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
