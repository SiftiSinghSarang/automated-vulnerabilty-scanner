import React from 'react';
import {
  Activity,
  BookOpen,
  Cloud,
  FileText,
  Globe,
  History,
  LayoutDashboard,
  PlusCircle,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';

export type NavPage =
  | 'overview'
  | 'new-assessment'
  | 'recon'
  | 'passive'
  | 'findings'
  | 'vulnerabilities'
  | 'cloud'
  | 'history'
  | 'reports'
  | 'methodology';

interface SidebarProps {
  activePage: NavPage;
  onSelect: (page: NavPage) => void;
  apiHealthy: boolean | null;
}

const NAV_ITEMS: Array<{ id: NavPage; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard },
  { id: 'new-assessment', label: 'New Assessment', icon: PlusCircle },
  { id: 'recon', label: 'Network Recon & Discovery', icon: Radar },
  { id: 'passive', label: 'Passive Website Intel', icon: Globe },
  { id: 'findings', label: 'Security Findings', icon: ShieldAlert },
  { id: 'vulnerabilities', label: 'Vulnerability Intel', icon: Activity },
  { id: 'cloud', label: 'Cloud Security', icon: Cloud },
  { id: 'history', label: 'Assessment History', icon: History },
  { id: 'reports', label: 'Reports & Exports', icon: FileText },
  { id: 'methodology', label: 'About & Methodology', icon: BookOpen },
];

export const Sidebar: React.FC<SidebarProps> = ({ activePage, onSelect, apiHealthy }) => {
  return (
    <aside className="w-64 shrink-0 bg-[#0b1120] border-r border-slate-800/80 flex flex-col min-h-screen">
      <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
        <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
          <ShieldCheck className="w-5 h-5" />
        </div>
        <div>
          <div className="font-bold text-slate-100 tracking-tight text-base">VulnScope</div>
          <div className="text-[11px] text-slate-400 uppercase tracking-wider">Risk &amp; Audit Lab</div>
        </div>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onSelect(item.id)}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                active
                  ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800/80 text-xs">
        <div className="flex items-center justify-between bg-slate-900/90 border border-slate-800 rounded-lg px-3 py-2.5">
          <span className="text-slate-400">Backend Engine</span>
          <span className="inline-flex items-center gap-1.5 font-medium">
            <span
              className={`w-2 h-2 rounded-full ${
                apiHealthy === true
                  ? 'bg-emerald-400'
                  : apiHealthy === false
                  ? 'bg-red-500'
                  : 'bg-slate-500 animate-pulse'
              }`}
            />
            <span className={apiHealthy ? 'text-emerald-400' : 'text-slate-400'}>
              {apiHealthy === true ? 'Online' : apiHealthy === false ? 'Offline' : 'Checking'}
            </span>
          </span>
        </div>
        <p className="mt-2.5 text-[11px] text-slate-500 leading-relaxed">
          Defensive lab mode enforced. Public targets blocked by backend scope controls.
        </p>
      </div>
    </aside>
  );
};
