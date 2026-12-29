import React, { useState } from 'react';
import {
  Activity,
  BellRing,
  BookOpen,
  Building2,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Cloud,
  ExternalLink,
  FileCog,
  FileText,
  Globe,
  History,
  Laptop,
  LayoutDashboard,
  MonitorCheck,
  PlusCircle,
  Radar,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';

export type NavPage =
  | 'overview'
  | 'new-assessment'
  | 'recon'
  | 'passive'
  | 'ad'
  | 'endpoint-overview'
  | 'endpoint-inventory'
  | 'endpoint-compliance'
  | 'endpoint-policies'
  | 'endpoint-events'
  | 'findings'
  | 'vulnerabilities'
  | 'cloud'
  | 'history'
  | 'reports'
  | 'methodology';

interface SidebarProps {
  activePage: NavPage;
  onSelect: (page: NavPage) => void;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

const GITHUB_REPO_URL = 'https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner';
const GITHUB_DOCS_URL = 'https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner/tree/main/docs';

const NAV_ITEMS: Array<{ id: NavPage; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview Dashboard', icon: LayoutDashboard },
  { id: 'new-assessment', label: 'New Assessment', icon: PlusCircle },
  { id: 'recon', label: 'Network Recon & Discovery', icon: Radar },
  { id: 'passive', label: 'Passive Website Intel', icon: Globe },
  { id: 'ad', label: 'Active Directory Audit', icon: Building2 },
  { id: 'findings', label: 'Security Findings', icon: ShieldAlert },
  { id: 'vulnerabilities', label: 'Vulnerability Intel', icon: Activity },
  { id: 'cloud', label: 'Cloud Security', icon: Cloud },
  { id: 'history', label: 'Assessment History', icon: History },
  { id: 'reports', label: 'Reports & Exports', icon: FileText },
  { id: 'methodology', label: 'About & Methodology', icon: BookOpen },
];

const ENDPOINT_NAV_ITEMS: Array<{
  id: NavPage;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'endpoint-overview', label: 'Endpoint Overview', icon: MonitorCheck },
  { id: 'endpoint-inventory', label: 'Device Inventory', icon: Laptop },
  { id: 'endpoint-compliance', label: 'Device Compliance', icon: ClipboardCheck },
  { id: 'endpoint-policies', label: 'Security Policies', icon: FileCog },
  { id: 'endpoint-events', label: 'Security Events', icon: BellRing },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onSelect,
  mobileOpen = false,
  onCloseMobile,
}) => {
  const [endpointOpen, setEndpointOpen] = useState(true);
  const handleSelect = (page: NavPage) => {
    onSelect(page);
    onCloseMobile?.();
  };

  const content = (
    <div className="w-64 bg-[#0b1120] border-r border-slate-800/80 flex flex-col min-h-screen h-full">
      <div className="px-5 py-5 border-b border-slate-800/80 flex items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="font-bold text-slate-100 tracking-tight text-base">VulnScope</div>
            <div className="text-[11px] text-slate-400 uppercase tracking-wider">Portfolio Demo</div>
          </div>
        </div>
        {onCloseMobile && (
          <button
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="md:hidden p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        )}
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              onClick={() => handleSelect(item.id)}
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

        {/* Endpoint Security Navigation Section */}
        <div className="pt-2 mt-2 border-t border-slate-800/70">
          <button
            type="button"
            onClick={() => setEndpointOpen((prev) => !prev)}
            className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-semibold uppercase tracking-wider text-sky-400 hover:bg-slate-800/50 cursor-pointer"
          >
            <span>Endpoint Security</span>
            {endpointOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          </button>

          {endpointOpen && (
            <div className="mt-1 space-y-1 pl-2">
              {ENDPOINT_NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleSelect(item.id)}
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </nav>

      <div className="p-4 border-t border-slate-800/80 text-xs space-y-3">
        <div className="flex items-center justify-between bg-slate-900/90 border border-slate-800 rounded-lg px-3 py-2">
          <span className="text-slate-400">Demo Mode</span>
          <span className="inline-flex items-center gap-1.5 font-medium text-sky-400">
            <span className="w-2 h-2 rounded-full bg-sky-400" />
            Client-Side
          </span>
        </div>

        <div className="flex flex-col gap-1.5 pt-0.5">
          <a
            href={GITHUB_REPO_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-slate-300 hover:text-sky-300 transition-colors"
          >
            <ExternalLink className="w-3.5 h-3.5 text-sky-400 shrink-0" />
            <span>GitHub Source (main)</span>
          </a>
          <a
            href={GITHUB_DOCS_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-slate-300 hover:text-sky-300 transition-colors"
          >
            <ExternalLink className="w-3.5 h-3.5 text-sky-400 shrink-0" />
            <span>Technical Docs &amp; QA</span>
          </a>
        </div>

        <p className="text-[11px] text-slate-500 leading-relaxed">
          Static portfolio simulation. No live network scans or external target requests are executed.
        </p>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden md:block shrink-0">{content}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex">
          <div className="fixed inset-0 bg-black/70 backdrop-blur-xs" onClick={onCloseMobile} />
          <div className="relative z-10 h-full">{content}</div>
        </div>
      )}
    </>
  );
};
