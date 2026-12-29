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
  FileCog,
  FileText,
  Globe,
  History,
  Laptop,
  LayoutDashboard,
  Menu,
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
  apiHealthy: boolean | null;
}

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
  reserved?: boolean;
}> = [
  { id: 'endpoint-overview', label: 'Endpoint Overview', icon: MonitorCheck },
  { id: 'endpoint-inventory', label: 'Device Inventory', icon: Laptop },
  { id: 'endpoint-compliance', label: 'Device Compliance', icon: ClipboardCheck, reserved: true },
  { id: 'endpoint-policies', label: 'Security Policies', icon: FileCog, reserved: true },
  { id: 'endpoint-events', label: 'Security Events', icon: BellRing, reserved: true },
];

export const Sidebar: React.FC<SidebarProps> = ({ activePage, onSelect, apiHealthy }) => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [endpointOpen, setEndpointOpen] = useState(true);

  const handleSelect = (page: NavPage) => {
    onSelect(page);
    setMobileOpen(false);
  };

  const navContent = (
    <>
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
              <span className="truncate">{item.label}</span>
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
            {endpointOpen ? (
              <ChevronDown className="w-3.5 h-3.5" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" />
            )}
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
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                      active
                        ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.reserved && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 shrink-0">
                        Ph 2
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>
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
    </>
  );

  return (
    <>
      {/* Mobile Top Bar */}
      <header className="md:hidden sticky top-0 z-40 bg-[#0b1120] border-b border-slate-800/80 px-4 py-3 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <div className="font-bold text-slate-100 tracking-tight text-sm">VulnScope</div>
            <div className="text-[10px] text-slate-400 uppercase tracking-wider">Risk &amp; Audit Lab</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen((prev) => !prev)}
          aria-label="Toggle navigation menu"
          className="p-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 cursor-pointer"
        >
          {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </header>

      {/* Mobile Slide-Over Navigation Drawer */}
      {mobileOpen && (
        <div className="md:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] bg-[#0b1120] border-r border-slate-800 flex flex-col h-full z-10">
            <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
                  <ShieldCheck className="w-4 h-4" />
                </div>
                <span className="font-bold text-slate-100 text-base">VulnScope</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            {navContent}
          </aside>
        </div>
      )}

      {/* Desktop Persistent Sidebar */}
      <aside className="hidden md:flex w-64 shrink-0 bg-[#0b1120] border-r border-slate-800/80 flex-col min-h-screen">
        <div className="px-5 py-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="font-bold text-slate-100 tracking-tight text-base">VulnScope</div>
            <div className="text-[11px] text-slate-400 uppercase tracking-wider">Risk &amp; Audit Lab</div>
          </div>
        </div>
        {navContent}
      </aside>
    </>
  );
};
