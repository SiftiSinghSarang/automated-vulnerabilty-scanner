import React from 'react';
import { Clock3, Laptop, ShieldCheck } from 'lucide-react';
import type { NavPage } from '../components/Sidebar';

interface EndpointReservedPageProps {
  title: string;
  description: string;
  plannedFeatures: string[];
  phaseLabel?: string;
  onNavigate: (page: NavPage) => void;
}

export const EndpointReservedPage: React.FC<EndpointReservedPageProps> = ({
  title,
  description,
  plannedFeatures,
  phaseLabel = 'Phase 3',
  onNavigate,
}) => {
  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-bold text-slate-100">{title}</h1>
        <span className="text-xs px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30 font-semibold">
          Reserved for {phaseLabel}
        </span>
      </div>

      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400 shrink-0">
            <Clock3 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              {phaseLabel} Submodule — Architecture Reserved
            </h2>
            <p className="text-sm text-slate-300 mt-1 leading-relaxed">{description}</p>
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-4 space-y-2">
          <div className="text-xs font-semibold uppercase tracking-wider text-sky-400">
            Planned {phaseLabel} Scope
          </div>
          <ul className="text-xs text-slate-300 space-y-1.5 list-disc list-inside">
            {plannedFeatures.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>

        <div className="flex flex-wrap gap-3 pt-2">
          <button
            type="button"
            onClick={() => onNavigate('endpoint-overview')}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-sm font-medium text-white cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            Open Endpoint Overview
          </button>
          <button
            type="button"
            onClick={() => onNavigate('endpoint-inventory')}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm font-medium text-slate-200 border border-slate-700 cursor-pointer"
          >
            <Laptop className="w-4 h-4" />
            Open Device Inventory
          </button>
        </div>
      </div>
    </div>
  );
};
