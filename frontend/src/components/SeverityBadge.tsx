import React from 'react';
import type { SeverityLevel } from '../types';

const BADGE_STYLES: Record<SeverityLevel, string> = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  Medium: 'bg-yellow-500/15 text-yellow-300 border-yellow-500/40',
  Low: 'bg-blue-500/15 text-blue-400 border-blue-500/40',
  Informational: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
};

const DOT_STYLES: Record<SeverityLevel, string> = {
  Critical: 'bg-red-500',
  High: 'bg-orange-500',
  Medium: 'bg-yellow-400',
  Low: 'bg-blue-500',
  Informational: 'bg-slate-400',
};

export const SeverityBadge: React.FC<{ severity: SeverityLevel | string }> = ({ severity }) => {
  const key = (severity in BADGE_STYLES ? severity : 'Informational') as SeverityLevel;
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${BADGE_STYLES[key]}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${DOT_STYLES[key]}`} />
      {key}
    </span>
  );
};
