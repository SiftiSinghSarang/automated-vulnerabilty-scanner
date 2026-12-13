import React from 'react';
import { ExternalLink, X } from 'lucide-react';
import type { Finding, FindingStatus } from '../types';
import { SeverityBadge } from './SeverityBadge';

interface FindingModalProps {
  finding: Finding | null;
  onClose: () => void;
  onStatusChange?: (id: number, status: FindingStatus) => Promise<void>;
}

const STATUS_OPTIONS: FindingStatus[] = ['Open', 'Acknowledged', 'Resolved', 'False Positive'];

export const FindingModal: React.FC<FindingModalProps> = ({
  finding,
  onClose,
  onStatusChange,
}) => {
  if (!finding) return null;

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-end">
      <div className="w-full max-w-2xl h-full bg-[#0d1526] border-l border-slate-800 overflow-y-auto p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2.5 mb-2">
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-sky-300 border border-slate-700">
                {finding.finding_uid}
              </span>
              <SeverityBadge severity={finding.severity} />
              <span className="text-xs px-2 py-0.5 rounded bg-slate-800/80 text-slate-300">
                {finding.module.toUpperCase()}
              </span>
            </div>
            <h2 className="text-lg font-semibold text-slate-100">{finding.title}</h2>
            <p className="text-xs text-slate-400 mt-1">
              Asset: <span className="text-slate-200">{finding.asset_target || `#${finding.asset_id}`}</span> • Category:{' '}
              {finding.category}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close finding details"
            className="p-2 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="mt-5 space-y-5 text-sm">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400 uppercase">Confidence</div>
              <div className="font-semibold text-slate-100 mt-0.5">{finding.confidence}</div>
            </div>
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400 uppercase">Internal Risk</div>
              <div className="font-semibold text-slate-100 mt-0.5">{finding.internal_risk_score} / 10</div>
            </div>
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400 uppercase">Official CVSS</div>
              <div className="font-semibold text-slate-100 mt-0.5">
                {finding.cvss_score !== null ? finding.cvss_score : 'N/A (Config)'}
              </div>
            </div>
            <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="text-[11px] text-slate-400 uppercase">Status</div>
              {onStatusChange ? (
                <select
                  value={finding.status}
                  onChange={(e) => onStatusChange(finding.id, e.target.value as FindingStatus)}
                  className="mt-0.5 w-full bg-slate-800 border border-slate-700 rounded px-2 py-0.5 text-xs text-slate-100"
                >
                  {STATUS_OPTIONS.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              ) : (
                <div className="font-semibold text-slate-100 mt-0.5">{finding.status}</div>
              )}
            </div>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
              Classification &amp; Description
            </div>
            <div className="text-xs text-sky-400 mb-2">{finding.finding_classification}</div>
            <p className="text-slate-200 leading-relaxed">{finding.description}</p>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
              Observed Evidence
            </div>
            <pre className="text-xs font-mono text-emerald-300 bg-[#070b14] border border-slate-800 rounded p-3 whitespace-pre-wrap break-all">
              {finding.evidence}
            </pre>
          </div>

          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
              Potential Security Impact (Inferred Risk)
            </div>
            <p className="text-slate-300 leading-relaxed">{finding.impact}</p>
          </div>

          <div className="bg-sky-950/20 border border-sky-500/30 rounded-lg p-4">
            <div className="text-xs font-semibold uppercase tracking-wider text-sky-400 mb-1.5">
              Remediation Recommendation
            </div>
            <p className="text-slate-100 leading-relaxed">{finding.remediation}</p>
          </div>

          {finding.references.length > 0 && (
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Security References
              </div>
              <ul className="space-y-1.5">
                {finding.references.map((ref) => (
                  <li key={ref}>
                    <a
                      href={ref}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300 hover:underline break-all"
                    >
                      <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                      {ref}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
