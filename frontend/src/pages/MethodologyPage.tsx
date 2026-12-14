import React from 'react';
import { BookOpen, ExternalLink, Layers, Scale, ShieldAlert, ShieldCheck } from 'lucide-react';

export const MethodologyPage: React.FC = () => {
  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">About &amp; Assessment Methodology</h1>
        <p className="text-sm text-slate-400 mt-1">
          Transparent engineering documentation, risk scoring methodology, and ethical guardrails.
        </p>
      </div>

      <div className="bg-sky-950/25 border border-sky-500/30 rounded-xl p-5 space-y-3">
        <div className="text-sm font-semibold text-sky-300">
          Interactive Static Portfolio Demo vs. Full Platform Architecture
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">
          This hosted Render deployment (<strong>VulnScope v2.0 Portfolio Demo</strong>) runs strictly client-side using simulated security data so
          reviewers can explore all 11 views safely—including simulated Nmap recon, passive subdomain trees, historical CVE matching, Active Directory auditing, and AWS cloud checks—without live network scanning or LDAP connections. The full{' '}
          <strong>Python 3.12 / FastAPI / SQLite / ReportLab / Nmap / OpenLDAP / Docker</strong> platform (50 passing
          automated tests, 91% statement coverage, 0 dependency CVEs) is available on the{' '}
          <code className="text-sky-300">main</code> branch on GitHub.
        </p>
        <div className="flex flex-wrap gap-4 text-xs">
          <a
            href="https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-sky-400 hover:underline font-medium"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            GitHub Repository (SiftiSinghSarang)
          </a>
          <a
            href="https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner/blob/main/docs/architecture.md"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-sky-400 hover:underline"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            System Architecture &amp; Diagrams
          </a>
          <a
            href="https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner/blob/main/docs/threat-model.md"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-sky-400 hover:underline"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            STRIDE Threat Model
          </a>
          <a
            href="https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner/blob/main/docs/qa-report.md"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 text-sky-400 hover:underline"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            QA &amp; Security Report
          </a>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-sky-400" />
            Project Objectives
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            VulnScope is a defensive cybersecurity assessment platform engineered for controlled
            laboratory verification, cloud configuration auditing, and transparent risk scoring.
            It demonstrates SSRF-safe target validation, non-intrusive service and header checks,
            X.509 certificate inspection, NIST NVD intelligence integration, and synthetic AWS
            posture analysis.
          </p>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <Scale className="w-5 h-5 text-amber-400" />
            Ethical Use Policy
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Active network, web, and TLS checks are strictly limited by backend validation to
            loopback addresses and explicitly permitted private laboratory hosts. Public internet
            IPs, cloud metadata addresses (169.254.169.254), and unconfirmed assessments are
            blocked before any socket or HTTP request is initiated.
          </p>
        </div>
      </div>

      <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-6 space-y-4">
        <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
          <BookOpen className="w-5 h-5 text-sky-400" />
          Risk Classification Methodology
        </h2>
        <p className="text-sm text-slate-300 leading-relaxed">
          VulnScope clearly separates <strong>official CVSS v3.x scores</strong> (when referencing
          CVE advisories from NIST NVD) from <strong>internal configuration risk scores</strong>{' '}
          (0.0–10.0) computed from severity tier and observation confidence. Open ports and
          local development self-signed certificates are contextualized rather than blindly labeled
          as critical vulnerabilities.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900 border-b border-slate-800 text-slate-400 uppercase">
              <tr>
                <th className="px-3 py-2.5">Severity Tier</th>
                <th className="px-3 py-2.5">CVSS Range</th>
                <th className="px-3 py-2.5">Internal Base Weight</th>
                <th className="px-3 py-2.5">Typical Examples</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-slate-300">
              <tr>
                <td className="px-3 py-2.5 font-semibold text-red-400">Critical</td>
                <td className="px-3 py-2.5">9.0 – 10.0</td>
                <td className="px-3 py-2.5">9.3</td>
                <td className="px-3 py-2.5">Public S3 bucket ACL, IAM Action:* Resource:*, SG 0.0.0.0/0 all traffic</td>
              </tr>
              <tr>
                <td className="px-3 py-2.5 font-semibold text-orange-400">High</td>
                <td className="px-3 py-2.5">7.0 – 8.9</td>
                <td className="px-3 py-2.5">7.5</td>
                <td className="px-3 py-2.5">Plaintext HTTP app, expired TLS cert, hostname mismatch, 0.0.0.0/0 SSH/DB</td>
              </tr>
              <tr>
                <td className="px-3 py-2.5 font-semibold text-yellow-300">Medium</td>
                <td className="px-3 py-2.5">4.0 – 6.9</td>
                <td className="px-3 py-2.5">5.2</td>
                <td className="px-3 py-2.5">Missing CSP on HTML, missing HSTS on HTTPS, missing HttpOnly/SameSite</td>
              </tr>
              <tr>
                <td className="px-3 py-2.5 font-semibold text-blue-400">Low</td>
                <td className="px-3 py-2.5">0.1 – 3.9</td>
                <td className="px-3 py-2.5">2.8</td>
                <td className="px-3 py-2.5">Missing X-Content-Type-Options, Referrer-Policy, local dev self-signed cert</td>
              </tr>
              <tr>
                <td className="px-3 py-2.5 font-semibold text-slate-400">Informational</td>
                <td className="px-3 py-2.5">0.0 / N/A</td>
                <td className="px-3 py-2.5">0.5</td>
                <td className="px-3 py-2.5">Open port inventory, TLS cipher summary, non-HTML header notes</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-2.5">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-orange-400" />
            Technical Limitations
          </h2>
          <ul className="text-sm text-slate-300 space-y-1.5 list-disc list-inside">
            <li>Configuration checks do not detect runtime business-logic or authentication flaws.</li>
            <li>Port discovery alone does not confirm software patch levels or CVE exploitability.</li>
            <li>Cloud module analyzes static synthetic JSON snapshots rather than live AWS IAM APIs.</li>
            <li>NVD API rate limits apply when no optional API key is configured (mitigated via local cache).</li>
          </ul>
        </div>

        <div className="bg-[#0f172a] border border-slate-800 rounded-xl p-5 space-y-2.5">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <Layers className="w-5 h-5 text-sky-400" />
            Technology Stack &amp; References
          </h2>
          <ul className="text-sm text-slate-300 space-y-1.5 list-disc list-inside">
            <li>Backend: Python 3.12, FastAPI, SQLAlchemy 2.0, SQLite, Pydantic, ReportLab, cryptography</li>
            <li>Frontend: React, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons</li>
            <li>Standards: OWASP Top 10, OWASP Secure Headers, NIST NVD v2.0, NIST SP 800-123, CIS AWS</li>
            <li>Deployment: Docker, Docker Compose, GitHub Actions DevSecOps CI</li>
          </ul>
        </div>
      </div>
    </div>
  );
};
