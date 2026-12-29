import { useState } from 'react';
import { ExternalLink, Info, Menu, ShieldCheck } from 'lucide-react';
import { Sidebar, type NavPage } from './components/Sidebar';
import { AdAuditPage } from './pages/AdAuditPage';
import { CloudSecurityPage } from './pages/CloudSecurityPage';
import { EndpointCompliancePage } from './pages/EndpointCompliancePage';
import { EndpointEventsPage } from './pages/EndpointEventsPage';
import { EndpointInventoryPage } from './pages/EndpointInventoryPage';
import { EndpointOverviewPage } from './pages/EndpointOverviewPage';
import { EndpointPoliciesPage } from './pages/EndpointPoliciesPage';
import { FindingsPage } from './pages/FindingsPage';
import { HistoryPage } from './pages/HistoryPage';
import { MethodologyPage } from './pages/MethodologyPage';
import { NewAssessmentPage } from './pages/NewAssessmentPage';
import { OverviewPage } from './pages/OverviewPage';
import { PassiveIntelPage } from './pages/PassiveIntelPage';
import { ReconPage } from './pages/ReconPage';
import { ReportsPage } from './pages/ReportsPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';

const GITHUB_REPO_URL = 'https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner';
const GITHUB_DOCS_URL = 'https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner/tree/main/docs';

export function App() {
  const [activePage, setActivePage] = useState<NavPage>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage onNavigate={setActivePage} />;
      case 'new-assessment':
        return <NewAssessmentPage onNavigate={setActivePage} />;
      case 'recon':
        return <ReconPage />;
      case 'passive':
        return <PassiveIntelPage />;
      case 'ad':
        return <AdAuditPage />;
      case 'endpoint-overview':
        return <EndpointOverviewPage onNavigate={setActivePage} />;
      case 'endpoint-inventory':
        return <EndpointInventoryPage />;
      case 'endpoint-compliance':
        return <EndpointCompliancePage onNavigate={setActivePage} />;
      case 'endpoint-policies':
        return <EndpointPoliciesPage onNavigate={setActivePage} />;
      case 'endpoint-events':
        return <EndpointEventsPage />;
      case 'findings':
        return <FindingsPage />;
      case 'vulnerabilities':
        return <VulnerabilitiesPage />;
      case 'cloud':
        return <CloudSecurityPage />;
      case 'history':
        return <HistoryPage />;
      case 'reports':
        return <ReportsPage />;
      case 'methodology':
        return <MethodologyPage />;
    }
  };

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-[#080d1a] text-slate-100">
      {/* Mobile Header */}
      <header className="md:hidden sticky top-0 z-30 bg-[#0b1120] border-b border-slate-800 px-4 py-3 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <div className="font-bold text-slate-100 text-sm leading-tight">VulnScope</div>
            <div className="text-[10px] text-slate-400 uppercase tracking-wider">Portfolio Demo</div>
          </div>
        </div>
        <button
          onClick={() => setMobileMenuOpen(true)}
          aria-label="Open navigation menu"
          className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white cursor-pointer"
        >
          <Menu className="w-5 h-5" />
        </button>
      </header>

      <Sidebar
        activePage={activePage}
        onSelect={setActivePage}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Subtle Portfolio Demo Banner */}
        <div className="bg-slate-900/90 border-b border-slate-800/80 px-4 sm:px-6 lg:px-8 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-slate-300">
            <Info className="w-3.5 h-3.5 text-sky-400 shrink-0" />
            <span className="font-medium text-sky-300">
              Interactive Portfolio Demo — Simulated Security Data.
            </span>
          </div>
          <div className="flex items-center gap-4 text-[11px] text-slate-400">
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-sky-300 transition-colors"
            >
              <ExternalLink className="w-3 h-3" />
              GitHub Repo
            </a>
            <a
              href={GITHUB_DOCS_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-sky-300 transition-colors"
            >
              <ExternalLink className="w-3 h-3" />
              Documentation
            </a>
          </div>
        </div>

        <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">{renderPage()}</main>
      </div>
    </div>
  );
}

export default App;
