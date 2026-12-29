import { useEffect, useState } from 'react';
import { Sidebar, type NavPage } from './components/Sidebar';
import { AdAuditPage } from './pages/AdAuditPage';
import { CloudSecurityPage } from './pages/CloudSecurityPage';
import { EndpointInventoryPage } from './pages/EndpointInventoryPage';
import { EndpointOverviewPage } from './pages/EndpointOverviewPage';
import { EndpointReservedPage } from './pages/EndpointReservedPage';
import { FindingsPage } from './pages/FindingsPage';
import { HistoryPage } from './pages/HistoryPage';
import { MethodologyPage } from './pages/MethodologyPage';
import { NewAssessmentPage } from './pages/NewAssessmentPage';
import { OverviewPage } from './pages/OverviewPage';
import { PassiveIntelPage } from './pages/PassiveIntelPage';
import { ReconPage } from './pages/ReconPage';
import { ReportsPage } from './pages/ReportsPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';
import { api } from './services/api';

export function App() {
  const [activePage, setActivePage] = useState<NavPage>('overview');
  const [apiHealthy, setApiHealthy] = useState<boolean | null>(null);

  useEffect(() => {
    const checkHealth = async () => {
      try {
        const res = await api.getHealth();
        setApiHealthy(res.status === 'healthy');
      } catch {
        setApiHealthy(false);
      }
    };
    void checkHealth();
    const timer = setInterval(() => void checkHealth(), 30000);
    return () => clearInterval(timer);
  }, []);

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
        return (
          <EndpointReservedPage
            title="Device Compliance"
            description="Benchmark-driven compliance scoring and departmental attestation workflows built atop the 150-endpoint dataset will be delivered in Phase 2."
            plannedFeatures={[
              'CIS & corporate baseline control policy matrix across Windows, macOS, and Linux',
              'Simulated remediation action playbooks & exception expiration tracking',
              'Department compliance scorecards and executive PDF compliance annex',
            ]}
            onNavigate={setActivePage}
          />
        );
      case 'endpoint-policies':
        return (
          <EndpointReservedPage
            title="Security Policies"
            description="Simulated MDM / EDR baseline policy builder for Defender, FileVault, LUKS, firewall profiles, and removable media controls will be delivered in Phase 2."
            plannedFeatures={[
              'OS-targeted configuration profile templates (Windows, macOS, Linux, Servers)',
              'What-if policy impact simulation across departments prior to enforcement',
              'Configuration drift detection against approved baseline profiles',
            ]}
            onNavigate={setActivePage}
          />
        );
      case 'endpoint-events':
        return (
          <EndpointReservedPage
            title="Security Events"
            description="Searchable synthetic endpoint event timeline, alert correlation, and defensive triage workflows will be delivered in Phase 2."
            plannedFeatures={[
              'Full enterprise synthetic event explorer with severity, category, and date filtering',
              'Device timeline inspection for Defender, Gatekeeper, patch, and privilege alerts',
              'Simulated analyst acknowledgement and remediation status tracking',
            ]}
            onNavigate={setActivePage}
          />
        );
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
    <div className="min-h-screen flex flex-col md:flex-row bg-[#080d1a] text-slate-100 overflow-x-hidden">
      <Sidebar activePage={activePage} onSelect={setActivePage} apiHealthy={apiHealthy} />
      <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-8 overflow-y-auto">{renderPage()}</main>
    </div>
  );
}

export default App;
