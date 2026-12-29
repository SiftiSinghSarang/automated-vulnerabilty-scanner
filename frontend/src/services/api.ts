import type {
  AdAuditRequest,
  AdAuditResult,
  AssessmentComparison,
  AssessmentDetail,
  AssessmentListItem,
  AssetItem,
  CloudAssessmentResult,
  CloudSampleInfo,
  DashboardOverview,
  EdrDashboardData,
  EdrEventListResponse,
  EdrIncident,
  EdrRawEvent,
  EndpointComplianceDashboard,
  EndpointDevice,
  EndpointListResponse,
  EndpointOverviewData,
  Finding,
  FindingStatus,
  GeneratedReport,
  NmapReconResult,
  PassiveAnalysisResult,
  PolicyConfigUpdatePayload,
  PolicyManagerState,
  RemediationComparison,
  RemediationSimulatePayload,
  SoftwareCveMatchResult,
  SubdomainDiscoveryResult,
  VulnerabilitySearchResult,
} from '../types';

import { browserEndpointSim } from './endpointBrowserSim';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '';
const IS_STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === 'true';

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${url}`, options);
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) {
        message = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // keep default status text
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getHealth: () => requestJson<{ status: string; version: string }>('/health'),

  getDashboardOverview: () => requestJson<DashboardOverview>('/api/dashboard/overview'),

  createAssessment: (payload: {
    target: string;
    assessment_types: string[];
    authorization_confirmed: boolean;
    asset_name?: string;
    ports?: number[];
  }) =>
    requestJson<AssessmentDetail>('/api/assessments', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  listAssessments: () => requestJson<AssessmentListItem[]>('/api/assessments'),

  getAssessment: (id: number) => requestJson<AssessmentDetail>(`/api/assessments/${id}`),

  compareAssessments: (baselineId: number, currentId: number) =>
    requestJson<AssessmentComparison>(
      `/api/assessments/compare?baseline_id=${baselineId}&current_id=${currentId}`
    ),

  listAssets: () => requestJson<AssetItem[]>('/api/assessments/assets/list'),

  listFindings: (params: Record<string, string | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) qs.set(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<Finding[]>(`/api/findings${suffix}`);
  },

  updateFindingStatus: (id: number, status: FindingStatus) =>
    requestJson<Finding>(`/api/findings/${id}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    }),

  searchVulnerabilities: (q: string, forceRefresh = false) =>
    requestJson<VulnerabilitySearchResult>(
      `/api/vulnerabilities/search?q=${encodeURIComponent(q)}&force_refresh=${forceRefresh}`
    ),

  matchSoftwareCves: (product: string, version = '') =>
    requestJson<SoftwareCveMatchResult>(
      `/api/vulnerabilities/match?product=${encodeURIComponent(product)}&version=${encodeURIComponent(version)}`
    ),

  assessCloudConfig: async (file: File): Promise<CloudAssessmentResult> => {
    const formData = new FormData();
    formData.append('file', file);
    return requestJson<CloudAssessmentResult>('/api/cloud/assess', {
      method: 'POST',
      body: formData,
    });
  },

  listCloudAssessments: () => requestJson<CloudAssessmentResult[]>('/api/cloud/assessments'),

  listCloudSamples: () => requestJson<CloudSampleInfo[]>('/api/cloud/samples'),

  getCloudSampleUrl: (filename: string) => `${API_BASE}/api/cloud/samples/${filename}`,

  generateReport: (format: 'pdf' | 'csv' | 'json', assessmentId?: number, title?: string) =>
    requestJson<GeneratedReport>(`/api/reports/generate?format=${format}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assessment_id: assessmentId ?? null,
        title: title || null,
      }),
    }),

  listReports: () => requestJson<GeneratedReport[]>('/api/reports'),

  getReportDownloadUrl: (downloadUrl: string) => `${API_BASE}${downloadUrl}`,

  analyzePassiveDomain: (domain: string) =>
    requestJson<PassiveAnalysisResult>('/api/passive/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    }),

  listPassiveHistory: () => requestJson<PassiveAnalysisResult[]>('/api/passive/history'),

  runAdAudit: (payload: AdAuditRequest) =>
    requestJson<AdAuditResult>('/api/ad/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  listAdAudits: () => requestJson<AdAuditResult[]>('/api/ad/audits'),

  getAdExportUrl: (auditId: number, format: 'json' | 'csv' | 'pdf') =>
    `${API_BASE}/api/ad/audits/${auditId}/export?format=${format}`,

  runNmapRecon: (payload: { target: string; authorization_confirmed: boolean; ports?: number[] }) =>
    requestJson<NmapReconResult>('/api/recon/nmap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  listNmapHistory: () => requestJson<NmapReconResult[]>('/api/recon/nmap/history'),

  discoverSubdomains: (domain: string) =>
    requestJson<SubdomainDiscoveryResult>('/api/recon/subdomains', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    }),

  listSubdomainHistory: () => requestJson<SubdomainDiscoveryResult[]>('/api/recon/subdomains/history'),

  getEndpointOverview: () =>
    IS_STATIC_DEMO ? Promise.resolve(browserEndpointSim.getOverview()) : requestJson<EndpointOverviewData>('/api/endpoints/overview'),

  listEndpoints: (params: Record<string, string | number | undefined>) => {
    if (IS_STATIC_DEMO) return Promise.resolve(browserEndpointSim.listEndpoints(params));
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<EndpointListResponse>(`/api/endpoints${suffix}`);
  },

  getEndpointProfile: (endpointId: string) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.getEndpointProfile(endpointId))
      : requestJson<EndpointDevice>(`/api/endpoints/${encodeURIComponent(endpointId)}`),

  getEndpointExportCsvUrl: (params: Record<string, string | undefined>) => {
    if (IS_STATIC_DEMO) {
      return `data:text/csv;charset=utf-8,${encodeURIComponent(browserEndpointSim.buildEndpointsCsv())}`;
    }
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) qs.set(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return `${API_BASE}/api/endpoints/export.csv${suffix}`;
  },

  getEndpointCompliance: (params: Record<string, string | number | undefined>) => {
    if (IS_STATIC_DEMO) return Promise.resolve(browserEndpointSim.getComplianceDashboard(params));
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<EndpointComplianceDashboard>(`/api/endpoints/compliance${suffix}`);
  },

  getEndpointPolicies: () =>
    IS_STATIC_DEMO ? Promise.resolve(browserEndpointSim.getPolicies()) : requestJson<PolicyManagerState>('/api/endpoints/policies'),

  updateEndpointPolicies: (payload: PolicyConfigUpdatePayload) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.updatePolicies(payload))
      : requestJson<PolicyManagerState>('/api/endpoints/policies', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),

  applyEndpointPolicyProfile: (profileId: string) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.applyProfile(profileId))
      : requestJson<PolicyManagerState>(`/api/endpoints/policies/profile/${encodeURIComponent(profileId)}`, {
          method: 'POST',
        }),

  getRemediationStatus: () =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.getRemediationComparison())
      : requestJson<RemediationComparison>('/api/endpoints/remediation/status'),

  simulateRemediation: (payload: RemediationSimulatePayload) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.simulateRemediation(payload))
      : requestJson<RemediationComparison>('/api/endpoints/remediation/simulate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),

  undoRemediation: () =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.undoRemediation())
      : requestJson<RemediationComparison>('/api/endpoints/remediation/undo', {
          method: 'POST',
        }),

  resetRemediationBaseline: () =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.resetRemediationBaseline())
      : requestJson<RemediationComparison>('/api/endpoints/remediation/reset', {
          method: 'POST',
        }),

  getEdrOverview: (params: Record<string, string | number | undefined>) => {
    if (IS_STATIC_DEMO) return Promise.resolve(browserEndpointSim.getEdrOverview(params));
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<EdrDashboardData>(`/api/endpoints/edr/overview${suffix}`);
  },

  updateEdrCorrelation: (payload: { time_window_minutes?: number; deduplicate_alerts?: boolean }) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.updateCorrelation(payload))
      : requestJson<EdrDashboardData>('/api/endpoints/edr/correlation', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),

  getEdrIncident: (incidentId: string) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.getEdrOverview({}).kanban_board.New.concat(...Object.values(browserEndpointSim.getEdrOverview({}).kanban_board)).find((i) => i.incident_id === incidentId)!)
      : requestJson<EdrIncident>(`/api/endpoints/edr/incidents/${encodeURIComponent(incidentId)}`),

  performEdrAction: (incidentId: string, payload: { action: string; analyst?: string; note?: string }) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.performAction(incidentId, payload))
      : requestJson<EdrIncident>(`/api/endpoints/edr/incidents/${encodeURIComponent(incidentId)}/action`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),

  transitionEdrIncident: (incidentId: string, payload: { status: string; note?: string; actor?: string }) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.transitionIncident(incidentId, payload.status))
      : requestJson<EdrIncident>(`/api/endpoints/edr/incidents/${encodeURIComponent(incidentId)}/transition`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        }),

  getEdrIncidentPdfUrl: (incidentId: string) =>
    IS_STATIC_DEMO
      ? `data:text/plain;charset=utf-8,${encodeURIComponent(`VulnScope Simulated EDR Incident Report - ${incidentId}\nSimulated Enterprise Environment Summary Export`)}`
      : `${API_BASE}/api/endpoints/edr/incidents/${encodeURIComponent(incidentId)}/report.pdf`,

  listEdrEvents: (params: Record<string, string | number | undefined>) => {
    if (IS_STATIC_DEMO) return Promise.resolve(browserEndpointSim.listEdrEvents(params));
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<EdrEventListResponse>(`/api/endpoints/edr/events${suffix}`);
  },

  getEdrEventsCsvUrl: (params: Record<string, string | undefined>) => {
    if (IS_STATIC_DEMO) {
      return `data:text/csv;charset=utf-8,${encodeURIComponent(browserEndpointSim.buildEndpointsCsv())}`;
    }
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) qs.set(k, v);
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return `${API_BASE}/api/endpoints/edr/events/export.csv${suffix}`;
  },

  stepEdrDemo: (scenarioId: string, stepIndex?: number) =>
    IS_STATIC_DEMO
      ? Promise.resolve(browserEndpointSim.stepDemo(scenarioId))
      : requestJson<{
          scenario_id: string;
          title: string;
          current_step: number;
          total_steps: number;
          completed: boolean;
          injected_event: EdrRawEvent | null;
          overview: EdrDashboardData;
        }>('/api/endpoints/edr/demo/step', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scenario_id: scenarioId, step_index: stepIndex }),
        }),

  resetEdrDemo: () =>
    IS_STATIC_DEMO
      ? Promise.resolve((() => { browserEndpointSim.resetAll(); return browserEndpointSim.getEdrOverview({}); })())
      : requestJson<EdrDashboardData>('/api/endpoints/edr/demo/reset', {
          method: 'POST',
        }),

  resetEdrAll: () =>
    IS_STATIC_DEMO
      ? Promise.resolve((() => { browserEndpointSim.resetAll(); return browserEndpointSim.getEdrOverview({}); })())
      : requestJson<EdrDashboardData>('/api/endpoints/edr/reset', {
      method: 'POST',
    }),
};
