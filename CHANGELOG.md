# Changelog

All notable releases and engineering milestones for **VulnScope**.

## [3.0.0] — Endpoint Security, Device Compliance & Simulated EDR Platform
### Added
- **Endpoint Security Dashboard & 150-Device Inventory (Phase 1)**:
  - Deterministic synthetic enterprise fleet (`SIMULATED_SEED = 20260301`, `150` hosts across Windows, macOS, Linux workstations, and Servers in 6 departments) inside `backend/app/scanners/endpoint_simulator.py`.
  - Interactive **Endpoint Overview** (`EndpointOverviewPage.tsx`) featuring 10 dynamic KPIs, OS distribution donut chart, risk distribution chart, 30-day compliance trend, department comparison, and recent synthetic alerts.
  - Searchable, multi-filterable, sortable, paginated **Device Inventory** (`EndpointInventoryPage.tsx`) with CWE-1236 formula-safe CSV export and slide-over **Individual Device Profiles** (`EndpointProfileDrawer.tsx`) showing OS-specific security controls (Defender/BitLocker/Firewall/AutoUpdates, FileVault/AppFirewall/Gatekeeper, LUKS/ufw/Updates/Sudo policy) and explicit `Unknown` vs. `Not Applicable` handling.
- **Device Compliance, Explainable Risk Scoring & Remediation Simulation (Phase 2)**:
  - Configurable 8-control **Device Compliance Dashboard** (`EndpointCompliancePage.tsx`) and **Security Policy Manager** (`EndpointPoliciesPage.tsx`) with 4 enterprise profiles (`Standard Enterprise`, `High-Security Enterprise`, `Remote Workforce`, `BYOD`).
  - Explainable normalized **0–100 Experimental Weighted Risk Model** (default weights: Patches `25%`, Antivirus `20%`, Firewall `15%`, Disk Encryption `15%`, Privileges `10%`, Inactive Check-In `5%`, Screen Lock `5%`, Removable Media `5%`) with a visual **"Why this score?"** attribution modal (`ExplainableRiskModal.tsx`).
  - Non-destructive **Remediation Simulator** supporting individual and bulk remediations, before-vs-after comparisons, step-by-step **Undo**, and **Restore Baseline**.
- **Simulated Endpoint Detection & Response — EDR (Phase 3)**:
  - Reproducible **540-event Synthetic EDR Stream** (`edr_simulator.py`, `EDR_SEED = 20260303`) spanning 8 alert categories across all 150 fictional hosts.
  - Configurable time-window **Alert Correlation & Duplicate Suppression Engine**, **Incident Investigation Centre**, 5-column validated **Kanban Incident Board** (`New`, `Investigating`, `Contained`, `Remediated`, `Closed`), 7-stage colour-coded chronological timelines, 8 simulated response actions (Acknowledge, Assign Analyst, Start Investigation, Isolate Endpoint, Quarantine File, Restore Endpoint, Mark False Positive, Resolve Incident), ReportLab **PDF incident reports**, filtered event **CSV exports**, and interactive **"Start Incident Simulation"** attack-chain demo playback (`EndpointEventsPage.tsx`, `EdrIncidentDrawer.tsx`).
- **Static Public Demo Compatibility & Accessibility Polish (Phase 4)**:
  - Implemented `frontend/src/services/endpointBrowserSim.ts` (`VITE_STATIC_DEMO=true` mode) plus native Node.js test suite & coverage so all v3.0 Endpoint Security & EDR simulation workflows can execute purely inside a static browser deployment with zero backend dependencies.
  - Added Escape-key dismissal for drawers/modals, responsive mobile department & compliance cards, and cross-module quick navigation pills.

### Security
- Enforced strict simulation boundaries: zero real OS command execution, zero host telemetry agents, zero real network isolation, CWE-1236 formula-safe CSV exports, validated incident workflow transitions, and explicit `"Simulated Enterprise Environment"` / `"Experimental Risk Model"` banners throughout.

---

## [2.0.0] — Integrated Cybersecurity Platform Release Candidate
### Added
- **Active Directory Asset Discovery & Security Auditing**:
  - Isolated ARM64-compatible OpenLDAP AD laboratory container (`ad-lab-dc` on port `3389`, synthetic domain `dc=vulnscope,dc=lab`) with custom schema (`demo/ad-lab/ad_schema.ldif`) and least-privilege read-only ACL (`svc-vulnscope-ro`, `userPassword` unreadable).
  - Read-only `ldap3` auditor (`backend/app/scanners/ad_auditor.py`) inspecting Domain Controllers/FSMO roles, users, computers, tiered groups, nested OU trees, GPOs, domain trusts, password policies, Kerberoasting SPNs, AS-REP Roasting (`DONT_REQ_PREAUTH`), `PASSWD_NOTREQD`, inactive accounts, unconstrained Kerberos delegation, and SID filtering gaps.
  - Interactive `AdAuditPage.tsx` with 8 KPI cards, searchable/filterable tabs, hierarchical OU tree, Finding modal drill-down, and PDF/CSV/JSON exports (`/api/ad/audits/{id}/export`).
- **Authorized Nmap Recon & Passive Subdomain Discovery**:
  - Integrated `nmap` into `backend/Dockerfile` and `nmap_scanner.py` using injection-safe `asyncio.create_subprocess_exec` (`shell=False`), `ipaddress` validation, `--` end-of-options, bounded ports, and XXE-safe `defusedxml` parsing.
  - Added passive `crt.sh` + Google DoH subdomain discovery (`subdomain_discovery_service.py`) distinguishing `verified_current` subdomains from `historical_or_unresolved` CT records with an interactive domain hierarchy tree (`ReconPage.tsx`).
- **Safe Software-Version-to-CVE Correlation**:
  - Added `/api/vulnerabilities/match` (`match_software_version_cves`) normalizing software banners (`product + major.minor`) against SQLite cache, live NIST NVD v2.0, and bundled fixtures, assigning explicit `Medium`/`Low` confidence indicators and Linux vendor backport false-positive disclaimers.
  - Integrated banner-based CVE candidate correlation into `POST /api/recon/nmap` and added the **Software Version Matcher** tab in `VulnerabilitiesPage.tsx`.
- **Responsive Mobile Navigation & History Layout**:
  - Added collapsible mobile drawer header (`Sidebar.tsx`), overflow-safe layout (`App.tsx`), and dedicated mobile assessment cards + flexible severity delta grid (`HistoryPage.tsx`).

### Security
- Externalized all Active Directory lab credentials (`AD_LAB_BIND_PASSWORD`, `AD_LAB_ADMIN_PASSWORD`) to gitignored `.env` environment variables with `slappasswd` `{SSHA}` hashing on container initialization, rotating away previous static demo strings.
- Preserved server-side pre-connection authorization checks (`ALLOWED_LAB_HOSTS` + DNS validation before network/LDAP/Nmap probes) and `public-demo` isolation.

---

## [1.0.0] — Initial VulnScope Platform Release
- Initial release with Modules A–G (Network TCP inventory, Web security headers/cookies, X.509/TLS inspection, NIST NVD integration, Synthetic AWS JSON auditing, Risk Classification Engine, Passive Website OSINT), ReportLab PDF / `CWE-1236`-safe CSV / JSON reports, 9-page React dashboard, Docker lab (`insecure-app`, `secure-app`, `demo-tls`), and GitHub Actions CI.
