# VulnScope v3.0 — Automated Vulnerability Assessment, Endpoint Security & Simulated EDR Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Render-0EA5E9?style=for-the-badge&logo=render&logoColor=white)](https://vulnscope-demo.onrender.com)
[![GitHub CI](https://img.shields.io/badge/Branch-main-1E293B?style=for-the-badge&logo=github)](https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner)

> **Live Interactive Portfolio Demo:** **[https://vulnscope-demo.onrender.com](https://vulnscope-demo.onrender.com)**  
> The hosted Render demo (deployed from the [`public-demo`](https://github.com/SiftiSinghSarang/automated-vulnerabilty-scanner/tree/public-demo) branch) runs purely client-side using **simulated security data** so reviewers can safely explore all dashboard views, simulated scans, passive OSINT, cloud audits, endpoint security simulations, and report exports without live network scanning. This main repository contains the **full authorized laboratory implementation** (Python 3.12, FastAPI, SQLite, ReportLab, NIST NVD integration, isolated OpenLDAP AD lab, Docker Compose, and deterministic 150-endpoint & 540-event EDR simulators).

**VulnScope v3.0** is a comprehensive defensive cybersecurity assessment, passive OSINT reconnaissance, cloud & Active Directory auditing, **Endpoint Security & Device Compliance**, and **Simulated Endpoint Detection & Response (EDR)** platform built for controlled laboratory environments and security engineering education.

Designed with **Python 3.12**, **FastAPI**, **React 18 + TypeScript**, **SQLAlchemy / SQLite**, **Recharts**, **ReportLab**, and **Docker (ARM64)**, VulnScope v3.0 unites protocol-level telemetry, CVE intelligence, IAM governance, explainable weighted endpoint risk scoring (`0–100`), and SOC incident response correlation inside a single 15-view enterprise interface.

---

## 1. Project Overview

Modern security engineering requires connecting low-level protocol telemetry (TCP, HTTP, X.509 TLS), external vulnerability intelligence (NIST NVD / CVE / CVSS), cloud posture governance (AWS IAM, S3, Security Groups, CloudTrail), and executive risk communication—while enforcing strict authorization and SSRF guardrails on the assessment platform itself.

VulnScope provides an interactive 9-page cybersecurity dashboard backed by a hardened FastAPI engine and a reproducible Docker-based comparison laboratory containing an intentionally misconfigured web service, a hardened comparison service, local TLS fixtures, and synthetic AWS configurations.

---

## 2. Problem Statement

Educational security scanners frequently suffer from three flaws:
1. **Unconstrained target handling**, allowing the scanner itself to be abused for Server-Side Request Forgery (SSRF) against internal services, cloud metadata (`169.254.169.254`), or unauthorized public hosts.
2. **High false-positive noise**, such as blindly flagging any open TCP port as a critical vulnerability or conflating local development self-signed certificates with production cryptographic failures.
3. **Blurred boundaries between passive intelligence and active probing**, leading analysts to treat indirect OSINT observations as confirmed application vulnerabilities.

VulnScope solves these problems through strict server-side authorization enforcement, contextualized risk classification, and architectural separation between authorized active lab checks and strictly passive public-domain analysis.

---

## 3. Key Features

| Module | Capability | Key Engineering Controls |
| :--- | :--- | :--- |
| **Module A: Authorized Network Assessment** | Bounded TCP connect service inventory across configurable lab ports | Conservative timeouts/pacing; never assumes open port = vulnerability; elevates only exposed datastores (`3306`, `5432`, `6379`) |
| **Module B: Web Security Configuration** | Audits HTTPS usage, CSP, HSTS, `X-Content-Type-Options`, clickjacking (`X-Frame-Options` / `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, cookie flags (`HttpOnly`, `Secure`, `SameSite`), and server banners | Context-aware HSTS rule (RFC 6797); manual redirect loop re-validating every `Location` hop against SSRF rules |
| **Module C: TLS & Certificate Inspection** | Inspects X.509 expiration, validity window (`<= 398` days), SAN hostname match, issuer/subject, key size, and TLS protocol/cipher | Distinguishes expected local dev self-signed certificates (`Low`) from expired/mismatched/weak-key or legacy TLS 1.0/1.1 risks (`High`) |
| **Module D: Vulnerability Intelligence** | Integrates NIST NVD API v2.0 for CVE search, CVSS scores, and advisories | Local SQLite caching (`24h` TTL), rate-limit pacing, offline fixture fallback, and explicit provenance tags (`Live NIST NVD API`, `Local SQLite Cache`, `Offline Demo Fixture`) |
| **Module E: Cloud Security Assessment** | Static auditing of synthetic AWS JSON configs (`s3_buckets`, `iam_policies`, `security_groups`, `cloudtrail`, `monitoring`, `storage_defaults`) | Maps findings to Principle of Least Privilege, AWS Well-Architected Security Pillar, and CIS AWS Benchmarks without requiring live AWS credentials |
| **Module F: Risk Assessment Engine** | Transparent severity classification (`Critical` to `Informational`), confidence weighting, and posture scoring (`0–100`) | Separates **official CVSS v3.x** scores from **internal risk scores** and separates **observed evidence** from **inferred impact** |
| **Module G: Passive Website Analysis (OSINT)** | Public domain lookup (`google.com`, `github.com`) via Google DNS-over-HTTPS, `crt.sh` Certificate Transparency logs, and contextual NVD feeds | Sends **zero packets to target host**; rejects IPs, `localhost`, `.local`, `.internal`; labels output as `Passive Observation (Not Confirmed Vulnerabilities)` |
| **Module H: Active Directory Auditing** | Authenticated read-only LDAPv3 asset discovery & security auditing in an isolated `vulnscope.lab` AD-compatible OpenLDAP lab (`DCs`, users, groups, nested OUs, GPOs, domain trusts, password policy) | Enforces `validate_authorized_ldap_target()`, `ldap3` `read_only=True` bind (`svc-vulnscope-ro`), ACL blocking `userPassword`, and detects Kerberoasting, AS-REP Roasting, unconstrained delegation & SID filtering gaps |
| **Module I: Network Recon & Subdomain Discovery** | Authorized Docker **Nmap** (`-sT -sV`) open/closed/filtered service scanning + passive `crt.sh` & DoH subdomain discovery with interactive domain tree | Prevents command injection (`shell=False`, `--` end-of-options, `defusedxml`), enforces lab-only IP pinning, and distinguishes `Verified Current` vs `Historical / Unresolved` subdomains |
| **Module J: Endpoint Security & Device Compliance (v3.0)** | Manages `150` reproducible fictional endpoints (Windows/macOS/Linux/Servers across 6 departments), 4 enterprise policy profiles, 8 configurable policies, normalized `0–100` experimental weighted risk scoring (`"Why this score?"`), and an isolated Remediation Simulator | Separates `Unknown` telemetry uncertainty (`50%` factor weight) from `Not Applicable`/Waived exclusion (`ZeroDivisionError`-safe); sparse remediation overlay with step **Undo** & **Restore Baseline**; browser-native static demo engine (`VITE_STATIC_DEMO=true`) |
| **Module K: Simulated EDR & Incident Response (v3.0)** | Generates `540` reproducible synthetic alerts across 8 threat categories with configurable time-window correlation, duplicate alert suppression, 7-stage timelines, validated 5-column Kanban board, ReportLab PDF & CSV exports, and timed demo attack playback | Purely in-memory application simulation — zero OS commands executed, zero host telemetry agents installed, zero real files or network interfaces modified |
| **Reporting & Posture Tracking** | Multi-page ReportLab PDF reports (Vulnerability & EDR Incident PDFs), RFC-4180 CSV exports, JSON exports, and side-by-side historical assessment comparisons | Neutralizes CSV formula injection (`CWE-1236`), escapes XML in PDFs, and enforces path-traversal checks on report downloads |

---

## 4. Technology Stack & Component Communication

- **Backend (`Python 3.12`, `FastAPI 0.168`, `Pydantic v2`)**: Async REST API with schema validation, structured JSON logging, rate limiting, and non-blocking scanner orchestration.
- **Database (`SQLite`, `SQLAlchemy 2.0`)**: Relational persistence with `PRAGMA foreign_keys=ON` across `assets`, `assessments`, `security_findings`, `vulnerability_intel`, `cloud_assessments`, `passive_domain_analyses`, and `generated_reports`.
- **Network & Crypto (`httpx`, `cryptography 51`, `stdlib ssl`)**: Redirect-safe HTTP auditing, public DoH/CT/NVD integration, and X.509 certificate parsing.
- **Reporting (`ReportLab`)**: Generates executive PDF reports with cover pages, embedded severity bar charts, prioritized remediation plans, and detailed evidence.
- **Frontend (`React 18`, `TypeScript`, `Vite`, `Tailwind CSS`, `Recharts`, `Lucide Icons`)**: Responsive 11-page dark cybersecurity dashboard (with mobile navigation drawer) communicating with FastAPI over JSON REST endpoints (`/api/*`) proxied through Nginx (`docker-compose`) or Vite dev server.
- **DevSecOps (`Docker`, `Docker Compose`, `GitHub Actions`)**: Multi-container ARM64-compatible deployment with health checks and CI linting, test coverage, and dependency CVE audits (`pip-audit`, `npm audit`).

---

## 5. System Architecture

```mermaid
flowchart LR
    UI["React + TypeScript Dashboard (:5173)"] -->|"REST JSON /api/*"| Nginx["Nginx / Vite Proxy"]
    Nginx --> API["FastAPI Backend (:8000)"]

    subgraph Core["Security & Orchestration Layer"]
        API --> AuthGuard["Active Scope & Pre-Connection SSRF Guard"]
        API --> PassiveGuard["Passive Domain Validator"]
        AuthGuard --> Orch["Assessment Orchestrator"]
        Orch --> Risk["Risk Engine (Module F)"]
    end

    subgraph Modules["Assessment, Endpoint & EDR Modules"]
        Orch --> ModABC["Modules A/B/C (Network, Web, TLS)"]
        Orch --> ModE["Module E (Synthetic AWS Auditor)"]
        AuthGuard --> ModH["Module H (Read-Only AD Auditor)"]
        AuthGuard --> ModI["Module I (Nmap Recon)"]
        PassiveGuard --> ModG["Module G + Subdomains (DoH + crt.sh)"]
        API --> ModD["Module D (NIST NVD + Version CVE Matcher)"]
        API --> ModJ["Module J (150-Endpoint Compliance & Policy Sim)"]
        API --> ModK["Module K (540-Event Simulated EDR & Correlation)"]
    end

    Risk --> DB[("SQLite Database")]
    ModH --> Risk
    ModI <--> ModD
    ModG --> DB
    ModD <--> DB
    API --> Reports["ReportLab PDF / CSV / JSON"]
    ModK --> Reports

    ModABC -.->|"Loopback / Lab Scope Only"| Lab["Demo Lab (insecure-app, secure-app, demo-tls)"]
    ModI -.->|"Loopback / Lab Scope Only"| Lab
    ModH -.->|"Read-Only Bind :3389"| ADLab["Isolated AD Lab (ad-lab-dc / vulnscope.lab)"]
    ModG -.->|"3rd-Party Public OSINT Only"| OSINT["Google DoH / crt.sh"]
    ModD -.->|"Throttled HTTPS"| NVD["NIST NVD API v2.0"]
```

Further diagrams (Execution Workflow, Data Flow, full Database ER Diagram, and Trust Boundaries) are documented in [docs/architecture.md](docs/architecture.md).

---

## 6. Application Screenshots

Captured from the live Docker Compose deployment at `http://127.0.0.1:5173`:

### Endpoint Security Overview (v3.0 — 150 Simulated Enterprise Endpoints)
Dynamic posture KPIs (`150` hosts across `6` departments), OS distribution donut, risk distribution chart, 30-day compliance trend, department security comparison, and quick cross-module navigation.
![Endpoint Security Overview v3.0](screenshots/vulnscope-v3-endpoint-overview.png)

### Device Inventory & Searchable Fleet Controls (v3.0)
Multi-filterable, sortable, paginated inventory supporting global search, 6 simultaneous filters, CWE-1236 formula-safe CSV export, and slide-over Windows/macOS/Linux OS-specific profile drawers.
![Device Inventory v3.0](screenshots/vulnscope-v3-device-inventory.png)

### Device Compliance & Bulk Remediation Simulator (v3.0)
8-control policy compliance matrix, before-vs-after bulk & individual hardening simulator (`Undo` & `Restore Baseline`), department compliance chart, and compliance table.
![Device Compliance Simulator v3.0](screenshots/vulnscope-v3-device-compliance.png)

### Explainable Endpoint Risk Scoring ("Why this score?", v3.0)
Visual factor attribution modal normalizing 8 experimental weights (`25/20/15/15/10/5/5/5`) from `0–100` while separating confirmed failures from `Unknown` telemetry uncertainty and excluding `Not Applicable` / Policy-Waived controls.
![Explainable Risk Scoring Modal v3.0](screenshots/vulnscope-v3-explainable-risk.png)

### Security Policy Manager (v3.0)
One-click switching across `Standard Enterprise`, `High-Security Enterprise`, `Remote Workforce`, and `BYOD` profiles alongside configurable policy toggles and custom normalized weight sliders.
![Security Policy Manager v3.0](screenshots/vulnscope-v3-security-policies.png)

### Simulated EDR Security Operations & Demo Player (v3.0 — 540 Synthetic Events)
Dynamic SOC operations KPIs (`540` baseline alerts, MTTD, MTTR, simulated isolated hosts), 6 Recharts visualizations, configurable time-window correlation & duplicate suppression, and timed attack-chain simulation player.
![Simulated EDR Operations Dashboard v3.0](screenshots/vulnscope-v3-edr-dashboard.png)

### EDR Incident Investigation Timeline & Response Drawer (v3.0)
7-stage colour-coded chronological investigation timeline, correlation rationale with expandable original raw events, analyst notes, all 8 simulated response actions, and ReportLab PDF export.
![EDR Incident Timeline Drawer v3.0](screenshots/vulnscope-v3-edr-timeline.png)

### Incident Management Kanban Board (v3.0)
Validated 5-column incident workflow (`New`, `Investigating`, `Contained`, `Remediated`, `Closed`) enforcing lifecycle status transitions cleanly.
![EDR Kanban Board v3.0](screenshots/vulnscope-v3-edr-kanban.png)

### Overview Dashboard (Integrated Security Posture)
Real-time KPIs, severity distribution donut chart, historical risk trend, recent assessment activity (including Active Directory LDAP runs & Web/Network checks), and top recurring issues.
![Overview Dashboard v2.0](screenshots/vulnscope-v2-overview.png)

### Active Directory GPOs & Domain Trust Auditing (v2.0)
Authenticated read-only LDAPv3 inspection against the isolated `vulnscope.lab` OpenLDAP lab displaying Group Policy Objects and Domain Trust Relationships (`SID Filtering Disabled` risk detection).
![Active Directory Trusts v2.0](screenshots/vulnscope-v2-ad-trusts.png)

### Active Laboratory Assessment Results
Side-by-side verification against `http://insecure-app:8081` identifying unencrypted HTTP, missing CSP/HSTS/`X-Content-Type-Options`/clickjacking headers, verbose banners, and insecure cookie attributes.
![Active Assessment Results](screenshots/Screenshot%202026-12-13%20at%2012.11.51%E2%80%AFAM.png)

### Passive Website Analysis (OSINT)
Strictly passive inspection of `google.com` via public DNS-over-HTTPS (`A`, `AAAA`, `MX`, `NS`, `TXT`/SPF, `CAA`, `_dmarc`) and Certificate Transparency metadata with explicit non-confirmed observation labeling.
![Passive Website Intel](screenshots/Screenshot%202026-12-13%20at%2012.09.13%E2%80%AFAM.png)

### Security Findings Explorer
Searchable, multi-filter findings table with unique `VS-*` IDs, severity indicators, asset targets, categories, discovery timestamps, and lifecycle statuses.
![Security Findings](screenshots/Screenshot%202026-12-13%20at%2012.09.23%E2%80%AFAM.png)

### Cloud Security Configuration Assessment
Upload and evaluate synthetic AWS JSON configurations, comparing `secure-aws-env.json` (`8/8` checks passed) against `insecure-aws-env.json` (`1/12` passed, `11` failed).
![Cloud Security](screenshots/Screenshot%202026-12-13%20at%2012.09.40%E2%80%AFAM.png)

### Vulnerability Intelligence (NIST NVD)
Live CVE research displaying official CVSS v3.1/v2.0 scores, severity tiers, advisory links, and transparent source provenance (`Live NIST NVD API` / `Local SQLite Cache`).
![Vulnerability Intelligence](screenshots/Screenshot%202026-12-13%20at%2012.09.50%E2%80%AFAM.png)

---

## 7. Installation & Execution Instructions

### Option A: Docker Compose (Recommended — Includes Controlled Demo Lab)
Compatible with Apple Silicon (`linux/arm64`) and `linux/amd64`.

```bash
# 1. Copy environment template and set local AD lab passwords
cp .env.example .env
# Edit .env to set AD_LAB_BIND_PASSWORD and AD_LAB_ADMIN_PASSWORD

# 2. Build and start dashboard, backend, and demo lab containers
docker compose up --build -d

# 3. Check container health
docker compose ps
```

Open **http://127.0.0.1:5173** in your browser. Inside the Docker network, target:
- `http://insecure-app:8081` (intentionally misconfigured demo web app)
- `http://secure-app:8082` (hardened comparison demo web app)
- `https://demo-tls:8444` (local self-signed TLS demo service)

Stop containers cleanly:
```bash
docker compose down
```

### Option B: Local Development (macOS / Python 3.12 + Node.js 24)
```bash
# Backend
cd backend
/opt/homebrew/bin/python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

### Option C: Browser-Only Static Demo Mode (Render Compatibility)
All v3.0 Endpoint Security, Device Compliance, Security Policy, Remediation Simulator, and Simulated EDR capabilities run natively inside the browser when built with `VITE_STATIC_DEMO=true` (`frontend/src/services/endpointBrowserSim.ts`):
```bash
cd frontend
VITE_STATIC_DEMO=true npm run build
```

For full operations, demo lab commands without Docker, and troubleshooting, see [docs/deployment.md](docs/deployment.md).

---

## 8. Security Assessment, Endpoint Risk & Incident Response Methodology

1. **Observed Evidence vs. Inferred Risk**: Every finding stores exact observed technical artifacts (HTTP headers, X.509 certificate fields, open socket endpoints, or JSON policy statements) separately from inferred security impact and remediation guidance.
2. **Official CVSS vs. Internal Risk Score**: Official CVSS v3.x scores are populated only for CVE advisories retrieved from NIST NVD. Configuration and cloud posture checks keep `cvss_score = null` and compute an `internal_risk_score` (`0.0–10.0`) weighted by severity tier and observation confidence.
3. **Explainable Weighted Endpoint Risk Model (Experimental Baseline, v3.0)**: Evaluates 8 normalized heuristic factors summing to `100%` (`Missing Security Patches: 25%`, `Disabled Antivirus: 20%`, `Disabled Firewall: 15%`, `Missing Disk Encryption: 15%`, `Excessive Privileges: 10%`, `Inactive Check-In: 5%`, `Screen Lock Violations: 5%`, `Removable Media Violations: 5%`). `Not Applicable` and policy-waived checks are excluded from each endpoint's denominator (`ZeroDivisionError`-safe), while `Unknown` telemetry receives a configurable `50%` uncertainty penalty tracked separately from confirmed violations.
4. **Incident Correlation & Response Workflow (Simulated EDR, v3.0)**: Groups 540 reproducible alerts on matching fictional endpoints and related threat categories inside configurable time windows (`15–240` min) with duplicate signature suppression (`<= 12` min). Incidents follow a validated 5-stage Kanban lifecycle (`New -> Investigating -> Contained -> Remediated -> Closed`), tracking MTTD (`13.8m` baseline) and MTTR (`73.4m` baseline).
5. **Contextual Header & Certificate Rules**: Missing CSP or framing headers are weighted higher on HTML applications than pure JSON APIs; HSTS is only expected on HTTPS endpoints per RFC 6797; local self-signed development certificates are clearly separated from expired, mismatched, or weak-key certificates.
6. **Passive vs. Active Boundary**: Detailed architectural and legal distinctions between passive OSINT and active assessments are documented in [docs/passive-vs-active.md](docs/passive-vs-active.md).

---

## 9. Security Controls & Ethical Considerations

VulnScope is strictly designed for **defensive cybersecurity education, authorized laboratory testing, and configuration verification**. Misuse and SSRF risks are mitigated in depth:
- **Server-Side Authorization & Scope Enforcement**: Active assessments require `authorization_confirmed: true` and validate every target IP resolved by `socket.getaddrinfo` against loopback/allowlisted private laboratory ranges, blocking public internet targets, link-local metadata (`169.254.0.0/16`), IPv4-mapped IPv6 bypasses (`::ffff:169.254.169.254`), embedded credentials, and non-HTTP schemes (`HTTP 403`).
- **Redirect SSRF Prevention**: Web assessment disables automatic redirects and re-validates every `Location` target before requesting.
- **Passive Input Isolation**: Passive domain lookup rejects IP literals, `localhost`, and `.local`/`.internal` suffixes and communicates exclusively with hardcoded public intelligence endpoints (`dns.google`, `crt.sh`, NIST NVD).
- **Data, Upload & Export Hardening**: Uses SQLAlchemy 2.0 parameterized ORM queries, enforces `.json` upload type and `1 MB` limits, neutralizes CSV formula injection (`CWE-1236`), escapes XML in ReportLab PDFs, validates report download paths, enforces sliding-window rate limits, and runs the backend container as non-root user `vulnscope`.
- **Threat Model**: Full STRIDE analysis is documented in [docs/threat-model.md](docs/threat-model.md).

---

## 10. Measured Testing Results & Code Coverage

All automated checks, static analyses, and live browser tests were executed and verified directly:

| Verification Check | Command / Scope | Verified Result |
| :--- | :--- | :--- |
| **Backend Tests & Coverage** | `backend/.venv/bin/pytest backend/tests -v --cov=backend/app --cov-report=term-missing` | **62 passed, 0 failed** in `12.47s` — **92% statement coverage** (`4,340` statements, `362` missed; `endpoint_simulator.py`: `95%`, `edr_simulator.py`: `89%`, `endpoint_schemas.py`: `100%`) |
| **Frontend Simulator Tests & Coverage** | `npm test --prefix frontend` (`node --test --experimental-test-coverage`) | **4 passed, 0 failed** in `247ms` — **93.78% line coverage**, **85.09% branch coverage** (`endpointBrowserSim.ts`) |
| **Backend Static Linter** | `backend/.venv/bin/ruff check backend/app backend/tests` | **0 errors** (`All checks passed!`) |
| **Frontend Build & Typecheck** | `npm run build --prefix frontend` & `VITE_STATIC_DEMO=true npm run build --prefix frontend` | **Built cleanly** (`2,017` modules transformed, `0` TypeScript/Vite errors) |
| **Frontend Linter** | `npm run lint --prefix frontend` | **0 errors, 0 warnings** |
| **Docker & Live Browser QA** | `docker compose up --build -d backend frontend` + Playwright live walkthrough at `http://127.0.0.1:5173` | All **6** containers running (`ad-lab-dc`, `backend`, `frontend`, `insecure-app`, `secure-app`, `demo-tls`); verified **150** synthetic endpoints, **4** policy profiles, **540** EDR alerts, correlation windows (`15m–240m`), Kanban transitions, ReportLab EDR PDF (`6,298` bytes), CSV exports, attack demo player, responsive mobile views (`390x844`), and v2.0 regression checks |

A sample PDF report generated from the controlled demonstration environment is included at [reports/samples/vulnscope-sample-report.pdf](reports/samples/vulnscope-sample-report.pdf), and the full QA matrix is in [docs/qa-report.md](docs/qa-report.md).

---

## 11. Known Limitations

- **Experimental Risk Weights & Synthetic Telemetry**: VulnScope v3.0 Endpoint Compliance (`150` endpoints) and Simulated EDR (`540` events) use deterministic PRNG-seeded models and heuristic weights (`25/20/15/15/10/5/5/5`); they are designed for defensive architecture & SOC workflow demonstration rather than production telemetry collection.
- **In-Memory Simulation Session State**: Policy overrides, remediation undo history, and incident Kanban transitions run in-memory per backend worker (or per browser tab in static demo mode) rather than multi-tenant persistent storage.
- **Single-Node Persistence & Rate Limiting**: SQLite storage and in-memory sliding-window rate limiting target single-node laboratory deployments rather than distributed production clusters.
- **Static Cloud Configuration Analysis**: Module E audits synthetic AWS JSON snapshots rather than live AWS IAM/SDK telemetry.
- **Public CT Log Availability**: Unauthenticated `crt.sh` queries can occasionally be rate-limited or return empty sets (`provenance: passive_partial`); VulnScope degrades gracefully without errors.

---

## 12. Future Development Roadmap

- Migrate storage to PostgreSQL and add Redis-backed distributed rate limiting and asynchronous task workers (Celery/RQ) for concurrent lab assessments.
- Add read-only AWS IAM AssumeRole integration via `boto3` to evaluate live sandbox AWS accounts alongside synthetic JSON configs.
- Add OIDC/JWT multi-user authentication and role-based access control (RBAC).
- Embed Playwright end-to-end UI regression tests into `.github/workflows/ci.yml`.
- Support scheduled recurring posture baselines with automated regression alerts.

---

## 13. Author Contributions & AI Assistance Disclosure

- **Author**: **Sifti Singh Sarang** — conceived project architecture and cybersecurity scope requirements, configured and verified the local Apple Silicon toolchain, defined defensive/ethical boundaries, directed iterative feature design, conducted live browser and Docker verification, captured application screenshots, and reviewed all security controls and technical documentation.
- **AI Assistance Disclosure**: **Antigravity** (AI coding assistant) was used as a pair-programming tool to accelerate modular FastAPI/React scaffolding, unit and integration test authoring, bug diagnosis, and documentation drafting. Every module, test suite, dependency audit, and live workflow was verified directly through automated execution and inspection. See [docs/development-log.md](docs/development-log.md) for the complete phase-by-phase log.

---

## 14. Documentation Index

- [System Architecture & Mermaid Diagrams](docs/architecture.md)
- [Release Changelog (v3.0.0)](CHANGELOG.md)
- [Active Directory Lab & Security Auditing](docs/active-directory.md)
- [Passive Reconnaissance vs. Active Assessment](docs/passive-vs-active.md)
- [STRIDE Threat Model](docs/threat-model.md)
- [Risk Classification Methodology](docs/risk-methodology.md)
- [Cloud Security & Least Privilege Guide](docs/cloud-security.md)
- [REST API Reference](docs/api.md)
- [Testing Methodology & Coverage](docs/testing.md)
- [Network Recon & Subdomain Discovery](docs/reconnaissance.md)
- [QA & Security Review Report](docs/qa-report.md)
- [Deployment & Operations Guide](docs/deployment.md)
- [Development Log & Contribution Disclosure](docs/development-log.md)
- [Technical Interview Preparation Guide (32 Q&As + Exercises)](docs/interview-prep.md)
