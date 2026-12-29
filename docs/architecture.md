# VulnScope System Architecture

## 1. Overview & Component Responsibilities

VulnScope follows a modular, layered client-server architecture designed to separate **authorization & SSRF enforcement**, **defensive assessment execution**, **risk normalization**, **persistence**, and **presentation**.

- **React + TypeScript Frontend (`frontend/`)**: Single-page enterprise dashboard built with Vite, Tailwind CSS, and Recharts. Communicates strictly via REST JSON endpoints exposed by FastAPI.
- **FastAPI Backend (`backend/app/api/routes/`)**: Exposes validated REST endpoints for assessments, findings, vulnerability intelligence, cloud configuration audits, historical comparisons, and report exports.
- **Security & Scope Enforcement (`backend/app/core/security.py`)**: Enforces explicit authorization confirmation, DNS-pinned IP validation, private-lab CIDR allowlisting, redirect hop re-verification, sliding-window rate limiting, and upload validation.
- **Assessment Orchestrator (`backend/app/services/assessment_orchestrator.py`)**: Coordinates requested modules (`network`, `web`, `tls`, `cloud`), passes raw findings to the Risk Engine, and stores normalized records in SQLite.
- **Assessment Scanners (`backend/app/scanners/`)**:
  - *Module A (`network_scanner.py`)*: Bounded TCP connect inventory with conservative pacing.
  - *Module B (`web_scanner.py`)*: HTTP security header, cookie flag, and transport inspection.
  - *Module C (`tls_scanner.py`)*: X.509 certificate and TLS protocol verification via `ssl` and `cryptography`.
  - *Module E (`cloud_scanner.py`)*: Static policy auditor for synthetic AWS JSON configurations.
  - *Module H (`ad_auditor.py`)*: Authenticated, read-only LDAPv3 (`read_only=True`) Active Directory asset discovery and security auditing against `ad-lab-dc`.
  - *Module I (`nmap_scanner.py`)*: Injection-safe (`shell=False`) Nmap (`-sT -sV`) open/closed/filtered port & version scanner paired with passive subdomain discovery (`subdomain_discovery_service.py`).
  - *Module J (`endpoint_simulator.py` & `edr_simulator.py` — v3.0)*: Deterministic 150-endpoint compliance, explainable normalized 0–100 risk engine (`25/20/15/15/10/5/5/5` experimental weights), isolated remediation simulator, and 540-event synthetic EDR with time-window alert correlation, duplicate suppression, Kanban incident board, and ReportLab PDF exports (plus browser-native static demo parity in `frontend/src/services/endpointBrowserSim.ts`).
- **Vulnerability Intelligence (`backend/app/services/nvd_service.py`)**: Queries NIST NVD API v2.0 with local SQLite caching, rate-limit throttling, offline demo fixture fallback, and confidence-tagged software-version-to-CVE matching (`/api/vulnerabilities/match`).
- **Risk Assessment Engine (`backend/app/risk/engine.py`)**: Assigns unique IDs, maps severity tiers, separates official CVSS v3.x scores from internal risk scores, and calculates posture ratings.
- **Report Generator (`backend/app/reports/pdf_generator.py`)**: Generates multi-page ReportLab PDF reports, CSV exports, and JSON exports.
- **SQLite + SQLAlchemy (`backend/app/database/`, `backend/app/models/`)**: Stores assets, assessments, findings, cached CVEs, cloud runs, and report metadata with foreign-key enforcement (`PRAGMA foreign_keys=ON`).

---

## 2. Overall System Architecture

```mermaid
flowchart LR
    User["Security Analyst / Student Browser"] -->|"HTTP :5173"| UI["React + TypeScript Dashboard (Vite / Tailwind / Recharts)"]
    UI -->|"REST JSON /api/*"| API["FastAPI Backend (:8000)"]

    subgraph Core["Backend Security & Orchestration"]
        API --> Sec["Scope & SSRF Guard + Rate Limiter"]
        Sec --> Orch["Assessment Orchestrator"]
        Orch --> Risk["Risk Assessment Engine (Module F)"]
    end

    subgraph Modules["Defensive Assessment & Intelligence Modules"]
        Orch --> ModA["Modules A/B/C: Network, Web & TLS"]
        Orch --> ModE["Module E: Synthetic AWS Auditor"]
        Sec --> ModH["Module H: Read-Only AD Auditor"]
        Sec --> ModI["Module I: Nmap & Banner Recon"]
        API --> ModG["Passive OSINT & Subdomain Tree (DoH + crt.sh)"]
        API --> ModD["Module D: NIST NVD + Version CVE Matcher"]
    end

    Risk --> DB[("SQLite Database (SQLAlchemy ORM)")]
    ModH --> Risk
    ModI <--> ModD
    ModG --> DB
    ModD <--> DB
    API --> ModJ["Module J: Endpoint Compliance & Simulated EDR (v3.0)"]
    API --> Reports["ReportLab PDF / CSV / JSON Exporter"]
    Reports --> DB

    ModA -.->|"Authorized Lab Scope Only"| Lab["Local Demo Lab (insecure-app / secure-app / demo-tls)"]
    ModI -.->|"Authorized Lab Scope Only"| Lab
    ModH -.->|"Read-Only Bind :3389"| ADLab["Isolated AD Lab (ad-lab-dc / vulnscope.lab)"]
    ModG -.->|"Passive Public OSINT"| OSINT["Google DoH / crt.sh"]
    ModD -.->|"HTTPS Rate-Limited API"| NVD["NIST NVD API v2.0"]
```

---

## 3. Assessment Execution Workflow

```mermaid
sequenceDiagram
    actor Analyst
    participant UI as React Frontend
    participant API as FastAPI Router
    participant Guard as SSRF & Auth Guard
    participant Orch as Orchestrator
    participant Mod as Scanner Modules (A/B/C)
    participant Risk as Risk Engine (F)
    participant DB as SQLite DB

    Analyst->>UI: Enter lab target + check authorization
    UI->>API: POST /api/assessments
    API->>Guard: validate_authorized_target(target, auth_confirmed)
    alt Unauthorized or Public IP / Metadata IP
        Guard-->>API: Raise ScopeValidationError
        API-->>UI: 403 Forbidden (Blocked)
    else Validated Localhost / Private Lab IP
        Guard-->>Orch: ValidatedTarget(hostname, resolved_ip)
        Orch->>DB: Create Asset + Assessment (status=running)
        Orch->>Mod: Run Network / Web / TLS checks
        Mod-->>Orch: RawFinding[] + module metadata
        Orch->>Risk: classify_finding() + summarize_findings()
        Risk-->>Orch: Normalized findings + risk score
        Orch->>DB: Persist SecurityFinding[] + update Assessment
        API-->>UI: 201 Created (AssessmentResponse)
    end
```

---

## 4. Data Flow Diagram

```mermaid
flowchart TD
    In1["Target URL / Host + Auth Flag"] --> Val["Input & Scope Validator"]
    In2["Synthetic AWS .json Upload"] --> UpVal["Extension, Size & UTF-8 JSON Validator"]
    In3["CVE / Keyword Query"] --> NvdIn["Query Sanitizer"]

    Val --> Scanners["Network / Web / TLS Modules"]
    UpVal --> CloudMod["AWS Policy & Config Rules"]
    NvdIn --> CacheChk{"Fresh in SQLite Cache?"}
    CacheChk -->|Yes| OutNvd["Return Cached CVE (source=local_cache)"]
    CacheChk -->|No| LiveNvd["Throttled NIST NVD v2.0 Call"]
    LiveNvd -->|Success| CacheWrite["Upsert VulnerabilityIntel"] --> OutNvdLive["Return Live CVE (source=nvd_live)"]
    LiveNvd -->|Offline / Rate Limit| Fixture["Fallback demo/fixtures/nvd_sample.json (source=demo_fixture)"]

    Scanners --> RiskEng["Risk Engine (Severity, Confidence, Internal Score)"]
    CloudMod --> RiskEng
    RiskEng --> Store[("SQLite Storage")]
    Store --> Dash["Dashboard Metrics & Charts"]
    Store --> Export["PDF / CSV / JSON Reports"]
```

---

## 5. Database Entity-Relationship Diagram

```mermaid
erDiagram
    ASSETS ||--o{ ASSESSMENTS : "has many"
    ASSETS ||--o{ SECURITY_FINDINGS : "associated with"
    ASSESSMENTS ||--o{ SECURITY_FINDINGS : "produces"
    ASSESSMENTS ||--o{ CLOUD_ASSESSMENTS : "links to"
    ASSESSMENTS ||--o{ GENERATED_REPORTS : "exported in"
    ASSESSMENTS ||--o{ AD_AUDIT_RUNS : "links to"

    AD_AUDIT_RUNS {
        int id PK
        int assessment_id FK
        string target_host
        int target_port
        string base_dn
        string provenance
        json password_policy
        json ou_tree
        datetime created_at
    }

    NETWORK_RECON_RUNS {
        int id PK
        string target
        string resolved_ip
        string status
        string nmap_version
        json port_results
        datetime created_at
    }

    SUBDOMAIN_DISCOVERY_RUNS {
        int id PK
        string root_domain
        int unique_subdomains
        int verified_count
        int historical_count
        json domain_tree
        datetime created_at
    }

    ASSETS {
        int id PK
        string name
        string target_uri UK
        string asset_type
        string environment
        datetime created_at
        datetime updated_at
    }

    ASSESSMENTS {
        int id PK
        int asset_id FK
        string target
        json assessment_types
        string status
        bool authorization_confirmed
        datetime started_at
        datetime completed_at
        int duration_ms
        json summary
    }

    SECURITY_FINDINGS {
        int id PK
        string finding_uid UK
        int assessment_id FK
        int asset_id FK
        string title
        string category
        string module
        string severity
        string confidence
        string finding_classification
        float cvss_score
        float internal_risk_score
        string cve_id
        text evidence
        text remediation
        string status
        datetime discovered_at
    }

    VULNERABILITY_INTEL {
        int id PK
        string cve_id UK
        text description
        string published_date
        float cvss_score
        string severity
        string source
        datetime cached_at
    }

    CLOUD_ASSESSMENTS {
        int id PK
        int assessment_id FK
        string filename
        string file_hash
        string account_label
        int total_checks
        int passed_checks
        int failed_checks
        datetime created_at
    }

    GENERATED_REPORTS {
        int id PK
        string report_uid UK
        int assessment_id FK
        string title
        string format
        string file_path
        int file_size_bytes
        datetime created_at
    }
```

### How Historical Assessment Information is Stored & Retrieved
Every assessment creates or reuses a normalized `Asset` row (keyed by `target_uri`), inserts a timestamped `Assessment` record with `started_at`, `completed_at`, `duration_ms`, and JSON `summary` (severity counts and overall risk score), and links child `SecurityFinding` rows via foreign keys. The `GET /api/assessments/compare` endpoint retrieves two historical snapshots by ID and computes set differences across finding titles (`new_findings`, `resolved_findings`, `persisting_findings`) and severity deltas so engineers can verify remediation progress over time.

---

## 6. Application Trust Boundaries

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: Untrusted Client Browser"]
        Browser["React SPA (User Input, Target Strings, File Uploads)"]
    end

    subgraph TB2["Trust Boundary 2: API Edge & Validation Layer"]
        FastAPI["FastAPI Pydantic Validation + Rate Limiter + CORS"]
        ScopeGuard["SSRF Guard: Auth Flag + Host Allowlist + DNS IP Check + Redirect Hop Check"]
        UploadGuard["Upload Guard: .json Extension + 1MB Limit + Strict JSON Parse"]
    end

    subgraph TB3["Trust Boundary 3: Local Application & Data Store"]
        Scanners["Assessment Modules & Risk Engine"]
        SQLite[("SQLite DB (Parameterized ORM Queries)")]
        ReportsFS["Reports Directory (Path-Traversal Safe Resolution)"]
    end

    subgraph TB4["Trust Boundary 4: External / Lab Network Boundary"]
        LabNet["Localhost / Docker Lab Bridge (Allowed)"]
        PublicNet["Public Internet & 169.254.169.254 (Blocked for Scanners)"]
        NVD["NIST NVD API (Explicit Outbound Read-Only Client)"]
    end

    Browser -->|"HTTP JSON / Multipart"| FastAPI
    FastAPI --> ScopeGuard --> Scanners
    FastAPI --> UploadGuard --> Scanners
    Scanners --> SQLite
    Scanners --> ReportsFS
    Scanners -->|"Authorized Only"| LabNet
    ScopeGuard -.-x|"Denied (403)"| PublicNet
    Scanners -->|"Throttled HTTPS GET"| NVD
```
