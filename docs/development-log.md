# VulnScope Development Log & Contribution Disclosure

## Engineering & AI-Assistance Transparency
In accordance with academic integrity and engineering transparency standards, this log records every development phase, verified test outcomes, and the division of work between the author (**Sifti Singh Sarang**) and AI engineering assistance (**Antigravity**).

- **Author Responsibilities**: Project vision, cybersecurity scope requirements, environment verification (Python 3.12, Node.js 24, Docker Desktop, GitHub CLI), security review, architecture approval, local runtime verification, Git commits, and independent interview mastery.
- **AI Assistance Disclosure**: Used as a pair-programming engineering assistant to scaffold modular FastAPI/React code, implement defensive scanner logic, write Pytest unit/integration suites, draft Mermaid architecture/STRIDE documentation, and debug build/test issues. All code was reviewed and verified via automated tests and linters.

---

## Phase-by-Phase Execution Record

### Phase 1: Project Initialization
- **Objective**: Verify local toolchain, inspect existing Git repo, establish modular directory hierarchy, `.gitignore`, `.env.example`, and dependency manifests.
- **Key Findings**: `python3` defaulted to macOS Python 3.9.6, while Homebrew Python 3.12.16 (`/opt/homebrew/bin/python3.12`) was installed. Node v24.24.0, npm 11.21.3, Git 2.54.0, and Docker 29.10.1 were verified.
- **Outcome**: Created `backend/.venv` using Python 3.12.16 and installed `backend/requirements.txt` and `frontend/package.json` dependencies.

### Phase 2: Backend Core, Database & Security Controls
- **Objective**: Build FastAPI application shell, Pydantic settings, structured JSON logging, SQLite + SQLAlchemy 2.0 ORM schema (`Asset`, `Assessment`, `SecurityFinding`, `VulnerabilityIntel`, `CloudAssessment`, `GeneratedReport`), and SSRF/authorization guardrails.
- **Decision**: Enabled `PRAGMA foreign_keys=ON` on SQLite connections and enforced DNS-resolved IP checks (`resolve_and_validate_host`) so dual-record DNS or redirect hops cannot bypass loopback/private-lab boundaries.

### Phase 3: Core Defensive Scanners (Modules A, B, C)
- **Objective**: Implement non-intrusive TCP port inventory, HTTP security header & cookie audit, and X.509 TLS inspection.
- **Decision**: Added dependency injection (`transport` parameter) on `run_web_assessment` and separated `analyze_certificate_bytes` from socket wrapping so scanner logic can be tested deterministically offline as well as against live demo containers.

### Phase 4: Vulnerability Intelligence & Risk Engine (Modules D & F)
- **Objective**: Integrate NIST NVD API v2.0 with local SQLite caching, rate-limit pacing (`>= 6.2s` without API key), and offline demo fixtures (`demo/fixtures/nvd_sample.json`), plus transparent risk scoring separating official CVSS from internal risk scores.

### Phase 5: React + TypeScript Cybersecurity Dashboard
- **Objective**: Build all 8 interactive dashboard pages (`Overview`, `New Assessment`, `Security Findings`, `Vulnerability Intel`, `Cloud Security`, `Assessment History`, `Reports`, `About & Methodology`) with dark navy/charcoal styling, Recharts visualizations, finding detail drawer, and status management.

### Phase 6: Cloud Security Configuration Assessment (Module E)
- **Objective**: Implement synthetic AWS JSON policy evaluation covering S3 public access/encryption/logging, IAM wildcard least-privilege violations, Security Group `0.0.0.0/0` exposure, CloudTrail, GuardDuty, and default storage encryption, paired with `insecure-aws-env.json` and `secure-aws-env.json`.

### Phase 7: Report Generation (PDF, CSV, JSON)
- **Objective**: Implement multi-page ReportLab PDF report generation (cover page, executive summary, severity chart, prioritized remediation plan, observed evidence vs inferred risk) plus CSV/JSON exports, and generate `reports/samples/vulnscope-sample-report.pdf`.

### Phase 8: Testing & Security Hardening
- **Verification**: Ran `pytest` (`20 passed`, **88% statement coverage**), `ruff check` (`0` errors), `tsc -b && vite build` (`0` errors), and `eslint` (`0` errors, `0` warnings). Fixed `PYTHONPATH` via `backend/pyproject.toml`, TypeScript `vite-env.d.ts`, and ESLint hook dependency warnings.

### Phase 9: Docker, CI/CD & Documentation
- **Objective**: Finalize ARM64-compatible Dockerfiles, `docker-compose.yml` with healthchecks and demo lab containers, `.github/workflows/ci.yml`, comprehensive `README.md`, technical docs, and `docs/interview-prep.md`.

### Extension: Passive Website Analysis Module (OSINT)
- **Objective**: Add a strictly passive public-domain analysis module (`google.com`, etc.) using public DNS-over-HTTPS, Certificate Transparency (`crt.sh`), and contextual NVD intelligence without ever probing target hosts or loosening active assessment restrictions.
- **Implementation**: Added `validate_passive_domain()` in `security.py`, `PassiveDomainAnalysis` ORM model, `passive_intel_service.py` (with offline `demo/fixtures/passive_sample.json` fallback), `/api/passive/*` routes, `PassiveIntelPage.tsx`, `test_passive_intel.py`, and `docs/passive-vs-active.md`.
- **Verification**: Ran `pytest` (`24 passed`, **89% statement coverage**), `ruff check` (`0` errors), `tsc -b && vite build` (`0` errors), and `eslint` (`0` errors, `0` warnings).

### Final QA, Dependency Audit, Docker & Live Browser Verification
- **Security & QA Hardening**: Closed IPv4-mapped IPv6 SSRF edge case (`::ffff:169.254.169.254`), added CSV formula injection sanitization (`CWE-1236`), added Security Group port type guards and Pydantic port range validation, fixed Nginx dynamic Docker DNS resolution (`127.0.0.11`), fixed `datetime` JSON serialization in cached NVD context for passive analyses, and upgraded 4 Python packages (`fastapi`, `cryptography`, `python-multipart`, `pytest`) to resolve 21 CVEs reported by `pip-audit`.
- **Final Verification**: **30 passed, 0 failed** (`90%` statement coverage), `ruff check` (`0` errors), `pip-audit` (`0` vulnerabilities), `npm audit` (`0` vulnerabilities), `tsc -b && vite build` + `eslint` (`0` errors), 5-container ARM64 Docker Compose build/runtime, live 9-page browser walkthrough, and repository-wide secret scan (`0` secrets leaked).

### Extension: Active Directory Asset Discovery & Security Auditing (`feature/active-directory-audit`)
- **Objective**: Build an authenticated, read-only Active Directory asset discovery and security auditing module backed by an isolated AD-compatible OpenLDAP laboratory (`ad-lab-dc` on port `3389`, synthetic domain `dc=vulnscope,dc=lab`).
- **Implementation**: Created `demo/ad-lab/` (`ad_schema.ldif`, `seed.ldif`, `entrypoint.sh`, `Dockerfile`), added `ldap3==2.9.1` (verified `0` vulnerabilities via `pip-audit`), implemented `validate_authorized_ldap_target()`, `AdAuditRun` ORM model, `ad_auditor.py`, `/api/ad/*` routes with JSON/CSV/PDF export, `AdAuditPage.tsx` (with searchable assets, interactive OU hierarchy tree, GPOs, Domain Trusts, and findings drawer), `test_ad_audit.py`, and `docs/active-directory.md`.

### Feature Upgrade: Network Reconnaissance & Asset Discovery (`feature/network-recon-discovery`)
- **Nmap Docker Integration**: Installed `nmap` (`7.95`) in `backend/Dockerfile`, built `backend/app/scanners/nmap_scanner.py` using `asyncio.create_subprocess_exec` (`shell=False`), `ipaddress` IP pinning after `--` end-of-options, bounded port validation, and `defusedxml` XML parsing to classify `open`, `closed`, and `filtered` ports with service/version details and remediation guidance.
- **Passive Subdomain Discovery**: Built `backend/app/services/subdomain_discovery_service.py` querying `crt.sh` and verifying current `A`/`AAAA`/`CNAME` records via Google DoH to separate `verified_current` subdomains from `historical_or_unresolved` CT records and render an interactive domain hierarchy tree (`ReconPage.tsx`).

### Unified Platform Hardening (`feature/integrated-platform`)
- **Integration & Security Hardening**: Merged `feature/active-directory-audit` and `feature/network-recon-discovery` into a single 11-view platform (`feature/integrated-platform`), externalized all AD lab credentials to environment variables/`.env` with OpenLDAP `{SSHA}` hashing via `slappasswd`, added safe Software-Version-to-CVE matching (`/api/vulnerabilities/match` + Nmap open-banner correlation) with confidence indicators and backport false-positive disclaimers, added Nmap subprocess tests (`nmap_scanner.py` 84% coverage), and implemented responsive mobile navigation drawer + Assessment History mobile card views.
- **Verification**: **50 passed, 0 failed** (`91%` statement coverage), `ruff check` (`0` errors), `pip-audit` (`0` CVEs), `npm audit` (`0` vulnerabilities), `tsc -b && vite build` (`2008` modules, `0` errors), `eslint` (`0` errors, `0` warnings), and full 11-page live Docker/browser verification.
