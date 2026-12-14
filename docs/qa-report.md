# VulnScope Quality Assurance & Security Review Report (v2.0)

- **Review Date**: 2026-12-14 (UTC)
- **Scope**: Integrated VulnScope v2.0 platform across FastAPI backend, pre-connection SSRF/authorization controls, Nmap & Passive Subdomain Recon, Software-Version-to-CVE matching, Read-Only Active Directory Auditing (`ad-lab-dc`), AWS auditing, ReportLab PDF / `CWE-1236` CSV / JSON exports, responsive 11-page React/TypeScript UI (desktop & mobile), Docker Compose ARM64 stack, dependency CVE audits, and credential rotation checks.

---

## 1. Executive Summary & Measured Results

| Verification Suite | Command / Procedure | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| **Backend Automated Tests & Coverage** | `backend/.venv/bin/pytest backend/tests -v --cov=backend/app --cov-report=term-missing` | **50 passed, 0 failed** (`2.09s`) — **91% statement coverage** (`2865` stmts, `262` missed) | **PASS** |
| **Backend Static Linter** | `backend/.venv/bin/ruff check backend/app backend/tests` | **0 errors** (`All checks passed!`) | **PASS** |
| **Python Dependency Security Audit** | `backend/.venv/bin/pip-audit -r backend/requirements.txt` | **No known vulnerabilities found** (`0` CVEs across pinned packages including `ldap3` & `defusedxml`) | **PASS** |
| **Frontend Typecheck & Production Build** | `npm run build --prefix frontend` (`tsc -b && vite build`) | Built cleanly (`2008` modules, `0` errors) | **PASS** |
| **Frontend Linter** | `npm run lint --prefix frontend` | **0 errors, 0 warnings** | **PASS** |
| **Frontend Dependency Security Audit** | `npm audit --prefix frontend` | **0 vulnerabilities** (`found 0 vulnerabilities`) | **PASS** |
| **Secret Scan & Credential Rotation** | Python scan (`132` non-ignored files) + `ldapsearch` rotation verification against `ad-lab-dc` | **0 hardcoded credentials/secrets**; legacy demo credential rejected with LDAP error `49`, rotated `.env` credential accepted (`{SSHA}`) | **PASS** |
| **Docker Compose Build & Runtime** | `docker compose up --build -d && docker compose ps` | All **6** ARM64 containers running (`vulnscope-ad-lab-dc` healthy on `:3389`, `vulnscope-backend` healthy on `:8000`, `vulnscope-frontend` on `:5173`, `insecure-app`, `secure-app`, `demo-tls`) | **PASS** |
| **Live Browser QA (All 11 Pages + Mobile)** | Interactive browser walkthrough at `http://127.0.0.1:5173` (`1280x900` & `390x844`) | All **11** views verified with **0 console errors**: `403` scope guards, live Nmap scan (`insecure-app:8081`), `google.com` subdomains (`30` unique), live AD `ldap_live` audit (`14` findings), `OpenSSL 3.0.2` & `xz 5.6.0` version CVE matching, History delta cards + mobile drawer (`382px <= 390px`, `0` overflow), PDF/CSV/JSON exports | **PASS** |

---

## 2. Detailed QA Test Matrix

| Feature Tested | Test Procedure | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Active Authorization Guard & SSRF** | Automated tests (`test_security_scope.py`, `test_qa_regression.py`) + live browser submission of `https://google.com` in New Assessment | Rejects `authorization_confirmed=false`, public domains, public IPs, `169.254.169.254`, `::ffff:169.254.169.254`, `file://`, DNS rebinding, and `302` redirects (`403`) | Live browser showed `HTTP 403` error `"Hostname 'google.com' is not in ALLOWED_LAB_HOSTS..."`; all unit assertions passed | **PASS** |
| **Module A+B: Insecure vs Secure Demo Apps** | Live browser assessments against `http://insecure-app:8081` and `http://secure-app:8082` (`network` + `web`) | Insecure app flags HTTP, missing headers, disclosure, insecure cookie; secure app reduces findings | `insecure-app:8081` (`HTTP 201`, `389 ms`, `10` findings, score `63.5`); `secure-app:8082` (`HTTP 201`, `352 ms`, `5` findings, score `22.8`) | **PASS** |
| **Module C: TLS & Certificate Inspector** | Live browser TLS assessment of `https://demo-tls:8444` + expired/mismatch X.509 unit tests (`test_scanners.py`) | Inspects cert metadata, distinguishes local self-signed dev cert (`Low`) from production flaws | `demo-tls:8444` (`HTTP 201`, `14 ms`, `2` findings: `Low` self-signed + `Informational` TLS handshake); unit tests passed | **PASS** |
| **Module D: NIST NVD Vulnerability Intel** | Live browser search for `CVE-2024-3094` + offline/cache tests (`test_nvd_service.py`) | Queries NIST NVD v2.0, caches in SQLite, displays CVSS and provenance badge | Live browser displayed `CVE-2024-3094` (`CVSS v3.1: 10`, `Critical`, `Live NIST NVD API` badge) | **PASS** |
| **Module E: Cloud Security (AWS)** | Live browser "Analyze Now" on Insecure vs Hardened samples + upload validation tests (`test_api_integration.py`, `test_qa_regression.py`) | Insecure sample flags S3/IAM/SG/logging flaws; secure passes 100%; `.txt`/`[]`/`>1MB` rejected (`400`/`413`) | Insecure: `12` checks (`1` passed, `11` failed); Hardened: `8` checks (`8` passed, `0` failed); upload guards passed | **PASS** |
| **Module G: Passive Website Intel** | Live browser submission of `google.com` + unit/API tests (`test_passive_intel.py`) | Accepts public domains (`HTTP 201`), rejects IPs/local hosts (`400`), shows DNS/CT/observations with passive disclaimer | `POST /api/passive/analyze` returned `HTTP 201`, rendered `A`/`AAAA`/`MX`/`NS`/`TXT`/`CAA`/`DMARC` DNS records, 5 passive observations, 3 contextual CVEs, and passive disclaimer | **PASS** |
| **Findings Table, Filters & Modal** | Live browser filter (`Severity=High`), reset, row click to open modal & inspect Evidence/Remediation | Filters update table; modal displays evidence & remediation cleanly | Filtered `31 -> 3` High rows and back; modal opened and closed cleanly; filter bar & table layout tightened | **PASS** |
| **History & Posture Comparison** | Live browser comparison of `#3` (`insecure-app`) vs `#4` (`secure-app`) + API test | Displays severity deltas and resolved/persisting findings | Displayed `Medium: -3`, `Low: -3`, `Informational: +1`, `5` Resolved, `5` Persisting | **PASS** |
| **PDF, CSV & JSON Exports** | Live browser clicks on Generate PDF, Export CSV, Export JSON + `CWE-1236` unit test | Generates downloadable PDF (`38.4 KB`), CSV (`16.1 KB`), JSON (`47.6 KB`) | All 3 generated with `HTTP 200` and listed in archive; CSV formula injection neutralized | **PASS** |
| **Overview Dashboard & Methodology** | Live browser inspection of Overview KPIs, Recharts charts, and Methodology page | Real-time counts, donut & trend charts, and risk matrix render cleanly | Overview showed `5` assets, `7` assessments, `43` findings, donut & area charts; Methodology rendered all 5 tiers | **PASS** |

---

## 3. Bugs & Vulnerabilities Identified and Fixed During QA

1. **21 Known CVEs in Initial Pinned Python Dependencies (`backend/requirements.txt`, `demo/Dockerfile.demo`)**:
   - *Finding*: `pip-audit` detected 21 CVEs across `cryptography==44.0.0`, `python-multipart==0.0.20`, `pytest==8.3.4`, and `starlette==0.41.3` (via `fastapi==0.115.6`).
   - *Fix*: Upgraded and pinned `fastapi==0.168.0`, `cryptography==51.0.1`, `python-multipart==0.0.34`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`, and `pytest-cov==7.1.0`; re-verified `pip-audit` passes with **0 known vulnerabilities**.
2. **Docker Nginx Stale Upstream IP (`HTTP 502 Bad Gateway`) (`frontend/nginx.conf`)**:
   - *Finding*: When `vulnscope-backend` was recreated, `vulnscope-frontend` Nginx kept caching the old container IP, returning `502` on `/health` and `/api/*`.
   - *Fix*: Added `resolver 127.0.0.11 valid=10s ipv6=off;` with dynamic upstream variable `$backend_host`.
3. **Passive Analysis `datetime` JSON Serialization Error (`HTTP 500`) (`backend/app/services/passive_intel_service.py`)**:
   - *Finding*: When `search_cves(db, "openssl")` returned locally cached NVD records, `cached_at` was a Python `datetime` object, causing `StatementError: Object of type datetime is not JSON serializable` on `PassiveDomainAnalysis` insert.
   - *Fix*: Normalized `vulnerability_context` items to JSON-safe dicts (`isoformat()` for `cached_at`) and added `test_passive_analysis_serializes_cached_nvd_datetime`.
4. **IPv4-Mapped IPv6 SSRF Bypass Gap (`backend/app/core/security.py`)**:
   - *Fix*: Unwrapped `ip_obj.ipv4_mapped` before `BLOCKED_NETWORKS` evaluation so `::ffff:169.254.169.254` is blocked.
5. **CSV Formula Injection (`CWE-1236`) (`backend/app/reports/pdf_generator.py`)**:
   - *Fix*: Added `_csv_safe()` prefixing leading `=`, `+`, `-`, `@`, `\t`, `\r` characters with `'`.
6. **Malformed Cloud SG Port Crash & Port Input Validation (`cloud_scanner.py`, `schemas.py`)**:
   - *Fix*: Added `_safe_port()` type guards and Pydantic `@field_validator("ports")` (`1..65535`, max `25` ports).
7. **Frontend UI/UX Defects (`FindingsPage.tsx`, `CloudSecurityPage.tsx`, `HistoryPage.tsx`)**:
   - *Fix*: Fixed filter bar alignment/table column widths (`FindingsPage.tsx`), replaced literal markdown backticks with `<code>` (`CloudSecurityPage.tsx`), and added error catching + banner (`HistoryPage.tsx`).

---

## 4. Remaining Limitations
- **Certificate Transparency External Rate Limits**: Public unauthenticated `crt.sh` queries can occasionally return throttled/empty results (`provenance: passive_partial`); VulnScope degrades cleanly using DNS records and offline sample fixtures.
- **Custom Demo Banner Signatures**: `demo/insecure-app/app.py` uses synthetic `DemoApache/2.4.49` server strings not present in upstream Nmap probe signatures, so live Docker Nmap on port `8081` reports `open` `http` without a parsed product banner (while Software Version Matcher + mocked Nmap banner correlation test standard banners like `OpenSSL 3.0.2`).
- **Architectural Scope**: Uses single-node SQLite, in-memory sliding-window rate limiting, synthetic AWS JSON snapshots, and a local AD-compatible OpenLDAP schema (`ad-lab-dc`) rather than multi-node production clusters or live cloud/AD accounts.
