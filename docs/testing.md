# Testing Methodology & Measured Results

## 1. Testing Strategy
VulnScope uses a multi-layered automated testing strategy covering unit tests, integration tests, static linting, and frontend production build verification:

- **Security & Scope Validation (`backend/tests/test_security_scope.py`)**: Verifies rejection of missing authorization confirmations, public internet IPv4/domain targets, AWS link-local metadata SSRF (`169.254.169.254`), unsupported schemes (`file://`), embedded URL credentials, and DNS rebinding to public IPs.
- **Risk Engine (`backend/tests/test_risk_engine.py`)**: Tests CVSS-to-severity tier mapping, separation of official CVSS vs internal risk scores, and overall posture scoring.
- **Assessment Modules (`backend/tests/test_scanners.py`)**:
  - Network scanner tested with mocked asyncio TCP connections verifying Informational inventory vs Medium sensitive datastore port detection.
  - Web scanner tested via `httpx.MockTransport` comparing insecure vs hardened header responses and confirming redirect-based SSRF blocking.
  - TLS analyzer tested with dynamically generated X.509 certificates (expired, hostname mismatch, self-signed, >398 day validity, deprecated TLSv1.0).
- **Cloud Security (`backend/tests/test_cloud_scanner.py`)**: Compares `demo/cloud-configs/insecure-aws-env.json` against `secure-aws-env.json`.
- **NVD Vulnerability Intelligence (`backend/tests/test_nvd_service.py`)**: Verifies offline fixture fallback and mocked live NVD ingestion followed by SQLite cache hit verification.
- **Passive Website Analysis (`backend/tests/test_passive_intel.py`)**: Tests strict public-domain validation (rejecting IPs, `localhost`, `.local`, `.internal`), mocked DoH/CT log parsing, SPF/DMARC/CAA observations, and confirms active endpoints still block public domains like `google.com` with `403`.
- **Active Directory Auditing (`backend/tests/test_ad_audit.py`)**: Verifies LDAP target authorization & SSRF scope blocking, `userAccountControl` bitmask decoding, synthetic LDIF inventory & vulnerability detection (password policy, Kerberoasting, AS-REP Roasting, unconstrained delegation, SID filtering), mocked read-only `ldap3` binding without password exposure, and JSON/CSV/PDF report exports.
- **QA & Security Regression (`backend/tests/test_qa_regression.py`)**: Verifies IPv4-mapped IPv6 SSRF rejection (`::ffff:169.254.169.254`), sliding-window rate limiting, CSV formula injection neutralization (`CWE-1236`), malformed cloud Security Group resilience, `422` port validation, `413` upload limits, and `404` edge cases.
- **Network Recon & Passive Subdomain Discovery (`backend/tests/test_recon.py`)**: Verifies Nmap argv command-injection and flag-injection defenses, `defusedxml` XXE rejection, `open`/`closed`/`filtered` XML parsing, `403` scope enforcement on `/api/recon/nmap`, `crt.sh` subdomain deduplication, hierarchical domain tree construction, and live DNS vs. historical CT separation.
- **End-to-End API & Reporting (`backend/tests/test_api_integration.py`)**: Exercises FastAPI TestClient against an isolated SQLite DB, testing HTTP `403` scope enforcement, assessment history & comparison, upload validation (`.txt` / malformed JSON rejection), finding status transitions, and valid `%PDF`, CSV, and JSON exports.

---

## 2. Measured Local Verification Results
All results below were directly executed and observed in this repository:

### Backend Pytest & Coverage
Command:
```bash
backend/.venv/bin/pytest backend/tests -v --cov=backend/app --cov-report=term-missing
```
- **Test Cases**: `50 passed` (`0 failed`, `0 skipped`) in `2.09s`
- **Total Statement Coverage**: **91%** (`2865` statements, `262` missed)
  - `app/api/routes/assessments.py`: 100%
  - `app/api/routes/passive.py`: 100%
  - `app/api/routes/vulnerabilities.py`: 100%
  - `app/models/models.py`: 100%
  - `app/schemas/schemas.py`: 99%
  - `app/reports/pdf_generator.py`: 99%
  - `app/core/config.py`: 99%
  - `app/api/routes/ad.py`: 96%
  - `app/api/routes/cloud.py`: 96%
  - `app/api/routes/findings.py`: 96%
  - `app/risk/engine.py`: 94%
  - `app/scanners/cloud_scanner.py`: 94%
  - `app/scanners/web_scanner.py`: 94%
  - `app/api/routes/dashboard.py`: 94%
  - `app/api/routes/reports.py`: 94%
  - `app/scanners/ad_auditor.py`: 93%
  - `app/services/passive_intel_service.py`: 88%

### Backend Static Linting
Command:
```bash
cd backend && .venv/bin/ruff check app tests
```
- **Result**: `All checks passed!` (`0` errors)

### Frontend TypeScript Build & ESLint
Commands:
```bash
npm run build --prefix frontend
npm run lint --prefix frontend
```
- **TypeScript + Vite Build**: Built cleanly (`tsc -b && vite build`, `0` errors)
- **ESLint**: Passed (`0` errors, `0` warnings)
