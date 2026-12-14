# VulnScope REST API Documentation

Base URL (local development): `http://127.0.0.1:8000`
Interactive OpenAPI / Swagger UI: `http://127.0.0.1:8000/docs`

---

## 1. System Health
### `GET /health`
Returns service health, database connectivity, and active laboratory scope policy.

```json
{
  "status": "healthy",
  "service": "VulnScope",
  "version": "1.0.0",
  "environment": "development",
  "database": "connected",
  "scope_policy": {
    "private_lab_networks_allowed": true,
    "allowed_lab_hosts": ["localhost", "127.0.0.1", "insecure-app", "secure-app", "demo-tls"],
    "default_ports_count": 14
  }
}
```

---

## 2. Dashboard
### `GET /api/dashboard/overview`
Returns aggregated metrics for Page 1: `total_assets`, `total_assessments`, `total_findings`, severity counts (`critical_findings`, `high_findings`, `medium_findings`, `low_findings`, `informational_findings`), `overall_risk_score`, `overall_risk_rating`, `severity_distribution`, `historical_trend`, `recent_assessments`, and `top_issues`.

---

## 3. Assessments
### `POST /api/assessments`
Executes an authorized assessment against a localhost or private laboratory target. Enforces rate limiting and backend SSRF/authorization validation (`403 Forbidden` if `authorization_confirmed` is false or target resolves outside permitted lab scope).

**Request Body:**
```json
{
  "target": "http://127.0.0.1:8081",
  "assessment_types": ["network", "web"],
  "authorization_confirmed": true,
  "asset_name": "Demo Insecure App"
}
```

### `GET /api/assessments?limit=50`
Lists historical assessments ordered newest first.

### `GET /api/assessments/{assessment_id}`
Retrieves full details, summary metadata, and child findings for one assessment.

### `GET /api/assessments/compare?baseline_id=1&current_id=2`
Compares two assessments and returns `severity_delta`, `new_findings`, `resolved_findings`, and `persisting_findings`.

### `GET /api/assessments/assets/list`
Lists all recorded laboratory and synthetic cloud assets.

---

## 4. Security Findings
### `GET /api/findings`
Supports query filters: `severity`, `module`, `asset_id`, `status`, `search`, `date_from`, `date_to`, `limit`.

### `GET /api/findings/{finding_id}`
Returns full finding details including `evidence`, `impact`, `remediation`, `references`, `cvss_score`, and `internal_risk_score`.

### `PATCH /api/findings/{finding_id}/status`
Updates finding lifecycle status (`Open`, `Acknowledged`, `Resolved`, `False Positive`).

---

## 5. Vulnerability Intelligence (NIST NVD)
### `GET /api/vulnerabilities/search?q=CVE-2024-3094&force_refresh=false`
Searches local SQLite cache, live NIST NVD API v2.0 (with conservative throttling), or bundled demonstration fixtures (`demo/fixtures/nvd_sample.json`), returning explicit `source` provenance (`nvd_live`, `local_cache`, or `demo_fixture`).

### `GET /api/vulnerabilities/match?product=OpenSSL&version=3.0.2`
Normalizes software product + version strings and returns potential CVE advisory matches tagged with explicit confidence tiers (`Medium` / `Low`), `Potential Vulnerability — Verify Patch Level` status, and distribution backport disclaimers.

---

## 6. Cloud Security
### `POST /api/cloud/assess`
Multipart form upload (`file`: `.json`, max 1 MB). Evaluates synthetic AWS JSON configurations (`s3_buckets`, `iam_policies`, `security_groups`, `cloudtrail`, `monitoring`, `storage_defaults`).

### `GET /api/cloud/assessments`
Lists previous synthetic AWS configuration assessments.

### `GET /api/cloud/samples` and `GET /api/cloud/samples/{filename}`
Lists and downloads bundled `insecure-aws-env.json` and `secure-aws-env.json` templates.

---

## 7. Reports & Exports
### `POST /api/reports/generate?format=pdf|csv|json`
Body: `{"assessment_id": 1, "title": "Optional Custom Title"}` (omit `assessment_id` for a consolidated report).

### `GET /api/reports`
Lists generated report artifacts.

### `GET /api/reports/{report_uid}/download`
Downloads the generated PDF, CSV, or JSON file after path-traversal verification.

---

## 8. Passive Website Analysis (Public OSINT)
### `POST /api/passive/analyze`
Accepts `{"domain": "google.com"}`. Rejects IP addresses, `localhost`, and `.local`/`.internal` hostnames. Queries public DNS-over-HTTPS, Certificate Transparency (`crt.sh`), and contextual NVD feeds without contacting the target domain directly.

### `GET /api/passive/history?limit=20`
Lists persisted passive domain analyses ordered newest first.

---

## 9. Active Directory Asset Discovery & Security Auditing
### `POST /api/ad/audit`
Executes an authenticated read-only LDAPv3 (`read_only=True`) discovery and security audit against an authorized laboratory directory (`ad-lab-dc:3389` or loopback), enforcing `authorization_confirmed: true` and `validate_authorized_ldap_target()`.

### `GET /api/ad/audits` and `GET /api/ad/audits/{audit_id}`
Lists historical AD audit runs or retrieves detailed inventory (Domain Controllers, Users, Computers, Groups, OU Tree, GPOs, Trusts, Password Policy) and classified findings.

### `GET /api/ad/audits/{audit_id}/export?format=json|csv|pdf`
Exports full AD inventory and security findings in JSON, formula-safe CSV (`CWE-1236`), or multi-page ReportLab PDF format.

---

## 10. Network Reconnaissance & Asset Discovery
### `POST /api/recon/nmap`
Runs an authorized, injection-safe Nmap (`-sT -sV`) service and version scan on an approved localhost or private lab target (`authorization_confirmed: true` required; public targets blocked with `403`).

### `GET /api/recon/nmap/history?limit=20`
Lists past Nmap reconnaissance runs.

### `POST /api/recon/subdomains`
Discovers and deduplicates public subdomains from `crt.sh`, verifies live `A`/`AAAA`/`CNAME` records via Google DoH, and returns a hierarchical `domain_tree` distinguishing `verified_current` from `historical_or_unresolved` entries.

### `GET /api/recon/subdomains/history?limit=20`
Lists recent passive subdomain discovery runs.
