# Changelog

All notable releases and engineering milestones for **VulnScope**.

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
