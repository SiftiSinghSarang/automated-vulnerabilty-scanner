# VulnScope Threat Model (STRIDE Analysis)

## 1. Purpose
A security assessment platform itself processes untrusted user inputs (target URLs, uploaded configuration files, search queries) and initiates network connections. If poorly designed, a scanner can be abused as an attack proxy or Server-Side Request Forgery (SSRF) pivot. This document analyzes threats against **VulnScope** using the **STRIDE** methodology and documents the implemented technical mitigations.

---

## 2. Assets & Trust Boundaries
- **Critical Assets**:
  - Host network / internal interfaces on the machine running VulnScope
  - Local SQLite database (`vulnscope.db`) containing assessment history and cached intelligence
  - Generated PDF/CSV/JSON report files on disk
  - Optional NIST NVD API key (if configured in `.env`)
- **Primary Trust Boundaries**:
  1. Browser / API caller -> FastAPI backend
  2. Backend scanner modules -> Local network / lab targets
  3. Backend file upload parser -> Uploaded JSON files
  4. Backend report downloader -> Local filesystem

---

## 3. STRIDE Threat Matrix & Mitigations

| Category | Threat Scenario | Risk | Implemented Mitigation in VulnScope |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Attacker bypasses frontend authorization checkbox and submits raw API requests to scan unauthorized hosts. | High | Authorization confirmation (`authorization_confirmed: true`) and target scope validation are enforced server-side in `validate_authorized_target()` (`backend/app/core/security.py`), returning `HTTP 403` regardless of frontend state. |
| **Tampering** | Malicious `Host` or `Location` redirect header tricks the web scanner into pivoting from `localhost` to cloud metadata (`169.254.169.254`) or public targets (Redirect SSRF). | Critical | `run_web_assessment()` disables automatic redirects (`follow_redirects=False`) and re-runs `validate_authorized_target()` on every `Location` hop before issuing the next request. |
| **Tampering** | DNS rebinding or dual-record DNS returns `127.0.0.1` followed by a public IP or metadata IP. | High | `resolve_and_validate_host()` resolves all `getaddrinfo` records and rejects the target if *any* resolved IP falls outside loopback/explicitly permitted private lab CIDRs. `169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8`, and multicast ranges are unconditionally blocked. |
| **Tampering** | Path traversal in report download endpoint (`GET /api/reports/{uid}/download`) attempts to read arbitrary host files. | High | Report IDs map to database records, and `download_report()` verifies `settings.reports_path.resolve() in target_path.resolve().parents` before serving `FileResponse`. |
| **Tampering** | SQL Injection via search bars (`search`, `q`, filters) or target strings. | High | All database operations use SQLAlchemy 2.0 parameterized ORM queries (`filter`, `.ilike()`) with Pydantic schema validation and length bounds (`max_length=120`). |
| **Tampering / SSRF** | Unauthorized LDAP bind attempts or directory modification against arbitrary external hosts. | Critical | `validate_authorized_ldap_target()` restricts LDAP connections to explicitly confirmed lab hosts (`ad-lab-dc` / loopback); `query_ldap_entries()` connects with `ldap3` `read_only=True` using a `slapd` least-privilege ACL (`svc-vulnscope-ro`) that blocks write operations and denies read access to `userPassword`. |
| **Repudiation** | Assessments run without audit records of who/when/what was assessed. | Medium | Every assessment writes immutable `started_at`, `completed_at`, `duration_ms`, `target`, `authorization_confirmed`, and structured JSON logs via `StructuredFormatter`. |
| **Information Disclosure** | Verbose stack traces or hardcoded credentials leak in API error responses or source code. | Medium | Global exception handler in `main.py` returns sanitized `500` JSON errors while logging full tracebacks server-side; secrets are externalized to `.env` (`.gitignore` excluded). |
| **Information Disclosure** | Server banner or XML/HTML injection inside generated PDF reports (`<script>`, malformed tags in target headers). | Medium | `pdf_generator.py` escapes all dynamic strings with `xml.sax.saxutils.escape()` before passing text to ReportLab `Paragraph` elements. |
| **Denial of Service** | Rapid repeated assessment triggers or oversized JSON uploads exhaust CPU, memory, or disk. | Medium | Sliding-window per-client rate limiter (`enforce_rate_limit`), strict socket/HTTP timeouts (`2.0s` / `5.0s`), bounded port lists (max 25 ports), and `1 MB` upload size limit (`validate_json_upload`). |
| **Elevation of Privilege** | Container runs as `root` or exposes services on all host network interfaces unnecessarily. | Medium | Backend Docker container runs as non-root user `vulnscope`; `docker-compose.yml` binds ports to `127.0.0.1` only. |
| **Tampering** | Command injection or Nmap flag injection via crafted target strings or port parameters in `/api/recon/nmap`. | Critical | Uses `asyncio.create_subprocess_exec` (`shell=False`), passes strictly validated IP via `ipaddress` after `--` end-of-options, enforces Pydantic integer port bounds, and parses XML with `defusedxml`. |

---

## 4. Misuse Prevention Summary
VulnScope prevents misuse of its assessment engine through **defense-in-depth scope confinement**:
1. **No Exploitation**: Zero exploit payloads, brute-force modules, or credential attacks exist in the codebase.
2. **Default-Deny Public Internet**: Publicly routable IPv4/IPv6 addresses and non-allowlisted hostnames are rejected at the validation layer.
3. **Explicit Target Binding**: Services bind to `127.0.0.1` by default in local development and Docker Compose port mappings.
