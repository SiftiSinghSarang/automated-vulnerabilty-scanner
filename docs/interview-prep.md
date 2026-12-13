# VulnScope Technical Interview Preparation Guide

Prepared for Master's in Cybersecurity admissions interviews (University of Waterloo, Simon Fraser University) and Cloud Security Engineer technical interviews.

---

## Part 1: 32 Technical Interview Questions & Answers

### TCP/IP & Network Assessment (Module A)
**Q1. What happens at the TCP layer during VulnScope's port availability check (`asyncio.open_connection`), and how does it differ from a SYN scan?**
A: `open_connection` performs a full OS-managed three-way TCP handshake (`SYN` -> `SYN-ACK` -> `ACK`) followed by an immediate `FIN` close. Unlike a raw-socket half-open `SYN` scan (which requires root privileges/BPF and avoids completing the handshake), a TCP connect check uses unprivileged standard sockets, leaves clear audit trails, and aligns with defensive authorized testing.

**Q2. Why does VulnScope NOT classify an open TCP port automatically as a vulnerability?**
A: An open port simply indicates a listening network service—port 443 on a web server is expected and required. Labeling open ports as vulnerabilities creates massive false positives. VulnScope logs open ports as `Informational` asset inventory and only elevates severity (e.g., `Medium`) when sensitive internal datastores like PostgreSQL (`5432`), MySQL (`3306`), or Redis (`6379`) are directly reachable.

**Q3. Why are connection timeouts and pacing delays important in network assessment tools?**
A: Without strict timeouts (`2.0s`), filtered ports that drop packets silently (`DROP` vs `REJECT`) hang sockets indefinitely, causing resource exhaustion. Conservative pacing avoids saturating local buffers or triggering false-positive DoS behavior.

---

### HTTP, HTTPS & Web Configuration (Module B)
**Q4. Explain Content-Security-Policy (CSP) and what attack class it primarily mitigates.**
A: CSP is an HTTP response header instructing the browser which origins are permitted to execute scripts, load styles, or embed frames. It provides defense-in-depth against Cross-Site Scripting (XSS) by blocking inline `<script>` execution and unauthorized external script loads, and mitigates clickjacking via `frame-ancestors`.

**Q5. Why does VulnScope treat a missing HSTS header differently on `http://` vs `https://` endpoints?**
A: According to RFC 6797, browsers ignore `Strict-Transport-Security` headers sent over insecure `http://` connections because an active network attacker could strip or forge headers over plaintext HTTP. Flagging "missing HSTS" as a bug on an HTTP endpoint is inaccurate; HTTPS must be enabled first.

**Q6. When is a missing CSP or `X-Frame-Options` header less critical?**
A: When an endpoint returns pure `application/json` data for an API client rather than `text/html` rendered by a browser. Browser-rendered HTML pages rely heavily on CSP and framing protections, whereas JSON APIs primarily need `X-Content-Type-Options: nosniff` (to prevent MIME sniffing into HTML) and proper CORS/auth controls.

**Q7. Explain the three security attributes of `Set-Cookie`: `HttpOnly`, `Secure`, and `SameSite`.**
A: `HttpOnly` prevents client-side JavaScript (`document.cookie`) from reading the cookie, protecting session tokens if XSS occurs. `Secure` instructs the browser to transmit the cookie only over encrypted HTTPS connections. `SameSite` (`Strict` or `Lax`) restricts sending cookies on cross-origin requests, mitigating Cross-Site Request Forgery (CSRF).

**Q8. What is MIME-type sniffing and how does `X-Content-Type-Options: nosniff` prevent it?**
A: Some browsers historically inspected file bytes to "guess" content types regardless of `Content-Type`. If a user uploaded a text file containing HTML/JS, a browser could execute it as active script. Setting `nosniff` forces strict adherence to the declared `Content-Type`.

---

### TLS & Digital Certificates (Module C)
**Q9. Walk through what happens during a TLS handshake and how a client verifies server identity.**
A: The client sends `ClientHello` (supported TLS versions, cipher suites, SNI hostname). The server responds with `ServerHello`, its X.509 certificate chain, and cryptographic proof of possessing the matching private key (`CertificateVerify`). The client verifies: (1) chain of trust up to a trusted root CA, (2) validity window (`notBefore <= now <= notAfter`), (3) certificate revocation status, and (4) hostname match against Subject Alternative Names (SANs) per RFC 6125.

**Q10. Why does VulnScope separate `Self-Signed TLS Certificate` in `localhost` from an `Expired` or `Hostname Mismatch` certificate?**
A: Self-signed certificates are standard in isolated local development labs to test HTTPS mechanics without public DNS. However, expired certificates (`notAfter < now`), weak RSA keys (`<2048` bits), deprecated TLS 1.0/1.1 protocols (RFC 8996), and SAN hostname mismatches indicate broken cryptographic hygiene even in staging/lab setups.

**Q11. Why did CA/Browser Forum guidelines shorten maximum TLS certificate lifetimes to 398 days?**
A: Shorter lifetimes limit the blast radius of undetected private key compromise, accelerate deprecation of weak algorithms, and force organizations to adopt automated certificate lifecycle management (e.g., ACME).

---

### OWASP, CVE, CVSS & Vulnerability Management (Modules D & F)
**Q12. What is the difference between a CWE, a CVE, and a CVSS score?**
A: **CWE** (Common Weakness Enumeration) describes a *class* of software flaw (e.g., CWE-918 SSRF). **CVE** (Common Vulnerabilities and Exposures) identifies a *specific, publicly disclosed instance* in a product (e.g., `CVE-2024-3094`). **CVSS** (Common Vulnerability Scoring System) provides a standardized `0.0–10.0` numerical measure of technical severity based on exploitability and impact metrics.

**Q13. Why should a scanner NOT claim a host is vulnerable to a CVE based solely on an open port or generic server banner?**
A: Port 443 does not identify what software is running, and Linux distributions (Ubuntu, Debian, RHEL) backport security patches into older version strings (e.g., `OpenSSH 8.9p1` may already be patched). Assuming a CVE without confirming exact build/patch state leads to high false-positive rates. VulnScope explicitly labels such cases as requiring verification.

**Q14. Why does VulnScope distinguish `official CVSS score` from `internal_risk_score`?**
A: Official CVSS scores only exist for registered CVEs from NVD, not for application misconfigurations like missing CSP headers or overly broad IAM policies. Keeping `cvss_score` nullable and computing a transparent `internal_risk_score` ensures analysts never mistake internal heuristics for NIST-published CVSS scores.

**Q15. How does VulnScope handle NIST NVD API rate limits and availability?**
A: Without an API key, NIST NVD limits requests to 5 per 30 seconds. VulnScope enforces an async rate lock spacing requests (`>= 6.2s`), caches results in SQLite (`VulnerabilityIntel` table) with a configurable 24-hour TTL, and falls back transparently to bundled demonstration fixtures (`source="demo_fixture"`) if offline.

---

### Cloud Security, IAM, Least Privilege & Encryption (Module E)
**Q16. Explain the Principle of Least Privilege in AWS IAM with a concrete example from VulnScope.**
A: Least privilege means granting an identity only the exact permissions required for its task. In `insecure-aws-env.json`, `LegacyDeveloperAdminPolicy` grants `"Action": "*", "Resource": "*"`. In `secure-aws-env.json`, the policy narrows actions to `["s3:GetObject", "s3:ListBucket"]`, scopes `Resource` to one bucket ARN, and enforces `"aws:SecureTransport": "true"` via `Condition`.

**Q17. Why are all four S3 Block Public Access settings important even when a bucket ACL is set to `private`?**
A: A bucket can still become publicly readable via a permissive Bucket Policy attached later. Enabling all four Block Public Access flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) acts as an account/bucket-level guardrail overriding accidental public grants.

**Q18. What is the difference between encryption in transit and encryption at rest in cloud environments?**
A: Encryption in transit (TLS/`aws:SecureTransport`) protects data moving over networks from eavesdropping or tampering. Encryption at rest (SSE-S3, SSE-KMS, EBS/RDS encryption) protects stored blocks and snapshots against physical media exposure or unauthorized snapshot sharing, while KMS policies enforce key-level access control.

**Q19. Why is `0.0.0.0/0` on port 22 (SSH) or port 5432 (PostgreSQL) flagged High/Critical in Security Groups?**
A: Exposing administrative or database ports to the entire internet invites automated credential stuffing, brute-force attacks, and immediate exploitation of zero-day service bugs. Administrative access should use bastion hosts, VPN CIDRs, or AWS Systems Manager Session Manager.

**Q20. Why do CloudTrail log file integrity validation and multi-region trails matter?**
A: Attackers often target non-default regions to spin up unauthorized infrastructure unnoticed; multi-region trails capture global API activity. Log file integrity validation uses SHA-256 hash chains and digital signatures so analysts can detect if logs were tampered with after an intrusion.

---

### Secure Software Development, SSRF, Database Security & APIs
**Q21. What is Server-Side Request Forgery (SSRF), and why is a vulnerability scanner an especially sensitive SSRF target?**
A: SSRF occurs when a server fetches a URL or connects to a host supplied by an untrusted user, allowing an attacker to probe internal localhost services, private VPCs, or cloud instance metadata (`169.254.169.254`). Because a scanner intentionally connects to user-supplied targets, VulnScope enforces strict authorization checks, IP allowlists, DNS validation, and redirect-hop validation.

**Q22. How could an attacker bypass a naive hostname check using HTTP redirects or DNS rebinding?**
A: Naive validators only check the initial URL (`http://localhost:8081`). If the target responds with `302 Found -> Location: http://169.254.169.254/latest/meta-data/`, an HTTP client with `follow_redirects=True` will silently pivot to the metadata endpoint. Similarly, DNS rebinding returns `127.0.0.1` on the first lookup and a private/public IP on the second. VulnScope disables auto-redirects, validates every hop, and verifies every resolved IP from `getaddrinfo`.

**Q23. How does VulnScope protect against SQL Injection (SQLi)?**
A: VulnScope never concatenates user input into raw SQL strings. Every database read and write uses SQLAlchemy 2.0 ORM parameterized queries (bound parameters), alongside Pydantic v2 schema validation (`max_length`, enum constraints).

**Q24. How are uploaded JSON files validated safely in Module E?**
A: `validate_json_upload()` enforces a `.json` filename suffix, validates allowed MIME types, reads at most `MAX_UPLOAD_SIZE_BYTES + 1` (`1 MB` limit) to prevent memory exhaustion, strips directory paths from filenames, and checks strict UTF-8 JSON object parsing before evaluation.

**Q25. Why should REST APIs return sanitized error responses instead of raw Python tracebacks?**
A: Stack traces expose internal file paths, library versions, SQL structures, and local environment details that help attackers craft targeted attacks. VulnScope logs full exceptions internally while returning generic `500` JSON messages externally.

**Q26. Explain why `PRAGMA foreign_keys=ON` is explicitly enabled for SQLite in VulnScope.**
A: Unlike PostgreSQL, SQLite disables foreign key constraint enforcement by default for legacy compatibility. Enabling `PRAGMA foreign_keys=ON` on every connection guarantees referential integrity and `ON DELETE CASCADE` behavior across `assets`, `assessments`, and `security_findings`.

---

### Docker, CI/CD & Threat Modeling
**Q27. Why does VulnScope bind Docker Compose ports to `127.0.0.1:...` and run the backend container as a non-root user?**
A: Binding to `127.0.0.1` prevents exposing a local laboratory assessment tool (and intentionally insecure demo apps!) to external devices on coffee-shop or campus Wi-Fi networks. Running uvicorn as non-root user `vulnscope` follows container least privilege, limiting impact if the app process is compromised.

**Q28. How does Docker Compose's `depends_on` with `condition: service_healthy` improve reliability?**
A: Starting containers in parallel doesn't guarantee the backend API is ready to serve requests when Nginx starts. Using a Python healthcheck on `/health` ensures `frontend` only starts after `backend` initializes SQLite and passes health verification.

**Q29. How does `.github/workflows/ci.yml` demonstrate DevSecOps principles?**
A: Rather than only running unit tests, the CI pipeline integrates automated security checks directly into pull requests: static linting (`ruff`, `eslint`), dependency vulnerability scanning (`pip-audit`, `npm audit`), test coverage enforcement, and minimal `permissions: contents: read` following least privilege for GitHub tokens.

**Q30. What is STRIDE threat modeling, and what was the highest-risk threat in VulnScope's threat model?**
A: STRIDE categorizes threats into **S**poofing, **T**ampering, **R**epudiation, **I**nformation Disclosure, **D**enial of Service, and **E**levation of Privilege. In VulnScope, the highest-risk threat is Tampering/SSRF via malicious target URLs, redirects, or DNS records attempting to scan public internet hosts or `169.254.169.254` metadata endpoints.

**Q31. What are the known limitations of VulnScope, and how would you extend it for production enterprise use?**
A: VulnScope currently uses single-node SQLite, in-memory rate limiting, and static synthetic JSON for AWS checks. In production, you would migrate to PostgreSQL, Redis-backed distributed rate limiting and Celery/RQ async scan workers, RBAC + OIDC authentication, and read-only AWS IAM AssumeRole integration via `boto3` + AWS Config / Security Hub.

**Q32. Why did you separate `observed evidence` from `inferred risk` in PDF reports?**
A: Executive and engineering stakeholders need verifiable proof (exact headers, cert dates, JSON policies) before changing production systems, while understanding *why* the finding matters (potential impact). Mixing raw facts with speculative impact undermines audit credibility.

---

## Part 2: Practical Hands-On Extension Exercises

Complete these exercises independently to deepen your mastery of the codebase:

1. **Exercise 1 (Web Security)**: Add a check in `backend/app/scanners/web_scanner.py` that inspects `Cache-Control` headers on endpoints setting cookies, flagging missing `no-store` when sensitive session cookies are issued. Write a corresponding Pytest assertion in `backend/tests/test_scanners.py`.
2. **Exercise 2 (Cloud Security)**: Extend `backend/app/scanners/cloud_scanner.py` to audit `kms_keys` for `"rotation_enabled": false` (CIS AWS 3.8). Update `demo/cloud-configs/insecure-aws-env.json` and `secure-aws-env.json`, and verify the new check in `test_cloud_scanner.py`.
3. **Exercise 3 (TLS Security)**: Add a check in `backend/app/scanners/tls_scanner.py` that inspects `cert.signature_algorithm_oid` and flags weak SHA-1 certificate signatures (`High` severity). Generate a SHA-1 test cert in `test_scanners.py` to test detection.
4. **Exercise 4 (Risk & Dashboard)**: Add a "Posture Grade" badge (`A`–`F`) in `backend/app/risk/engine.py` and surface it on `OverviewPage.tsx`.
