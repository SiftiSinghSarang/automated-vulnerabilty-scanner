# Risk Classification & Assessment Methodology

## 1. Core Design Philosophy
Security assessment tools often overwhelm engineers with false positives—for example, marking every open TCP port as a vulnerability or treating a local development self-signed TLS certificate identically to an expired production certificate. VulnScope implements a transparent, evidence-driven risk engine (`backend/app/risk/engine.py`) built on three principles:

1. **Separate Observed Evidence from Inferred Risk**: Every finding records raw technical evidence (e.g., exact HTTP response headers, X.509 certificate fields, open socket address, or AWS JSON policy statement) separately from potential security impact.
2. **Distinguish Official CVSS Scores from Internal Risk Ratings**: When referencing NIST NVD advisories, VulnScope displays the official CVSS v3.x base score (`cvss_score`). For configuration and posture checks without a CVE, `cvss_score` remains `null` and an `internal_risk_score` (`0.0–10.0`) is calculated transparently.
3. **Classify Certainty Explicitly**: Findings are labeled as:
   - **Confirmed Configuration Finding**: Directly observed in HTTP headers, X.509 metadata, or JSON policy documents.
   - **Potential Vulnerability Requiring Verification**: Version/service correlation requiring manual confirmation of patch level.
   - **Informational Observation**: Contextual baseline inventory (e.g., open port summary, TLS 1.3 handshake parameters).

---

## 2. Severity Tiers & Scoring Formula

$$\text{Internal Risk Score} = \min\big(10.0,\; \text{Base Weight} \times \text{Confidence Multiplier}\big)$$

| Severity | Official CVSS v3.x Range | Internal Base Weight | Confidence Multipliers |
| :--- | :--- | :--- | :--- |
| **Critical** | 9.0 – 10.0 | 9.3 | Confirmed: `1.0` |
| **High** | 7.0 – 8.9 | 7.5 | High: `0.95` |
| **Medium** | 4.0 – 6.9 | 5.2 | Medium: `0.80` |
| **Low** | 0.1 – 3.9 | 2.8 | Low: `0.60` |
| **Informational** | 0.0 / N/A | 0.5 | — |

### Overall Assessment Risk Score (`0–100`)
Each open finding contributes weighted points (`Critical=10.0`, `High=7.0`, `Medium=4.0`, `Low=1.5`, `Informational=0.2`), scaled and capped at `100.0` to yield an interpretable posture rating (`Critical`, `High`, `Medium`, `Low`, or `Minimal`).

---

## 3. Contextual Applicability Rules

### When a Missing Security Header is Relevant vs Unnecessary
- **Content-Security-Policy (CSP)** & **X-Frame-Options / `frame-ancestors`**: Essential on `text/html` web applications rendered in browsers to mitigate XSS and clickjacking. For pure JSON REST APIs (`application/json`) never rendered as HTML documents, absence is downgraded to `Low` defense-in-depth rather than inflated as a high risk.
- **Strict-Transport-Security (HSTS)**: Per RFC 6797, browsers **ignore** HSTS headers sent over plaintext `http://`. Therefore, VulnScope flags missing HSTS as `Medium` only on `https://` endpoints, and records an `Informational` note on `http://` endpoints explaining that HTTPS must be enabled first.

### Development Certificates vs Production Risks
- A self-signed X.509 certificate on `localhost` / `127.0.0.1` / `demo-tls` is expected during local laboratory testing (`Low` severity with production guidance), whereas expired certificates, weak key sizes (`<2048-bit RSA`), deprecated TLS 1.0/1.1 protocols, and hostname mismatches are flagged `High`.
