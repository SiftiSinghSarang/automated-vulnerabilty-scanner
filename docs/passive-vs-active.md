# Passive Reconnaissance vs. Active Vulnerability Assessment

## 1. Overview
A foundational principle in cybersecurity engineering is understanding the boundary between **passive information gathering** (observing public records maintained by third parties) and **active vulnerability assessment** (sending packets directly to a target host or application). VulnScope deliberately isolates these two capabilities into separate modules with independent validators and UI workflows.

---

## 2. Technical & Architectural Comparison

| Dimension | Passive Website Analysis (`/api/passive/*`) | Active Laboratory Assessment (`/api/assessments`) |
| :--- | :--- | :--- |
| **Target Scope** | Public domain names (e.g., `google.com`, `github.com`). Rejects IPs and `.local`/`.internal` hosts. | Loopback (`127.0.0.1`, `localhost`) and explicitly allowlisted private lab hosts only. Public domains blocked (`HTTP 403`). |
| **Network Traffic to Target** | **Zero packets sent to target.** Communicates exclusively with third-party public infrastructure (`dns.google`, `crt.sh`, NIST NVD). | Sends bounded TCP connect probes, HTTP `GET` requests, and TLS `ClientHello` handshakes directly to the authorized lab target. |
| **Data Sources** | Public DNS (`A`, `AAAA`, `MX`, `NS`, `TXT`/SPF, `_dmarc`, `CAA`), Certificate Transparency logs, public CVE feeds. | Live socket/TLS/HTTP responses from the target service itself. |
| **Observational Certainty** | **Indirect / Informational**: Reflects DNS & CA metadata, not live server runtime headers, patch levels, or open ports. | **Direct Observed Evidence**: Directly verifies live HTTP security headers, cookie attributes, open sockets, and active X.509 cert presented on the port. |
| **Finding Classification** | `Passive Observation (Informational)` or `Passive Observation (Not a Confirmed Vulnerability)`. | `Confirmed Configuration Finding` or `Informational Observation`. |
| **Authorization & Legal Posture** | Queries public records published globally by DNS and CT log infrastructure; non-intrusive. | Requires explicit target ownership / written authorization (`authorization_confirmed: true` enforced server-side). |

---

## 3. Why Passive Observations Cannot Be Treated as Confirmed Vulnerabilities
1. **Stale or Broad CT Logs**: Certificate Transparency logs record historical certificates too. Seeing an older CA or subdomain in `crt.sh` does not prove that subdomain is currently live or misconfigured.
2. **No Server Banner or Patch Telemetry**: Public DNS and CT records do not reveal what HTTP server, TLS cipher preference, or software patch version is actively deployed. Contextual CVEs from NVD are shown solely for awareness and **never** attributed as confirmed flaws on the domain.
3. **DNS Policy Context**: Absence of an SPF or DMARC record is a meaningful email-hygiene observation, yet a domain used strictly for static redirects may intentionally publish a null SPF (`v=spf1 -all`) rather than full mail routing.

---

## 4. Security Controls Protecting Both Paths
- **Active Path (`validate_authorized_target`)**: Blocks public internet targets, blocks `169.254.169.254`, checks all DNS-resolved IPs, and validates every HTTP redirect hop.
- **Passive Path (`validate_passive_domain`)**: Rejects raw IP addresses, `localhost`, `.local`, `.internal`, and embedded URL credentials, and sends requests **only** to hardcoded public intelligence endpoints (`PASSIVE_DNS_DOH_URL`, `PASSIVE_CT_URL`)—preventing the passive module from ever being pivoted as an SSRF probe against internal networks.
