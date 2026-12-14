# Network Reconnaissance & Asset Discovery Module

## 1. Purpose & Non-Duplication Architecture
This upgrade extends VulnScope with two complementary reconnaissance workflows without duplicating existing modules:
- **Authorized Nmap Service Scan** (`backend/app/scanners/nmap_scanner.py`): Extends Module A's lightweight `asyncio` port reachability check by running `nmap -sT -sV` inside the Docker backend container to report **open**, **closed**, and **filtered** port states, exact state reasons (`syn-ack`, `conn-refused`, `no-response`), service names, and software product/version banners.
- **Passive Subdomain Discovery** (`backend/app/services/subdomain_discovery_service.py`): Extends Module G's apex domain OSINT lookup by extracting and deduplicating subdomains from Certificate Transparency (`crt.sh`) and passively verifying current public DNS records (`A`, `AAAA`, `CNAME`) via Google DNS-over-HTTPS (`dns.google`).

---

## 2. Security Controls

### Nmap Command Injection & SSRF Prevention
1. **Authorization & Scope Enforcement**: Every `/api/recon/nmap` request runs through `validate_authorized_target()`, requiring `authorization_confirmed=True` and blocking public internet IPs, non-allowlisted hosts, and cloud metadata endpoints (`169.254.0.0/16`) with `HTTP 403`.
2. **No Shell Execution**: Nmap is invoked via `asyncio.create_subprocess_exec()` (`shell=False`) with a static argument vector and `--` end-of-options delimiter.
3. **IP Pinning & Flag Injection Defense**: The validated target IP is re-parsed via `ipaddress.ip_address()` before being passed as the final argument—preventing DNS rebinding and preventing any string starting with `-` from being interpreted as an Nmap option.
4. **Bounded Execution**: Port lists are validated by Pydantic (`1 <= port <= 65535`, max `25` ports), unprivileged `-sT` connect mode runs under the non-root `vulnscope` Docker user, and `asyncio.wait_for()` terminates scans exceeding `NMAP_TIMEOUT_SECONDS` (`30s`).
5. **Safe XML Parsing**: Nmap XML output (`-oX -`) is parsed via `defusedxml.ElementTree` to block XML External Entity (XXE) injection.

### Passive Subdomain Isolation
- Uses `validate_passive_domain()` to reject IP literals, `localhost`, `.local`, `.internal`, and credentials.
- Sends zero packets to discovered subdomains; queries only `crt.sh` and `dns.google`.
- Separates **`verified_current`** subdomains (active public `A`/`AAAA`/`CNAME` records) from **`historical_or_unresolved`** entries (appeared in historical CT certificates but currently have no active public DNS record).

---

## 3. API Endpoints
- `POST /api/recon/nmap` & `GET /api/recon/nmap/history`
- `POST /api/recon/subdomains` & `GET /api/recon/subdomains/history`
