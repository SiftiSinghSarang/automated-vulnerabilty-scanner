# Active Directory Asset Discovery & Security Auditing

## 1. Overview & Lab Architecture

VulnScope's **Active Directory Asset Discovery & Security Auditing** module provides authenticated, read-only directory posture assessment inside an isolated Docker laboratory (`vulnscope.lab`). Rather than exposing real enterprise credentials or attempting active exploitation (such as Kerberoasting ticket extraction or SMB relay), the module performs defensive LDAP inspection using a dedicated least-privilege read-only service principal (`svc-vulnscope-ro`).

### Apple Silicon ARM64 Laboratory Design
Running full Samba AD DC containers on Apple Silicon (`linux/arm64`) inside Docker Desktop VirtioFS frequently fails due to host filesystem `security.NTACL` extended-attribute requirements and systemd init expectations. To guarantee clean, reproducible cross-platform execution (`arm64` & `amd64`), the `ad-lab-dc` service (`demo/ad-lab/`) runs OpenLDAP (`slapd` on unprivileged port `3389`) loaded with a custom Active Directory schema (`ad_schema.ldif`) and synthetic directory tree (`seed.ldif`):

- **Domain**: `dc=vulnscope,dc=lab`
- **Bind Identity (Read-Only)**: `cn=svc-vulnscope-ro,ou=ServiceAccounts,dc=vulnscope,dc=lab`
- **Least-Privilege ACL (`entrypoint.sh`)**:
  - `to attrs=userPassword by self write by anonymous auth by * none` (password hashes are strictly unreadable even to the audit account)
  - `to dn.subtree="dc=vulnscope,dc=lab" by dn.exact="cn=svc-vulnscope-ro,ou=ServiceAccounts,dc=vulnscope,dc=lab" read by * none`

---

## 2. AD Audit Architecture & Trust Boundary

```mermaid
flowchart LR
    UI["Active Directory Audit UI (:5173)"] -->|"POST /api/ad/audit"| API["FastAPI AD Router"]
    API -->|"1. Enforce auth + private/lab IP"| Guard["validate_authorized_ldap_target()"]
    Guard -->|"Public / Unconfirmed -> 403"| Blocked["HTTP 403 Blocked"]
    Guard -->|"2. Read-only ldap3 Connection"| Auditor["ad_auditor.py (read_only=True)"]
    Auditor <-->|"3. Authenticated LDAP :3389 (no userPassword)"| LabDC["ad-lab-dc Container (OpenLDAP / vulnscope.lab)"]
    Auditor -->|"4. UAC / Policy / Trust Rules"| Risk["Risk Engine (Module F)"]
    Risk --> DB[("SQLite ad_audit_runs + security_findings")]
    API -->|"PDF / CSV / JSON"| Export["Ad Audit Exporter (CWE-1236 Safe)"]
```

---

## 3. Security Auditing Checks Implemented

1. **Domain Controller Inventory (`DOMAIN_CONTROLLER` / FSMO Roles)**:
   - Discovers `DC01-LAB` and `DC02-LAB`, OS versions, DNS hostnames, and FSMO role assignments (`PDC Emulator`, `RID Master`, `Infrastructure Master`, `Schema Master`, `Domain Naming Master`).
2. **User, Computer & Security Group Asset Discovery**:
   - Decodes `userAccountControl` (`UAC`) bitmasks (`ENABLED`, `DISABLED`, `PASSWD_NOTREQD`, `DOMAIN_CONTROLLER`, `DONT_EXPIRE_PASSWORD`, `TRUSTED_FOR_DELEGATION`, `DONT_REQ_PREAUTH`).
   - Classifies Tier-0 privileged groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Backup Operators`) and service accounts (`servicePrincipalName` or `OU=ServiceAccounts`).
3. **Organizational Unit (OU) Hierarchy & GPO Inventory**:
   - Reconstructs nested OU hierarchies (including `OU=Engineering` and `OU=Finance` under `OU=CorpUsers`) with per-OU asset counts, plus Group Policy Object (`gPCFileSysPath`, `version`, `flags`) inventory.
4. **Password Policy Auditing**:
   - Evaluates `minPwdLength` (`>= 14` recommended), `lockoutThreshold` (`0` flagged High), `pwdHistoryLength` (`< 24` flagged Low), and `maxPwdAgeDays`.
5. **Privilege Escalation & Kerberos Exposure Detection**:
   - **Critical**: Over-privileged service accounts inside `Domain Admins`, and non-DC hosts configured with Unconstrained Kerberos Delegation (`TRUSTED_FOR_DELEGATION`).
   - **High**: AS-REP Roasting exposure (`DONT_REQ_PREAUTH`), `PASSWD_NOTREQD` on enabled accounts, dormant privileged accounts, and Domain Trusts with **SID Filtering Disabled**.
   - **Medium / Low**: Kerberoastable service principal names (`servicePrincipalName` on interactive accounts), non-expiring privileged passwords, and standard inactive accounts (`>= 90` days without logon).

---

## 4. Synthetic Dataset Boundaries
All users, hostnames, organizational units, trusts (`partner-dev.lab`, `subsidiary.vulnscope.lab`), and credentials inside `demo/ad-lab/seed.ldif` are **100% fictional**. No real employee PII or production directory credentials exist anywhere in the repository.
