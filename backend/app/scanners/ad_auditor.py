"""Authenticated Read-Only Active Directory Asset Discovery & Security Auditor.

Security Controls:
- Restricts LDAP connections strictly to authorized laboratory hosts via validate_authorized_ldap_target().
- Connects using a least-privilege read-only bind account (ldap3 Connection read_only=True).
- Enforces bounded LDAP search sizes/timeouts and never modifies directory entries or returns passwords.
"""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ldap3 import ALL_ATTRIBUTES, SUBTREE, Connection, Server
from ldap3.core.exceptions import LDAPException

from app.core.config import get_settings
from app.core.logging import get_logger
from app.risk.engine import RawFinding

logger = get_logger(__name__)

# Active Directory userAccountControl bitmask flags
UAC_DISABLED = 0x0002
UAC_PASSWD_NOTREQD = 0x0020
UAC_SERVER_TRUST_ACCOUNT = 0x2000
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_DONT_REQ_PREAUTH = 0x400000

PRIVILEGED_GROUPS = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "backup operators",
    "account operators",
}


class AdConnectionError(RuntimeError):
    """Raised when the authorized LDAP directory cannot be reached or bound."""


def decode_uac_flags(uac: int) -> List[str]:
    """Decode Windows Active Directory userAccountControl bitmask into readable flags."""
    flags: List[str] = []
    flags.append("DISABLED" if (uac & UAC_DISABLED) else "ENABLED")
    if uac & UAC_PASSWD_NOTREQD:
        flags.append("PASSWD_NOTREQD")
    if uac & UAC_SERVER_TRUST_ACCOUNT:
        flags.append("DOMAIN_CONTROLLER")
    if uac & UAC_DONT_EXPIRE_PASSWORD:
        flags.append("DONT_EXPIRE_PASSWORD")
    if uac & UAC_TRUSTED_FOR_DELEGATION:
        flags.append("TRUSTED_FOR_DELEGATION")
    if uac & UAC_DONT_REQ_PREAUTH:
        flags.append("DONT_REQ_PREAUTH")
    return flags


def _days_since_iso(iso_ts: Optional[str], now: datetime) -> Optional[int]:
    if not iso_ts:
        return None
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (now - dt).days)
    except ValueError:
        return None


def _resolve_seed_ldif_path() -> Optional[Path]:
    candidates = [
        Path(__file__).resolve().parents[3] / "demo" / "ad-lab" / "seed.ldif",
        Path("/app/demo/ad-lab/seed.ldif"),
        Path("demo/ad-lab/seed.ldif"),
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def load_ldif_entries(ldif_path: Optional[Path] = None) -> List[Tuple[str, Dict[str, List[str]]]]:
    """Parse synthetic seed.ldif into (dn, attributes_dict) tuples for offline testing."""
    path = ldif_path or _resolve_seed_ldif_path()
    if not path or not path.exists():
        raise AdConnectionError("Synthetic AD LDIF fixture not found on disk.")

    entries: List[Tuple[str, Dict[str, List[str]]]] = []
    current_dn: Optional[str] = None
    current_attrs: Dict[str, List[str]] = {}

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            if current_dn:
                entries.append((current_dn, current_attrs))
                current_dn = None
                current_attrs = {}
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if key.lower() == "dn":
            if current_dn:
                entries.append((current_dn, current_attrs))
            current_dn = val
            current_attrs = {}
        elif key.lower() != "userpassword":  # Never retain password attributes in memory
            current_attrs.setdefault(key, []).append(val)

    if current_dn:
        entries.append((current_dn, current_attrs))
    return entries


def query_ldap_entries(
    resolved_ip: str,
    port: int,
    base_dn: str,
    bind_dn: str,
    bind_password: str,
) -> List[Tuple[str, Dict[str, List[str]]]]:
    """Execute bounded, authenticated, read-only LDAP queries against the lab directory."""
    if not bind_dn or not bind_password:
        raise AdConnectionError(
            "AD_LAB_BIND_DN and AD_LAB_BIND_PASSWORD must be configured for live LDAP queries."
        )

    server = Server(resolved_ip, port=port, connect_timeout=5)
    try:
        conn = Connection(
            server,
            user=bind_dn,
            password=bind_password,
            read_only=True,
            receive_timeout=8,
            auto_bind=True,
        )
    except LDAPException as exc:
        raise AdConnectionError(f"Failed authenticated read-only LDAP bind to {resolved_ip}:{port}: {exc}") from exc

    try:
        conn.search(
            search_base=base_dn,
            search_filter="(objectClass=*)",
            search_scope=SUBTREE,
            attributes=ALL_ATTRIBUTES,
            size_limit=500,
            time_limit=10,
        )
        entries: List[Tuple[str, Dict[str, List[str]]]] = []
        for entry in conn.entries:
            dn = str(entry.entry_dn)
            attrs: Dict[str, List[str]] = {}
            raw_dict = entry.entry_attributes_as_dict
            for k, v in raw_dict.items():
                if k.lower() == "userpassword":
                    continue
                if isinstance(v, list):
                    attrs[k] = [str(item) for item in v]
                elif v is not None:
                    attrs[k] = [str(v)]
            entries.append((dn, attrs))
        return entries
    except LDAPException as exc:
        raise AdConnectionError(f"LDAP directory query failed: {exc}") from exc
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def _first(attrs: Dict[str, List[str]], key: str, default: str = "") -> str:
    vals = attrs.get(key, [])
    return vals[0] if vals else default


def _int_attr(attrs: Dict[str, List[str]], key: str, default: int = 0) -> int:
    raw = _first(attrs, key, "")
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _build_ou_tree(
    base_dn: str,
    ous: List[Dict[str, Any]],
    users: List[Dict[str, Any]],
    computers: List[Dict[str, Any]],
    groups: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build hierarchical Organizational Unit tree with contained asset counts."""
    root_node: Dict[str, Any] = {
        "name": base_dn,
        "dn": base_dn,
        "description": "Directory Domain Root",
        "user_count": 0,
        "computer_count": 0,
        "group_count": 0,
        "users": [],
        "computers": [],
        "groups": [],
        "children": [],
    }
    nodes_by_dn: Dict[str, Dict[str, Any]] = {base_dn.lower(): root_node}

    # Sort shallowest DNs first so parent OUs exist before nested OUs
    sorted_ous = sorted(ous, key=lambda o: o["dn"].count(","))
    for ou in sorted_ous:
        dn_lower = ou["dn"].lower()
        node = {
            "name": f"OU={ou['name']}",
            "dn": ou["dn"],
            "description": ou.get("description", ""),
            "user_count": 0,
            "computer_count": 0,
            "group_count": 0,
            "users": [],
            "computers": [],
            "groups": [],
            "children": [],
        }
        nodes_by_dn[dn_lower] = node
        parent_dn = ou["dn"].split(",", 1)[1].lower() if "," in ou["dn"] else base_dn.lower()
        parent = nodes_by_dn.get(parent_dn, root_node)
        parent["children"].append(node)

    def _attach_asset(dn: str, label: str, bucket: str, count_key: str) -> None:
        parent_dn = dn.split(",", 1)[1].lower() if "," in dn else base_dn.lower()
        target_node = nodes_by_dn.get(parent_dn, root_node)
        target_node[bucket].append(label)
        target_node[count_key] += 1

    for u in users:
        _attach_asset(u["dn"], u["sam_account_name"], "users", "user_count")
    for c in computers:
        _attach_asset(c["dn"], c["sam_account_name"], "computers", "computer_count")
    for g in groups:
        _attach_asset(g["dn"], g["name"], "groups", "group_count")

    return root_node


def analyze_directory_entries(
    entries: List[Tuple[str, Dict[str, List[str]]]],
    base_dn: str,
    inactive_days_threshold: int = 90,
) -> Dict[str, Any]:
    """Inspect parsed LDAP directory entries and emit inventory + security findings."""
    now = datetime.now(timezone.utc)

    password_policy: Dict[str, Any] = {
        "min_pwd_length": None,
        "pwd_history_length": None,
        "max_pwd_age_days": None,
        "lockout_threshold": None,
    }
    ous: List[Dict[str, Any]] = []
    users: List[Dict[str, Any]] = []
    computers: List[Dict[str, Any]] = []
    domain_controllers: List[Dict[str, Any]] = []
    groups: List[Dict[str, Any]] = []
    gpos: List[Dict[str, Any]] = []
    trusts: List[Dict[str, Any]] = []

    for dn, attrs in entries:
        obj_classes = {c.lower() for c in attrs.get("objectClass", [])}

        if dn.lower() == base_dn.lower() or "vulndomainpolicy" in obj_classes:
            password_policy = {
                "min_pwd_length": _int_attr(attrs, "minPwdLength", 0),
                "pwd_history_length": _int_attr(attrs, "pwdHistoryLength", 0),
                "max_pwd_age_days": _int_attr(attrs, "maxPwdAgeDays", 0),
                "lockout_threshold": _int_attr(attrs, "lockoutThreshold", 0),
            }

        if "organizationalunit" in obj_classes:
            ous.append(
                {
                    "name": _first(attrs, "ou", dn.split(",", 1)[0]),
                    "dn": dn,
                    "description": _first(attrs, "description", ""),
                }
            )
        elif "vulnadgpo" in obj_classes or "grouppolicycontainer" in obj_classes:
            gpos.append(
                {
                    "guid": _first(attrs, "cn"),
                    "display_name": _first(attrs, "displayName", _first(attrs, "cn")),
                    "sysvol_path": _first(attrs, "gPCFileSysPath"),
                    "version": _int_attr(attrs, "gpoVersionNumber", 0),
                    "flags": _int_attr(attrs, "gpoFlags", 0),
                    "description": _first(attrs, "description"),
                    "dn": dn,
                }
            )
        elif "vulnadtrust" in obj_classes or "trusteddomain" in obj_classes:
            trusts.append(
                {
                    "partner": _first(attrs, "trustPartner", _first(attrs, "cn")),
                    "direction": _first(attrs, "trustDirection", "Unknown"),
                    "trust_type": _first(attrs, "trustType", "External"),
                    "attributes": _first(attrs, "trustAttributes", ""),
                    "description": _first(attrs, "description"),
                    "dn": dn,
                }
            )
        elif "groupofnames" in obj_classes or "group" in obj_classes:
            members = attrs.get("member", [])
            name = _first(attrs, "sAMAccountName", _first(attrs, "cn"))
            tier = _first(
                attrs,
                "privilegeTier",
                "Tier 0" if name.lower() in PRIVILEGED_GROUPS else "Standard",
            )
            groups.append(
                {
                    "name": name,
                    "dn": dn,
                    "privilege_tier": tier,
                    "admin_count": _int_attr(attrs, "adminCount", 0),
                    "member_count": len(members),
                    "members": members,
                    "description": _first(attrs, "description"),
                }
            )
        elif "device" in obj_classes or "computer" in obj_classes or "vulnadcomputer" in obj_classes:
            uac = _int_attr(attrs, "userAccountControl", 4096)
            flags = decode_uac_flags(uac)
            is_dc = bool(uac & UAC_SERVER_TRUST_ACCOUNT) or "ou=domain controllers" in dn.lower()
            comp = {
                "sam_account_name": _first(attrs, "sAMAccountName", _first(attrs, "cn")),
                "dns_hostname": _first(attrs, "dNSHostName", _first(attrs, "cn")),
                "operating_system": _first(attrs, "operatingSystem", "Unknown OS"),
                "os_version": _first(attrs, "operatingSystemVersion", ""),
                "is_domain_controller": is_dc,
                "fsmo_roles": attrs.get("fsmoRoles", []),
                "uac_flags": flags,
                "unconstrained_delegation": bool(uac & UAC_TRUSTED_FOR_DELEGATION) and not is_dc,
                "last_logon": _first(attrs, "lastLogonTimestamp", ""),
                "dn": dn,
            }
            computers.append(comp)
            if is_dc:
                domain_controllers.append(comp)
        elif "inetorgperson" in obj_classes or "person" in obj_classes or "vulnaduser" in obj_classes:
            uac = _int_attr(attrs, "userAccountControl", 512)
            flags = decode_uac_flags(uac)
            member_dns = attrs.get("adMemberOf", [])
            group_names = [m.split(",", 1)[0].split("=", 1)[-1] for m in member_dns]
            spns = attrs.get("servicePrincipalName", [])
            last_logon = _first(attrs, "lastLogonTimestamp", "")
            inactive_days = _days_since_iso(last_logon, now)
            enabled = not bool(uac & UAC_DISABLED)
            is_inactive = enabled and (inactive_days is not None and inactive_days >= inactive_days_threshold)
            is_priv = (
                _int_attr(attrs, "adminCount", 0) == 1
                or any(g.lower() in PRIVILEGED_GROUPS for g in group_names)
            )
            is_svc = bool(spns) or "ou=serviceaccounts" in dn.lower()

            users.append(
                {
                    "sam_account_name": _first(attrs, "sAMAccountName", _first(attrs, "uid", _first(attrs, "cn"))),
                    "cn": _first(attrs, "cn"),
                    "title": _first(attrs, "title", ""),
                    "mail": _first(attrs, "mail", ""),
                    "enabled": enabled,
                    "is_privileged": is_priv,
                    "is_service_account": is_svc,
                    "is_inactive": is_inactive,
                    "inactive_days": inactive_days,
                    "admin_count": _int_attr(attrs, "adminCount", 0),
                    "spns": spns,
                    "groups": group_names,
                    "uac_flags": flags,
                    "last_logon": last_logon,
                    "pwd_last_set": _first(attrs, "pwdLastSet", ""),
                    "dn": dn,
                }
            )

    # --- Security Auditing Rules ---
    raw_findings: List[RawFinding] = []

    # 1. Domain Password Policy Checks
    min_len = password_policy.get("min_pwd_length") or 0
    if min_len < 12:
        raw_findings.append(
            RawFinding(
                title=f"Weak Domain Minimum Password Length ({min_len} Characters)",
                category="AD Password Policy",
                module="ad",
                severity="High" if min_len < 8 else "Medium",
                confidence="Confirmed",
                description=f"Domain password policy enforces minPwdLength={min_len}, below modern 12–14 character recommendations.",
                evidence=f"Base DN: {base_dn}; minPwdLength={min_len}",
                impact="Shorter passwords reduce brute-force and password-spraying resistance.",
                remediation="Enforce minimum password length >= 14 characters via Default Domain Policy or Fine-Grained Password Policies.",
                references=["https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/minimum-password-length"],
            )
        )

    lockout = password_policy.get("lockout_threshold") or 0
    if lockout == 0:
        raw_findings.append(
            RawFinding(
                title="Account Lockout Threshold Disabled (lockoutThreshold=0)",
                category="AD Password Policy",
                module="ad",
                severity="High",
                confidence="Confirmed",
                description="Account lockout threshold is set to 0, permitting unlimited online password-guessing attempts.",
                evidence=f"Base DN: {base_dn}; lockoutThreshold=0",
                impact="Enables unthrottled password spraying and brute-force attacks against domain accounts.",
                remediation="Configure Account Lockout Threshold between 5 and 10 invalid attempts with a 15–30 minute observation window.",
                references=["https://www.cisecurity.org/benchmark/microsoft_windows_server"],
            )
        )

    hist_len = password_policy.get("pwd_history_length") or 0
    if hist_len < 24:
        raw_findings.append(
            RawFinding(
                title=f"Insufficient Password History Length ({hist_len})",
                category="AD Password Policy",
                module="ad",
                severity="Low",
                confidence="Confirmed",
                description=f"pwdHistoryLength is {hist_len}, below the CIS benchmark standard of 24 remembered passwords.",
                evidence=f"pwdHistoryLength={hist_len}",
                impact="Users may cycle back to previously compromised passwords.",
                remediation="Set Enforce password history to 24 passwords remembered.",
                references=["https://www.cisecurity.org/benchmark/microsoft_windows_server"],
            )
        )

    # 2. User / Service Account / Privilege Checks
    for u in users:
        sam = u["sam_account_name"]
        flags = set(u["uac_flags"])

        if u["is_service_account"] and u["is_privileged"]:
            raw_findings.append(
                RawFinding(
                    title=f"Over-Privileged Service Account '{sam}' in Tier-0 Admin Group",
                    category="Excessive AD Privileges",
                    module="ad",
                    severity="Critical",
                    confidence="Confirmed",
                    description=f"Service account '{sam}' holds privileged memberships ({u['groups']}) and/or adminCount=1.",
                    evidence=f"DN: {u['dn']}; Groups: {u['groups']}; SPNs: {u['spns']}",
                    impact="Combining service SPNs with Domain Admin membership creates a critical lateral movement and domain-compromise path.",
                    remediation="Remove service accounts from Domain Admins; apply the AD Tiered Administration Model and migrate to gMSA.",
                    references=["https://attack.mitre.org/techniques/T1558/003/"],
                )
            )

        if "DONT_REQ_PREAUTH" in flags and u["enabled"]:
            raw_findings.append(
                RawFinding(
                    title=f"AS-REP Roasting Exposure on '{sam}' (DONT_REQ_PREAUTH)",
                    category="Kerberos Authentication Risk",
                    module="ad",
                    severity="High",
                    confidence="Confirmed",
                    description=f"Account '{sam}' has Kerberos pre-authentication disabled (UAC DONT_REQ_PREAUTH).",
                    evidence=f"sAMAccountName={sam}; UAC flags={u['uac_flags']}",
                    impact="Any unauthenticated attacker on the network can request an encrypted AS-REP ticket for offline cracking.",
                    remediation="Disable 'Do not require Kerberos preauthentication' on the account immediately and rotate its password.",
                    references=["https://attack.mitre.org/techniques/T1558/004/"],
                )
            )

        if u["spns"] and u["enabled"]:
            raw_findings.append(
                RawFinding(
                    title=f"Kerberoastable Service Principal Name (SPN) Account '{sam}'",
                    category="Kerberos Authentication Risk",
                    module="ad",
                    severity="High" if u["is_privileged"] else "Medium",
                    confidence="Confirmed",
                    description=f"User/service account '{sam}' has registered SPN(s): {u['spns']}.",
                    evidence=f"sAMAccountName={sam}; servicePrincipalName={u['spns']}",
                    impact="Any authenticated domain user can request a TGS service ticket encrypted with the account's hash for offline cracking.",
                    remediation="Migrate interactive service accounts to Group Managed Service Accounts (gMSA) with automated 120-day complex keys and AES-256.",
                    references=["https://attack.mitre.org/techniques/T1558/003/"],
                )
            )

        if "PASSWD_NOTREQD" in flags and u["enabled"]:
            raw_findings.append(
                RawFinding(
                    title=f"Password Not Required Flag Set on Enabled Account '{sam}'",
                    category="AD Account Hygiene",
                    module="ad",
                    severity="High",
                    confidence="Confirmed",
                    description=f"Account '{sam}' has UAC PASSWD_NOTREQD (0x0020), bypassing domain minimum password rules.",
                    evidence=f"sAMAccountName={sam}; UAC flags={u['uac_flags']}",
                    impact="Account can exist with an empty or blank password.",
                    remediation="Clear the PASSWD_NOTREQD UAC flag and force an immediate strong password reset.",
                    references=["https://www.cisecurity.org/benchmark/microsoft_windows_server"],
                )
            )

        if "DONT_EXPIRE_PASSWORD" in flags and u["enabled"] and u["is_privileged"]:
            raw_findings.append(
                RawFinding(
                    title=f"Non-Expiring Password on Privileged Account '{sam}'",
                    category="AD Account Hygiene",
                    module="ad",
                    severity="Medium",
                    confidence="Confirmed",
                    description=f"Privileged account '{sam}' has DONT_EXPIRE_PASSWORD set (pwdLastSet={u['pwd_last_set']}).",
                    evidence=f"sAMAccountName={sam}; UAC={u['uac_flags']}; pwdLastSet={u['pwd_last_set']}",
                    impact="Stale credentials on Tier-0 accounts widen the exposure window if hashes are leaked.",
                    remediation="Enforce credential rotation, MFA/smartcard logon, or migrate service accounts to gMSA.",
                    references=["https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/"],
                )
            )

        if u["is_inactive"]:
            raw_findings.append(
                RawFinding(
                    title=f"Inactive Enabled Account '{sam}' ({u['inactive_days']} Days Since Logon)",
                    category="Inactive Accounts",
                    module="ad",
                    severity="High" if u["is_privileged"] else "Medium",
                    confidence="Confirmed",
                    description=f"Enabled account '{sam}' has not authenticated for {u['inactive_days']} days (threshold {inactive_days_threshold}d).",
                    evidence=f"sAMAccountName={sam}; lastLogonTimestamp={u['last_logon']}; privileged={u['is_privileged']}",
                    impact="Dormant enabled accounts—especially administrative accounts—provide unmonitored entry points.",
                    remediation="Disable inactive accounts automatically after 60–90 days and revoke privileged group memberships.",
                    references=["https://www.cisecurity.org/benchmark/microsoft_windows_server"],
                )
            )

    # 3. Computer Unconstrained Delegation
    for c in computers:
        if c["unconstrained_delegation"]:
            raw_findings.append(
                RawFinding(
                    title=f"Unconstrained Kerberos Delegation Enabled on '{c['sam_account_name']}'",
                    category="Excessive AD Privileges",
                    module="ad",
                    severity="Critical",
                    confidence="Confirmed",
                    description=f"Non-DC server '{c['sam_account_name']}' ({c['dns_hostname']}) has TRUSTED_FOR_DELEGATION enabled.",
                    evidence=f"DN: {c['dn']}; UAC flags={c['uac_flags']}",
                    impact="Attackers compromising this server can extract cached TGTs of any authenticating user (including Domain Admins).",
                    remediation="Disable Unconstrained Delegation immediately; use Constrained Delegation or Resource-Based Constrained Delegation (RBCD).",
                    references=["https://attack.mitre.org/techniques/T1558/"],
                )
            )

    # 4. Domain Trust Security Checks
    for tr in trusts:
        if "disabled" in tr["attributes"].lower():
            raw_findings.append(
                RawFinding(
                    title=f"SID Filtering Disabled on Domain Trust '{tr['partner']}'",
                    category="Domain Trust Security",
                    module="ad",
                    severity="High",
                    confidence="Confirmed",
                    description=f"{tr['direction']} trust with '{tr['partner']}' has SID filtering disabled ({tr['attributes']}).",
                    evidence=f"trustPartner={tr['partner']}; direction={tr['direction']}; attributes={tr['attributes']}",
                    impact="Without SID filtering, an attacker compromising the trusted domain may forge SIDHistory claims to escalate to Enterprise/Domain Admin.",
                    remediation="Enable SID Filtering (`netdom trust /quarantine:yes`) on external/forest trusts.",
                    references=["https://attack.mitre.org/techniques/T1134/005/"],
                )
            )

    ou_tree = _build_ou_tree(base_dn, ous, users, computers, groups)
    privileged_accounts = [u for u in users if u["is_privileged"]]
    service_accounts = [u for u in users if u["is_service_account"]]
    inactive_accounts = [u for u in users if u["is_inactive"]]

    return {
        "password_policy": password_policy,
        "domain_controllers": domain_controllers,
        "users": users,
        "computers": computers,
        "groups": groups,
        "organizational_units": ous,
        "ou_tree": ou_tree,
        "gpos": gpos,
        "trusts": trusts,
        "raw_findings": raw_findings,
        "counts": {
            "domain_controllers": len(domain_controllers),
            "users": len(users),
            "computers": len(computers),
            "groups": len(groups),
            "organizational_units": len(ous),
            "gpos": len(gpos),
            "trusts": len(trusts),
            "privileged_accounts": len(privileged_accounts),
            "service_accounts": len(service_accounts),
            "inactive_accounts": len(inactive_accounts),
        },
    }


def run_ad_audit(
    host: str,
    resolved_ip: str,
    port: int,
    base_dn: str,
    inactive_days_threshold: int = 90,
    use_demo_fixture: bool = False,
) -> Tuple[Dict[str, Any], str]:
    """Run read-only AD discovery/audit via live LDAP or synthetic LDIF fixture."""
    settings = get_settings()
    if use_demo_fixture:
        entries = load_ldif_entries()
        provenance = "ldif_fixture"
    else:
        entries = query_ldap_entries(
            resolved_ip=resolved_ip,
            port=port,
            base_dn=base_dn,
            bind_dn=settings.ad_lab_bind_dn,
            bind_password=settings.ad_lab_bind_password,
        )
        provenance = "ldap_live"

    analysis = analyze_directory_entries(
        entries=entries,
        base_dn=base_dn,
        inactive_days_threshold=inactive_days_threshold,
    )
    logger.info(
        "Completed read-only AD security audit",
        extra={"extra_data": {"host": host, "provenance": provenance, "findings": len(analysis["raw_findings"])}},
    )
    return analysis, provenance
