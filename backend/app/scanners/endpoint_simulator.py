"""Deterministic Synthetic Enterprise Endpoint Security & Compliance Simulator (Phase 1).

Security Boundaries:
- Generates 150 completely fictional enterprise endpoints using a fixed deterministic PRNG seed.
- Executes zero network probes, installs zero monitoring agents, and collects zero real credentials or PII.
- All dashboard metrics, OS-specific posture evaluations, compliance checklists, risk factors, and
  synthetic security events are computed dynamically from the generated endpoint records.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

SIMULATED_SEED = 20260301
TOTAL_SIMULATED_ENDPOINTS = 150
INACTIVE_DAYS_THRESHOLD = 14

DEPARTMENTS = [
    "Engineering",
    "Finance",
    "Human Resources",
    "Marketing",
    "IT Operations",
    "Executive Management",
]

DEPT_PREFIX = {
    "Engineering": "eng",
    "Finance": "fin",
    "Human Resources": "hr",
    "Marketing": "mkt",
    "IT Operations": "ops",
    "Executive Management": "exec",
}

FICTIONAL_FIRST_NAMES = [
    "Alex", "Jordan", "Priya", "Marcus", "Elena", "Samir", "Claire", "Devon",
    "Nadia", "Liam", "Hannah", "Tariq", "Sofia", "Owen", "Maya", "Noah",
    "Ananya", "Lucas", "Zoe", "Ethan", "Kavya", "Caleb", "Mina", "Isaac",
]

FICTIONAL_LAST_NAMES = [
    "Mercer", "Nair", "Vance", "Okafor", "Lindholm", "Patel", "Reyes", "Kowalski",
    "Tanaka", "Bhat", "Sorensen", "Alvarez", "Chandra", "Bennett", "Haddad", "Park",
]

OS_VERSIONS = {
    "Windows": [
        ("Desktop", "Windows 11 Enterprise 24H2"),
        ("Laptop", "Windows 11 Enterprise 23H2"),
        ("Desktop", "Windows 10 Enterprise 22H2"),
    ],
    "macOS": [
        ("Laptop", "macOS Sequoia 15.2"),
        ("Laptop", "macOS Sonoma 14.7"),
        ("Desktop", "macOS Sequoia 15.1"),
    ],
    "Linux": [
        ("Workstation", "Ubuntu 24.04 LTS"),
        ("Workstation", "Fedora 41 Workstation"),
    ],
    "Server": [
        ("Server", "Ubuntu Server 24.04 LTS"),
        ("Server", "RHEL 9.4 Enterprise"),
        ("Server", "Windows Server 2022 Datacenter"),
    ],
}

CORE_PASS_VALUES = {"Protected", "Active", "Enabled", "Enforced", "Encrypted", "Up to Date", "Restricted"}
UNKNOWN_VALUES = {"Unknown"}
NA_VALUES = {"Not Applicable"}


def _control_state(value: Optional[str]) -> str:
    """Normalize a raw status string into 'pass', 'fail', 'unknown', or 'not_applicable'."""
    if value is None or not str(value).strip():
        return "unknown"
    text = str(value).strip()
    if text in NA_VALUES:
        return "not_applicable"
    if text in UNKNOWN_VALUES:
        return "unknown"
    if text in CORE_PASS_VALUES:
        return "pass"
    return "fail"


def build_os_controls(record: Dict[str, Any]) -> List[Dict[str, str]]:
    """Build OS-specific security control rows preserving Unknown and Not Applicable outcomes."""
    os_name = record.get("operating_system", "Unknown")
    av = record.get("antivirus_status")
    fw = record.get("firewall_status")
    enc = record.get("disk_encryption_status")
    upd = record.get("auto_update_status")
    patch = record.get("patch_status")
    admin = record.get("admin_privilege", "Standard User")

    if os_name == "Windows":
        specs = [
            ("Microsoft Defender", av, "Endpoint anti-malware & real-time protection"),
            ("BitLocker", enc, "Full-volume OS drive encryption"),
            ("Windows Firewall", fw, "Domain/Private host firewall filtering"),
            ("Automatic Updates", upd, "Windows Update quality & security servicing"),
        ]
    elif os_name == "macOS":
        specs = [
            ("FileVault", enc, "APFS full-disk XTS-AES-128/256 encryption"),
            ("Application Firewall", fw, "macOS inbound application socket filter"),
            ("Gatekeeper", record.get("gatekeeper_status", "Enforced"), "Signed & notarized binary execution enforcement"),
            ("Automatic Updates", upd, "macOS Security Responses & OS updates"),
        ]
    else:
        # Linux Workstations & Linux Servers
        admin_ok = "Least-Privilege" if admin in {"Standard User", "Least-Privilege Admin"} else "Elevated Admin Active"
        specs = [
            ("Disk Encryption (LUKS)", enc, "Block-level dm-crypt/LUKS storage encryption"),
            ("Host Firewall (ufw/nftables)", fw, "Stateful host ingress/egress packet rules"),
            ("Security Updates", patch, "Distribution security repository patch currency"),
            ("Administrative Access Policy", admin_ok if admin != "Unknown" else "Unknown", "Sudo privilege separation & least-privilege enforcement"),
        ]

    controls: List[Dict[str, str]] = []
    for name, raw_val, detail in specs:
        state = _control_state(raw_val if name != "Administrative Access Policy" else (
            "Enforced" if raw_val == "Least-Privilege" else ("Unknown" if raw_val == "Unknown" else "Excessive Privileges")
        ))
        controls.append(
            {
                "name": name,
                "status": str(raw_val or "Unknown"),
                "state": state,
                "detail": detail,
            }
        )
    return controls


def build_compliance_checklist(record: Dict[str, Any]) -> List[Dict[str, str]]:
    """Build complete compliance checklist across core controls + OS-specific controls."""
    checks: List[Tuple[str, Optional[str], str]] = [
        ("Antivirus / EDR", record.get("antivirus_status"), "Active signature & behavioral protection"),
        ("Host Firewall", record.get("firewall_status"), "Inbound network surface restriction"),
        ("Disk Encryption", record.get("disk_encryption_status"), "Data-at-rest volume encryption"),
        ("Patch Currency", record.get("patch_status"), "Critical OS & security patch level"),
        ("Screen Lock Policy", record.get("screen_lock_status"), "Idle session locking timeout enforcement"),
        ("Automatic Updates", record.get("auto_update_status"), "Unattended security update scheduling"),
        ("Removable Media Policy", record.get("removable_media_policy"), "USB mass storage read/write restriction"),
    ]
    checklist: List[Dict[str, str]] = []
    for label, raw_val, desc in checks:
        checklist.append(
            {
                "control": label,
                "status": str(raw_val) if raw_val is not None and str(raw_val).strip() else "Unknown",
                "state": _control_state(raw_val),
                "description": desc,
            }
        )
    return checklist


def evaluate_endpoint_posture(record: Dict[str, Any], reference_now: Optional[datetime] = None) -> Dict[str, Any]:
    """Compute compliance %, protection status, risk score, risk factors, and recommendations.

    Rules:
    - 'Not Applicable' checks are excluded from compliance denominator (zero-division safe).
    - 'Unknown' checks remain in denominator as unverified risk and trigger telemetry recommendations.
    """
    now = reference_now or datetime.now(timezone.utc)
    checklist = build_compliance_checklist(record)
    os_controls = build_os_controls(record)

    applicable = [item for item in checklist if item["state"] != "not_applicable"]
    passed_cnt = sum(1 for item in applicable if item["state"] == "pass")
    unknown_cnt = sum(1 for item in applicable if item["state"] == "unknown")

    if len(applicable) == 0:
        compliance_pct = 0.0
    else:
        compliance_pct = round((passed_cnt / len(applicable)) * 100.0, 1)

    av_state = _control_state(record.get("antivirus_status"))
    fw_state = _control_state(record.get("firewall_status"))
    enc_state = _control_state(record.get("disk_encryption_status"))
    patch_state = _control_state(record.get("patch_status"))
    admin_priv = str(record.get("admin_privilege") or "Unknown")

    risk_factors: List[Dict[str, Any]] = []
    risk_points = 0.0

    def _add_factor(title: str, impact_points: float, severity: str, detail: str) -> None:
        nonlocal risk_points
        risk_points += impact_points
        risk_factors.append(
            {
                "factor": title,
                "severity": severity,
                "points": impact_points,
                "detail": detail,
            }
        )

    if av_state == "fail":
        _add_factor("Endpoint Antivirus Disabled or Outdated", 28.0, "Critical", f"Antivirus state is '{record.get('antivirus_status')}'.")
    elif av_state == "unknown":
        _add_factor("Antivirus Telemetry Missing (Unknown)", 14.0, "Medium", "Agent did not report AV sensor status.")

    if enc_state == "fail":
        _add_factor("Full-Disk Encryption Disabled", 24.0, "High", f"Encryption state is '{record.get('disk_encryption_status')}'.")
    elif enc_state == "unknown":
        _add_factor("Disk Encryption Status Unknown", 12.0, "Medium", "Unable to verify volume encryption compliance.")

    if fw_state == "fail":
        _add_factor("Host Firewall Disabled", 18.0, "High", f"Firewall state is '{record.get('firewall_status')}'.")
    elif fw_state == "unknown":
        _add_factor("Firewall Status Unknown", 9.0, "Low", "Host firewall profile could not be determined.")

    if patch_state == "fail":
        _add_factor("Overdue Security Patches", 16.0, "High", f"Patch state is '{record.get('patch_status')}'.")
    elif patch_state == "unknown":
        _add_factor("Patch Telemetry Unverified", 8.0, "Medium", "Patch inventory has not reported recently.")

    if _control_state(record.get("screen_lock_status")) == "fail":
        _add_factor("Screen Lock Not Enforced", 6.0, "Low", "Idle session lock policy is disabled.")
    if _control_state(record.get("auto_update_status")) == "fail":
        _add_factor("Automatic OS Updates Disabled", 7.0, "Medium", "Security servicing requires manual intervention.")
    if _control_state(record.get("removable_media_policy")) == "fail":
        _add_factor("Unrestricted Removable Media", 7.0, "Medium", "USB storage devices are permitted without policy control.")

    if admin_priv in {"Local Admin Enabled", "Root / Domain Admin"}:
        _add_factor(
            f"Elevated Privilege Classification ({admin_priv})",
            10.0,
            "Medium" if admin_priv == "Local Admin Enabled" else "High",
            "Endpoint operates with elevated local/root privileges, expanding malware blast radius.",
        )

    # Check telemetry staleness
    days_inactive = 0
    is_inactive = False
    last_raw = record.get("last_checkin")
    if last_raw:
        try:
            dt = datetime.fromisoformat(str(last_raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            days_inactive = max(0, (now - dt).days)
            if days_inactive >= INACTIVE_DAYS_THRESHOLD:
                is_inactive = True
                _add_factor(
                    f"Stale Check-In ({days_inactive} Days Offline)",
                    8.0,
                    "Medium",
                    f"Endpoint has not reported posture telemetry for {days_inactive} days.",
                )
        except ValueError:
            pass

    risk_score = min(100.0, round(risk_points, 1))
    if risk_score >= 70.0:
        risk_level = "Critical"
    elif risk_score >= 45.0:
        risk_level = "High"
    elif risk_score >= 22.0:
        risk_level = "Medium"
    elif risk_score > 0.0:
        risk_level = "Low"
    else:
        risk_level = "Minimal"

    core_failures = sum(1 for st in (av_state, fw_state, enc_state) if st == "fail")
    core_unknowns = sum(1 for st in (av_state, fw_state, enc_state) if st == "unknown")
    if core_failures >= 2 or av_state == "fail":
        protection_status = "Critical Exposure"
    elif core_failures == 1 or core_unknowns >= 1 or patch_state == "fail":
        protection_status = "At Risk"
    else:
        protection_status = "Protected"

    if len(applicable) == 0 or compliance_pct < 65.0 or core_failures >= 1:
        compliance_status = "Non-Compliant"
    elif compliance_pct < 85.0 or unknown_cnt > 0:
        compliance_status = "Partially Compliant"
    else:
        compliance_status = "Compliant"

    # Tailored defensive recommendations
    recommendations: List[str] = []
    os_label = record.get("operating_system", "OS")
    if av_state != "pass":
        recommendations.append(
            f"Enable real-time {'Microsoft Defender' if os_label == 'Windows' else 'endpoint anti-malware/EDR'} and verify signature currency."
        )
    if enc_state != "pass":
        enc_tool = "BitLocker + TPM" if os_label == "Windows" else ("FileVault" if os_label == "macOS" else "LUKS2 full-disk encryption")
        recommendations.append(f"Enforce {enc_tool} and escrow recovery keys safely via simulated MDM policy.")
    if fw_state != "pass":
        recommendations.append("Enable host-based firewall enforcement and restrict unneeded inbound ports.")
    if patch_state != "pass" or _control_state(record.get("auto_update_status")) != "pass":
        recommendations.append("Apply overdue OS security patches and enable automated security update rings.")
    if admin_priv in {"Local Admin Enabled", "Root / Domain Admin"}:
        recommendations.append("Transition interactive users to Standard User accounts and apply Just-In-Time (JIT) privilege elevation.")
    if is_inactive:
        recommendations.append("Verify device asset status; quarantine or decommission stale corporate hardware beyond 30 days offline.")
    if unknown_cnt > 0:
        recommendations.append("Investigate 'Unknown' telemetry sensors to ensure health check-ins are reporting accurately.")
    if not recommendations:
        recommendations.append("Maintain baseline configuration monitoring and continuous 24-hour policy attestation.")

    return {
        **record,
        "days_inactive": days_inactive,
        "is_inactive": is_inactive,
        "compliance_percentage": compliance_pct,
        "applicable_checks": len(applicable),
        "passed_checks": passed_cnt,
        "unknown_checks": unknown_cnt,
        "compliance_status": compliance_status,
        "protection_status": protection_status,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "os_controls": os_controls,
        "compliance_checklist": checklist,
        "risk_factors": risk_factors,
        "recommendations": recommendations,
    }


def _generate_synthetic_dataset(seed: int = SIMULATED_SEED, count: int = TOTAL_SIMULATED_ENDPOINTS) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Deterministically generate 150 synthetic endpoints and recent security events."""
    rng = random.Random(seed)
    base_now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)

    endpoints: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []

    # Weighted distribution across Windows (46%), macOS (28%), Linux workstations (14%), Servers (12%)
    profile_pool = (
        ["Windows"] * 69
        + ["macOS"] * 42
        + ["Linux"] * 21
        + ["Server"] * 18
    )
    if count != len(profile_pool):
        profile_pool = [profile_pool[i % len(profile_pool)] for i in range(count)]
    rng.shuffle(profile_pool)

    for idx in range(count):
        ep_num = idx + 1
        ep_id = f"EP-{ep_num:04d}"
        kind = profile_pool[idx]
        dept = DEPARTMENTS[idx % len(DEPARTMENTS)]
        dept_slug = DEPT_PREFIX[dept]

        if kind == "Server":
            dept = "IT Operations" if rng.random() < 0.72 else "Engineering"
            dept_slug = DEPT_PREFIX[dept]
            dev_cat, os_ver = rng.choice(OS_VERSIONS["Server"])
            actual_os = "Windows" if "Windows" in os_ver else "Linux"
            hostname = f"{dept_slug}-srv-{ep_num:03d}.corp.sim"
            assignee = f"{dept} Infrastructure (Simulated)"
        else:
            dev_cat, os_ver = rng.choice(OS_VERSIONS[kind])
            actual_os = kind
            os_slug = "win" if actual_os == "Windows" else ("mac" if actual_os == "macOS" else "lnx")
            hostname = f"{dept_slug}-{os_slug}-{ep_num:03d}.corp.sim"
            first = FICTIONAL_FIRST_NAMES[(idx * 3 + rng.randint(0, 5)) % len(FICTIONAL_FIRST_NAMES)]
            last = FICTIONAL_LAST_NAMES[(idx * 5 + rng.randint(0, 7)) % len(FICTIONAL_LAST_NAMES)]
            assignee = f"{first} {last}"

        # Simulate realistic posture health tiers (~64% strong, ~22% moderate, ~10% risky, ~4% missing telemetry)
        roll = rng.random()
        online = rng.random() > 0.14
        stale_days = rng.randint(15, 42) if (not online and rng.random() < 0.55) else rng.randint(0, 5)
        last_checkin_dt = base_now - timedelta(days=stale_days, hours=rng.randint(0, 23), minutes=rng.randint(0, 59))

        if roll < 0.64:
            av = "Protected"
            fw = "Enabled"
            enc = "Encrypted"
            patch = "Up to Date"
            auto_upd = "Enabled"
            lock = "Not Applicable" if kind == "Server" else "Enforced"
            usb = "Not Applicable" if kind == "Server" else "Restricted"
            gk = "Enforced" if actual_os == "macOS" else "Not Applicable"
            admin_priv = "Least-Privilege Admin" if kind == "Server" else "Standard User"
        elif roll < 0.85:
            av = "Protected"
            fw = "Enabled" if rng.random() < 0.78 else "Disabled"
            enc = "Encrypted" if rng.random() < 0.75 else "Disabled"
            patch = "Outdated" if rng.random() < 0.55 else "Up to Date"
            auto_upd = "Enabled" if rng.random() < 0.7 else "Disabled"
            lock = "Not Applicable" if kind == "Server" else ("Enforced" if rng.random() < 0.8 else "Disabled")
            usb = "Not Applicable" if kind == "Server" else ("Restricted" if rng.random() < 0.65 else "Unrestricted")
            gk = "Enforced" if actual_os == "macOS" else "Not Applicable"
            admin_priv = "Local Admin Enabled" if (kind != "Server" and rng.random() < 0.45) else "Standard User"
        elif roll < 0.95:
            av = "Disabled" if rng.random() < 0.55 else "Outdated"
            fw = "Disabled" if rng.random() < 0.6 else "Enabled"
            enc = "Disabled"
            patch = "Outdated"
            auto_upd = "Disabled"
            lock = "Not Applicable" if kind == "Server" else "Disabled"
            usb = "Not Applicable" if kind == "Server" else "Unrestricted"
            gk = "Disabled" if actual_os == "macOS" else "Not Applicable"
            admin_priv = "Root / Domain Admin" if kind == "Server" else "Local Admin Enabled"
        else:
            # Missing / Unknown sensor telemetry cases
            av = "Unknown" if rng.random() < 0.5 else "Protected"
            fw = "Unknown"
            enc = "Unknown" if rng.random() < 0.6 else "Encrypted"
            patch = "Unknown"
            auto_upd = "Unknown"
            lock = "Not Applicable" if kind == "Server" else "Unknown"
            usb = "Not Applicable" if kind == "Server" else "Restricted"
            gk = "Unknown" if actual_os == "macOS" else "Not Applicable"
            admin_priv = "Standard User"

        raw_ep: Dict[str, Any] = {
            "endpoint_id": ep_id,
            "hostname": hostname,
            "operating_system": actual_os,
            "os_version": os_ver,
            "device_category": dev_cat,
            "assigned_employee": assignee,
            "department": dept,
            "online_status": "Online" if online else "Offline",
            "last_checkin": last_checkin_dt.isoformat(),
            "antivirus_status": av,
            "firewall_status": fw,
            "disk_encryption_status": enc,
            "patch_status": patch,
            "screen_lock_status": lock,
            "auto_update_status": auto_upd,
            "removable_media_policy": usb,
            "gatekeeper_status": gk,
            "admin_privilege": admin_priv,
            "simulated_environment": True,
        }

        evaluated = evaluate_endpoint_posture(raw_ep, reference_now=base_now)

        # Attach deterministic synthetic historical events for this device
        ep_events: List[Dict[str, Any]] = []
        if evaluated["risk_factors"]:
            for f_idx, rf in enumerate(evaluated["risk_factors"][:3]):
                ev_dt = base_now - timedelta(hours=(ep_num * 3 + f_idx * 7) % 160)
                ev = {
                    "event_id": f"EVT-{ep_num:04d}-{f_idx + 1}",
                    "endpoint_id": ep_id,
                    "hostname": hostname,
                    "department": dept,
                    "operating_system": actual_os,
                    "severity": rf["severity"],
                    "title": rf["factor"],
                    "detail": rf["detail"],
                    "timestamp": ev_dt.isoformat(),
                }
                ep_events.append(ev)
                events.append(ev)
        else:
            ev = {
                "event_id": f"EVT-{ep_num:04d}-1",
                "endpoint_id": ep_id,
                "hostname": hostname,
                "department": dept,
                "operating_system": actual_os,
                "severity": "Informational",
                "title": "Scheduled Compliance Attestation Passed",
                "detail": "All applicable endpoint protection controls reported healthy.",
                "timestamp": last_checkin_dt.isoformat(),
            }
            ep_events.append(ev)

        evaluated["recent_events"] = ep_events
        endpoints.append(evaluated)

    # Order global recent events newest-first
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return endpoints, events


# Deterministic cached singleton built once from fixed seed (immutable during Phase 1)
_CACHED_DATASET: Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]] = None


def get_simulated_endpoints() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return the deterministic 150-endpoint dataset and synthetic event stream."""
    global _CACHED_DATASET
    if _CACHED_DATASET is None:
        _CACHED_DATASET = _generate_synthetic_dataset()
    return _CACHED_DATASET


def compute_endpoint_overview(
    endpoints: Optional[List[Dict[str, Any]]] = None,
    events: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Dynamically calculate all Phase 1 Endpoint Overview statistics from the dataset."""
    if endpoints is None or events is None:
        endpoints, events = get_simulated_endpoints()

    total = len(endpoints)
    if total == 0:
        return {
            "simulated_label": "Simulated Enterprise Environment",
            "total_endpoints": 0,
            "compliant_devices": 0,
            "partially_compliant_devices": 0,
            "non_compliant_devices": 0,
            "high_risk_endpoints": 0,
            "antivirus_coverage_pct": 0.0,
            "firewall_coverage_pct": 0.0,
            "disk_encryption_coverage_pct": 0.0,
            "patch_compliance_pct": 0.0,
            "inactive_devices": 0,
            "overall_security_score": 0.0,
            "os_distribution": [],
            "risk_distribution": [],
            "compliance_trend_30d": [],
            "department_comparison": [],
            "recent_events": [],
            "attention_devices": [],
        }

    compliant = sum(1 for e in endpoints if e["compliance_status"] == "Compliant")
    partially = sum(1 for e in endpoints if e["compliance_status"] == "Partially Compliant")
    non_compliant = sum(1 for e in endpoints if e["compliance_status"] == "Non-Compliant")
    high_risk = sum(1 for e in endpoints if e["risk_level"] in {"Critical", "High"})
    inactive = sum(1 for e in endpoints if e["is_inactive"])

    def _coverage(field: str) -> float:
        applicable = [e for e in endpoints if _control_state(e.get(field)) != "not_applicable"]
        if not applicable:
            return 0.0
        passing = sum(1 for e in applicable if _control_state(e.get(field)) == "pass")
        return round((passing / len(applicable)) * 100.0, 1)

    av_cov = _coverage("antivirus_status")
    fw_cov = _coverage("firewall_status")
    enc_cov = _coverage("disk_encryption_status")
    patch_cov = _coverage("patch_status")

    avg_comp = sum(e["compliance_percentage"] for e in endpoints) / total
    avg_risk = sum(e["risk_score"] for e in endpoints) / total
    overall_score = round(max(0.0, min(100.0, (avg_comp * 0.6) + ((100.0 - avg_risk) * 0.4))), 1)

    # OS Distribution Donut
    os_colors = {"Windows": "#38BDF8", "macOS": "#A78BFA", "Linux": "#34D399"}
    os_counts: Dict[str, int] = {}
    for e in endpoints:
        os_counts[e["operating_system"]] = os_counts.get(e["operating_system"], 0) + 1
    os_distribution = [
        {"name": name, "value": cnt, "color": os_colors.get(name, "#94A3B8")}
        for name, cnt in sorted(os_counts.items(), key=lambda kv: -kv[1])
    ]

    # Risk Distribution
    risk_order = [
        ("Critical", "#EF4444"),
        ("High", "#F97316"),
        ("Medium", "#EAB308"),
        ("Low", "#3B82F6"),
        ("Minimal", "#10B981"),
    ]
    risk_distribution = [
        {
            "level": lvl,
            "count": sum(1 for e in endpoints if e["risk_level"] == lvl),
            "color": col,
        }
        for lvl, col in risk_order
    ]

    # 30-day Compliance Trend ending at actual computed compliant % & avg compliance %
    current_compliant_rate = round((compliant / total) * 100.0, 1)
    rng_trend = random.Random(SIMULATED_SEED + 99)
    base_end = datetime(2026, 12, 28, tzinfo=timezone.utc)
    trend_30d: List[Dict[str, Any]] = []
    for day_offset in range(29, -1, -1):
        day_dt = base_end - timedelta(days=day_offset)
        if day_offset == 0:
            rate = current_compliant_rate
            avg_c = round(avg_comp, 1)
        else:
            # Smooth realistic upward hardening progression ending at current actual metric
            progress_offset = - (day_offset / 29.0) * 6.5 + rng_trend.uniform(-1.1, 1.1)
            rate = round(max(0.0, min(100.0, current_compliant_rate + progress_offset)), 1)
            avg_c = round(max(0.0, min(100.0, avg_comp + progress_offset * 0.7)), 1)
        trend_30d.append(
            {
                "date": day_dt.strftime("%b %d"),
                "compliant_pct": rate,
                "avg_compliance_pct": avg_c,
            }
        )

    # Department comparison
    dept_comp: List[Dict[str, Any]] = []
    seen_depts = sorted({e["department"] for e in endpoints}, key=lambda d: DEPARTMENTS.index(d) if d in DEPARTMENTS else 99)
    for d in seen_depts:
        rows = [e for e in endpoints if e["department"] == d]
        d_total = len(rows)
        d_comp_pct = round(sum(r["compliance_percentage"] for r in rows) / d_total, 1)
        d_risk = round(sum(r["risk_score"] for r in rows) / d_total, 1)
        d_high = sum(1 for r in rows if r["risk_level"] in {"Critical", "High"})
        dept_comp.append(
            {
                "department": d,
                "device_count": d_total,
                "avg_compliance_pct": d_comp_pct,
                "avg_risk_score": d_risk,
                "high_risk_count": d_high,
            }
        )

    # Attention devices (top 8 highest risk score, non-compliant first)
    attention = sorted(
        [e for e in endpoints if e["compliance_status"] != "Compliant" or e["risk_score"] >= 35],
        key=lambda e: (-e["risk_score"], e["compliance_percentage"], e["endpoint_id"]),
    )[:8]

    return {
        "simulated_label": "Simulated Enterprise Environment",
        "total_endpoints": total,
        "compliant_devices": compliant,
        "partially_compliant_devices": partially,
        "non_compliant_devices": non_compliant,
        "high_risk_endpoints": high_risk,
        "antivirus_coverage_pct": av_cov,
        "firewall_coverage_pct": fw_cov,
        "disk_encryption_coverage_pct": enc_cov,
        "patch_compliance_pct": patch_cov,
        "inactive_devices": inactive,
        "overall_security_score": overall_score,
        "os_distribution": os_distribution,
        "risk_distribution": risk_distribution,
        "compliance_trend_30d": trend_30d,
        "department_comparison": dept_comp,
        "recent_events": events[:12],
        "attention_devices": attention,
    }


def query_endpoints(
    endpoints: Optional[List[Dict[str, Any]]] = None,
    search: str = "",
    os_filter: str = "",
    department: str = "",
    category: str = "",
    compliance: str = "",
    protection: str = "",
    online: str = "",
    risk_level: str = "",
    sort_by: str = "risk_score",
    sort_dir: str = "desc",
    page: int = 1,
    page_size: int = 15,
) -> Dict[str, Any]:
    """Filter, sort, and paginate endpoints deterministically."""
    if endpoints is None:
        endpoints, _ = get_simulated_endpoints()

    q = (search or "").strip().lower()
    filtered: List[Dict[str, Any]] = []
    for e in endpoints:
        if os_filter and e["operating_system"].lower() != os_filter.lower():
            continue
        if department and e["department"].lower() != department.lower():
            continue
        if category and e["device_category"].lower() != category.lower():
            continue
        if compliance and e["compliance_status"].lower() != compliance.lower():
            continue
        if protection and e["protection_status"].lower() != protection.lower():
            continue
        if online and e["online_status"].lower() != online.lower():
            continue
        if risk_level and e["risk_level"].lower() != risk_level.lower():
            continue
        if q:
            hay = (
                f"{e['endpoint_id']} {e['hostname']} {e['assigned_employee']} "
                f"{e['department']} {e['operating_system']} {e['os_version']} {e['device_category']}"
            ).lower()
            if q not in hay:
                continue
        filtered.append(e)

    sort_key_map = {
        "hostname": lambda r: r["hostname"].lower(),
        "operating_system": lambda r: r["operating_system"].lower(),
        "department": lambda r: r["department"].lower(),
        "protection_status": lambda r: r["protection_status"].lower(),
        "compliance_percentage": lambda r: r["compliance_percentage"],
        "risk_score": lambda r: r["risk_score"],
        "last_checkin": lambda r: r["last_checkin"],
        "endpoint_id": lambda r: r["endpoint_id"],
    }
    key_fn = sort_key_map.get(sort_by, sort_key_map["risk_score"])
    reverse = sort_dir.lower() != "asc"
    filtered.sort(key=key_fn, reverse=reverse)

    total = len(filtered)
    safe_size = max(1, min(100, page_size))
    total_pages = max(1, (total + safe_size - 1) // safe_size)
    safe_page = max(1, min(total_pages, page))
    start = (safe_page - 1) * safe_size
    items = filtered[start : start + safe_size]

    return {
        "simulated_label": "Simulated Enterprise Environment",
        "total": total,
        "page": safe_page,
        "page_size": safe_size,
        "total_pages": total_pages,
        "items": items,
    }
