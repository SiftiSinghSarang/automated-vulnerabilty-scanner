"""Deterministic Synthetic Enterprise Endpoint Security, Compliance & Risk Simulator (Phases 1 & 2).

Security & Engineering Boundaries:
- Generates 150 completely fictional enterprise endpoints using a fixed deterministic PRNG seed.
- Executes zero network probes, installs zero monitoring agents, and collects zero real credentials or PII.
- Phase 2 adds configurable 8-control security policy profiles, an explainable normalized 0-100
  weighted risk model (explicitly labeled as an experimental heuristic baseline), and an isolated
  remediation simulation state with before/after comparison, step undo, and baseline restoration.
"""

from __future__ import annotations

import copy
import random
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

SIMULATED_SEED = 20260301
TOTAL_SIMULATED_ENDPOINTS = 150
INACTIVE_DAYS_THRESHOLD = 14
SIMULATED_LABEL = "Simulated Enterprise Environment"
EXPERIMENTAL_MODEL_NOTICE = (
    "Experimental Weighted Risk Model: Factor weights default to a configurable heuristic "
    "baseline (Patches 25%, Antivirus 20%, Firewall 15%, Disk Encryption 15%, Privileges 10%, "
    "Inactive Check-In 5%, Screen Lock 5%, Removable Media 5%) normalized to 0-100 across "
    "applicable policy controls. Unknown telemetry incurs an explicit uncertainty penalty "
    "(default 50% of factor weight), while Not Applicable or policy-waived controls are "
    "excluded from the denominator. Designed for educational simulation, not empirical "
    "exploit probability forecasting."
)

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

DEFAULT_RISK_WEIGHTS: Dict[str, float] = {
    "missing_patches": 25.0,
    "disabled_antivirus": 20.0,
    "disabled_firewall": 15.0,
    "missing_disk_encryption": 15.0,
    "excessive_privileges": 10.0,
    "inactive_checkin": 5.0,
    "screen_lock_violation": 5.0,
    "removable_media_violation": 5.0,
}

RISK_FACTOR_META: Dict[str, Tuple[str, str, str]] = {
    "missing_patches": (
        "Missing Security Patches",
        "os_updates",
        "OS & kernel security patch currency relative to enterprise servicing SLA.",
    ),
    "disabled_antivirus": (
        "Disabled Antivirus / EDR",
        "antivirus_protection",
        "Real-time malware prevention and signature/behavioral engine health.",
    ),
    "disabled_firewall": (
        "Disabled Host Firewall",
        "firewall_status",
        "Host-based inbound/outbound packet filtering enforcement.",
    ),
    "missing_disk_encryption": (
        "Missing Disk Encryption",
        "disk_encryption",
        "Full-volume storage encryption (BitLocker, FileVault, or LUKS).",
    ),
    "excessive_privileges": (
        "Excessive Administrative Privileges",
        "admin_privileges",
        "User session operating with persistent Local Admin or Root/Domain rights.",
    ),
    "inactive_checkin": (
        "Inactive Device Check-In",
        "inactive_checkin",
        "Days elapsed since the endpoint last reported verified posture telemetry.",
    ),
    "screen_lock_violation": (
        "Screen Lock Violations",
        "screen_lock",
        "Automated idle screen-lock and credential re-authentication enforcement.",
    ),
    "removable_media_violation": (
        "Removable Media Violations",
        "removable_media",
        "Policy restriction preventing unapproved USB mass-storage mounting.",
    ),
}

POLICY_CONTROL_CATALOG: List[Tuple[str, str, str, str]] = [
    (
        "antivirus_protection",
        "Antivirus Protection",
        "antivirus_status",
        "Require active real-time AV / EDR signatures (Defender, XProtect/EDR, or Linux AV).",
    ),
    (
        "firewall_status",
        "Firewall Status",
        "firewall_status",
        "Require host firewall enabled on corporate laptops, desktops, and servers.",
    ),
    (
        "disk_encryption",
        "Disk Encryption",
        "disk_encryption_status",
        "Require full-disk encryption (BitLocker, FileVault, or LUKS2) to protect data at rest.",
    ),
    (
        "os_updates",
        "Operating System Updates",
        "patch_status",
        "Require critical OS security patches to be current within organizational SLA.",
    ),
    (
        "screen_lock",
        "Screen Lock",
        "screen_lock_status",
        "Require automatic idle session locking on workstations and laptops.",
    ),
    (
        "admin_privileges",
        "Administrative Privileges",
        "admin_privilege",
        "Enforce least-privilege Standard User accounts instead of permanent Local/Root Admin.",
    ),
    (
        "removable_media",
        "Removable Media Restrictions",
        "removable_media_policy",
        "Restrict unmanaged USB flash drives and external storage devices.",
    ),
    (
        "auto_updates",
        "Automatic Security Updates",
        "auto_update_status",
        "Require unattended OS security update servicing to minimize patch lag.",
    ),
]

POLICY_PROFILES: Dict[str, Dict[str, Any]] = {
    "standard_enterprise": {
        "profile_id": "standard_enterprise",
        "profile_name": "Standard Enterprise",
        "description": (
            "Balanced corporate baseline requiring all 8 defense-in-depth endpoint controls "
            "with experimental 25/20/15/15/10/5/5/5 weights and a 14-day check-in window."
        ),
        "inactive_threshold_days": 14,
        "compliance_pass_threshold": 85.0,
        "treat_unknown_as_risk": True,
        "unknown_penalty_ratio": 0.5,
        "controls": {
            "antivirus_protection": True,
            "firewall_status": True,
            "disk_encryption": True,
            "os_updates": True,
            "screen_lock": True,
            "admin_privileges": True,
            "removable_media": True,
            "auto_updates": True,
        },
        "weights": copy.deepcopy(DEFAULT_RISK_WEIGHTS),
    },
    "high_security": {
        "profile_id": "high_security",
        "profile_name": "High-Security Enterprise",
        "description": (
            "Zero-trust regulated baseline (95% compliance bar, 7-day stale device SLA) "
            "elevating encryption, least-privilege IAM, and patch weights."
        ),
        "inactive_threshold_days": 7,
        "compliance_pass_threshold": 95.0,
        "treat_unknown_as_risk": True,
        "unknown_penalty_ratio": 0.65,
        "controls": {
            "antivirus_protection": True,
            "firewall_status": True,
            "disk_encryption": True,
            "os_updates": True,
            "screen_lock": True,
            "admin_privileges": True,
            "removable_media": True,
            "auto_updates": True,
        },
        "weights": {
            "missing_patches": 25.0,
            "disabled_antivirus": 20.0,
            "disabled_firewall": 10.0,
            "missing_disk_encryption": 20.0,
            "excessive_privileges": 15.0,
            "inactive_checkin": 4.0,
            "screen_lock_violation": 3.0,
            "removable_media_violation": 3.0,
        },
    },
    "remote_workforce": {
        "profile_id": "remote_workforce",
        "profile_name": "Remote Workforce",
        "description": (
            "Distributed off-LAN profile emphasizing full-disk encryption (25%), host firewall "
            "(20%), and screen lock (8%) to protect roaming laptops outside corporate perimeters."
        ),
        "inactive_threshold_days": 14,
        "compliance_pass_threshold": 85.0,
        "treat_unknown_as_risk": True,
        "unknown_penalty_ratio": 0.5,
        "controls": {
            "antivirus_protection": True,
            "firewall_status": True,
            "disk_encryption": True,
            "os_updates": True,
            "screen_lock": True,
            "admin_privileges": True,
            "removable_media": True,
            "auto_updates": True,
        },
        "weights": {
            "missing_patches": 20.0,
            "disabled_antivirus": 15.0,
            "disabled_firewall": 20.0,
            "missing_disk_encryption": 25.0,
            "excessive_privileges": 5.0,
            "inactive_checkin": 5.0,
            "screen_lock_violation": 8.0,
            "removable_media_violation": 2.0,
        },
    },
    "byod": {
        "profile_id": "byod",
        "profile_name": "BYOD",
        "description": (
            "Bring-Your-Own-Device contractor baseline focusing on core OS patching (30%), AV (25%), "
            "and disk encryption (20%), while waiving corporate USB and auto-update lock-in."
        ),
        "inactive_threshold_days": 21,
        "compliance_pass_threshold": 75.0,
        "treat_unknown_as_risk": True,
        "unknown_penalty_ratio": 0.5,
        "controls": {
            "antivirus_protection": True,
            "firewall_status": True,
            "disk_encryption": True,
            "os_updates": True,
            "screen_lock": True,
            "admin_privileges": True,
            "removable_media": False,
            "auto_updates": False,
        },
        "weights": {
            "missing_patches": 30.0,
            "disabled_antivirus": 25.0,
            "disabled_firewall": 15.0,
            "missing_disk_encryption": 20.0,
            "excessive_privileges": 5.0,
            "inactive_checkin": 5.0,
            "screen_lock_violation": 0.0,
            "removable_media_violation": 0.0,
        },
    },
}

REMEDIATION_ACTION_DEFS: Dict[str, Dict[str, Any]] = {
    "enable_antivirus": {
        "label": "Enable & Update Antivirus / EDR",
        "field": "antivirus_status",
        "target_value": "Protected",
        "skip_categories": set(),
    },
    "enable_firewall": {
        "label": "Enforce Host Firewall",
        "field": "firewall_status",
        "target_value": "Enabled",
        "skip_categories": set(),
    },
    "enable_disk_encryption": {
        "label": "Enable Full-Disk Encryption (BitLocker / FileVault / LUKS)",
        "field": "disk_encryption_status",
        "target_value": "Encrypted",
        "skip_categories": set(),
    },
    "apply_os_patches": {
        "label": "Deploy Overdue OS Security Patches",
        "field": "patch_status",
        "target_value": "Up to Date",
        "skip_categories": set(),
    },
    "enforce_screen_lock": {
        "label": "Enforce Idle Screen Lock Policy",
        "field": "screen_lock_status",
        "target_value": "Enforced",
        "skip_categories": {"Server"},
    },
    "enforce_least_privilege": {
        "label": "Transition to Least-Privilege User / Admin Role",
        "field": "admin_privilege",
        "target_value_workstation": "Standard User",
        "target_value_server": "Least-Privilege Admin",
        "skip_categories": set(),
    },
    "restrict_removable_media": {
        "label": "Restrict Unmanaged Removable Media (USB)",
        "field": "removable_media_policy",
        "target_value": "Restricted",
        "skip_categories": {"Server"},
    },
    "enable_auto_updates": {
        "label": "Enable Automatic Security Updates",
        "field": "auto_update_status",
        "target_value": "Enabled",
        "skip_categories": set(),
    },
    "enable_gatekeeper": {
        "label": "Enforce macOS Gatekeeper Binary Verification",
        "field": "gatekeeper_status",
        "target_value": "Enforced",
        "only_os": {"macOS"},
        "skip_categories": set(),
    },
}


def default_policy_config() -> Dict[str, Any]:
    """Return a fresh deep copy of the Standard Enterprise policy & weight config."""
    return copy.deepcopy(POLICY_PROFILES["standard_enterprise"])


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


def _admin_privilege_state(admin_val: Optional[str]) -> str:
    """Classify administrative privilege status into 'pass', 'fail', or 'unknown'."""
    if admin_val is None or not str(admin_val).strip() or str(admin_val).strip() == "Unknown":
        return "unknown"
    text = str(admin_val).strip()
    if text == "Not Applicable":
        return "not_applicable"
    if text in {"Standard User", "Least-Privilege Admin"}:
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
        admin_ok = "Least-Privilege" if admin in {"Standard User", "Least-Privilege Admin"} else "Elevated Admin Active"
        specs = [
            ("Disk Encryption (LUKS)", enc, "Block-level dm-crypt/LUKS storage encryption"),
            ("Host Firewall (ufw/nftables)", fw, "Stateful host ingress/egress packet rules"),
            ("Security Updates", patch, "Distribution security repository patch currency"),
            (
                "Administrative Access Policy",
                admin_ok if admin != "Unknown" else "Unknown",
                "Sudo privilege separation & least-privilege enforcement",
            ),
        ]

    controls: List[Dict[str, str]] = []
    for name, raw_val, detail in specs:
        state = _control_state(
            raw_val
            if name != "Administrative Access Policy"
            else ("Enforced" if raw_val == "Least-Privilege" else ("Unknown" if raw_val == "Unknown" else "Excessive Privileges"))
        )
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
    """Build Phase 1 core 7-control compliance checklist."""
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


def build_policy_evaluations(record: Dict[str, Any], policy: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evaluate an endpoint against all 8 configurable security policy rules."""
    controls_cfg = policy.get("controls", {})
    evaluations: List[Dict[str, Any]] = []

    for key, label, field_name, desc in POLICY_CONTROL_CATALOG:
        enforced = bool(controls_cfg.get(key, True))
        raw_val = record.get(field_name)
        display_status = str(raw_val) if raw_val is not None and str(raw_val).strip() else "Unknown"

        if key == "admin_privileges":
            base_state = _admin_privilege_state(raw_val)
        else:
            base_state = _control_state(raw_val)

        if base_state == "not_applicable":
            policy_state = "not_applicable"
        elif not enforced:
            policy_state = "waived"
        else:
            policy_state = base_state

        evaluations.append(
            {
                "control_key": key,
                "label": label,
                "enforced": enforced,
                "observed_status": display_status,
                "state": policy_state,
                "underlying_state": base_state,
                "description": desc,
            }
        )

    return evaluations


def evaluate_endpoint_posture(
    record: Dict[str, Any],
    reference_now: Optional[datetime] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate compliance, explainable normalized 0-100 risk breakdown, and recommendations.

    Handling of Unknown vs Not Applicable / Policy-Waived controls:
    - 'Not Applicable' and policy-waived controls are excluded from both compliance denominators
      and applicable risk factor weight denominators (zero-division safe).
    - 'Unknown' telemetry stays inside applicable scope as unverified risk and contributes an
      explicit uncertainty penalty (`unknown_penalty_ratio`, default 0.5x of factor weight),
      tracked separately from confirmed control failures.
    """
    active_policy = policy or default_policy_config()
    now = reference_now or datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)

    checklist = build_compliance_checklist(record)
    os_controls = build_os_controls(record)
    policy_evals = build_policy_evaluations(record, active_policy)

    # Keep Phase 1 compliance checklist fields while honoring custom policy controls when customized
    if policy is None:
        applicable_items = [item for item in checklist if item["state"] != "not_applicable"]
        passed_cnt = sum(1 for item in applicable_items if item["state"] == "pass")
        unknown_cnt = sum(1 for item in applicable_items if item["state"] == "unknown")
    else:
        applicable_items = [item for item in policy_evals if item["state"] not in {"not_applicable", "waived"}]
        passed_cnt = sum(1 for item in applicable_items if item["state"] == "pass")
        unknown_cnt = sum(1 for item in applicable_items if item["state"] == "unknown")

    if len(applicable_items) == 0:
        compliance_pct = 0.0
    else:
        compliance_pct = round((passed_cnt / len(applicable_items)) * 100.0, 1)

    policy_applicable = [item for item in policy_evals if item["state"] not in {"not_applicable", "waived"}]
    policy_passed = sum(1 for item in policy_applicable if item["state"] == "pass")
    policy_violations = sum(1 for item in policy_applicable if item["state"] in {"fail", "unknown"})
    policy_compliance_pct = round((policy_passed / len(policy_applicable)) * 100.0, 1) if policy_applicable else 100.0

    # Parse telemetry staleness using configured threshold
    inactive_threshold = int(active_policy.get("inactive_threshold_days", INACTIVE_DAYS_THRESHOLD))
    days_inactive = 0
    is_inactive = False
    checkin_valid = False
    last_raw = record.get("last_checkin")
    if last_raw:
        try:
            dt = datetime.fromisoformat(str(last_raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            days_inactive = max(0, (now - dt).days)
            is_inactive = days_inactive >= inactive_threshold
            checkin_valid = True
        except ValueError:
            checkin_valid = False

    # Explainable Weighted Risk Engine (normalized 0-100)
    raw_weights = {
        k: max(0.0, float(active_policy.get("weights", {}).get(k, DEFAULT_RISK_WEIGHTS[k])))
        for k in DEFAULT_RISK_WEIGHTS
    }
    raw_weight_sum = sum(raw_weights.values())
    norm_weights = {
        k: ((w / raw_weight_sum) * 100.0 if raw_weight_sum > 0 else 0.0)
        for k, w in raw_weights.items()
    }

    treat_unknown = bool(active_policy.get("treat_unknown_as_risk", True))
    unknown_ratio = max(0.0, min(1.0, float(active_policy.get("unknown_penalty_ratio", 0.5))))
    controls_cfg = active_policy.get("controls", {})

    av_state = _control_state(record.get("antivirus_status"))
    fw_state = _control_state(record.get("firewall_status"))
    enc_state = _control_state(record.get("disk_encryption_status"))
    patch_state = _control_state(record.get("patch_status"))
    lock_state = _control_state(record.get("screen_lock_status"))
    usb_state = _control_state(record.get("removable_media_policy"))
    admin_state = _admin_privilege_state(record.get("admin_privilege"))
    stale_state = "fail" if is_inactive else ("pass" if checkin_valid else "unknown")

    factor_observations: List[Tuple[str, str, bool, str]] = [
        ("missing_patches", patch_state, bool(controls_cfg.get("os_updates", True)), f"Patch status: {record.get('patch_status') or 'Unknown'}"),
        ("disabled_antivirus", av_state, bool(controls_cfg.get("antivirus_protection", True)), f"Antivirus status: {record.get('antivirus_status') or 'Unknown'}"),
        ("disabled_firewall", fw_state, bool(controls_cfg.get("firewall_status", True)), f"Firewall status: {record.get('firewall_status') or 'Unknown'}"),
        ("missing_disk_encryption", enc_state, bool(controls_cfg.get("disk_encryption", True)), f"Disk encryption: {record.get('disk_encryption_status') or 'Unknown'}"),
        ("excessive_privileges", admin_state, bool(controls_cfg.get("admin_privileges", True)), f"Privilege level: {record.get('admin_privilege') or 'Unknown'}"),
        ("inactive_checkin", stale_state, True, f"Last check-in: {days_inactive}d ago (threshold {inactive_threshold}d)" if checkin_valid else "Last check-in timestamp unverified"),
        ("screen_lock_violation", lock_state, bool(controls_cfg.get("screen_lock", True)), f"Screen lock: {record.get('screen_lock_status') or 'Unknown'}"),
        ("removable_media_violation", usb_state, bool(controls_cfg.get("removable_media", True)), f"Removable media: {record.get('removable_media_policy') or 'Unknown'}"),
    ]

    applicable_weight_sum = 0.0
    factor_entries: List[Dict[str, Any]] = []

    for fkey, obs_state, policy_enforced, evidence_txt in factor_observations:
        label, _pol_key, desc = RISK_FACTOR_META[fkey]
        cfg_weight = round(norm_weights[fkey], 1)

        if obs_state == "not_applicable":
            eff_status = "not_applicable"
            included = False
            raw_earned = 0.0
            severity = "Informational"
        elif not policy_enforced:
            eff_status = "waived"
            included = False
            raw_earned = 0.0
            severity = "Informational"
        else:
            included = cfg_weight > 0.0
            if obs_state == "fail":
                eff_status = "fail"
                raw_earned = cfg_weight
                severity = "Critical" if cfg_weight >= 20 else ("High" if cfg_weight >= 12 else "Medium")
            elif obs_state == "unknown":
                eff_status = "unknown"
                raw_earned = cfg_weight * unknown_ratio if treat_unknown else 0.0
                severity = "Medium" if cfg_weight >= 12 else "Low"
            else:
                eff_status = "pass"
                raw_earned = 0.0
                severity = "Minimal"

        if included:
            applicable_weight_sum += cfg_weight

        factor_entries.append(
            {
                "factor_key": fkey,
                "label": label,
                "description": desc,
                "configured_weight_pct": cfg_weight,
                "status": eff_status,
                "included_in_denominator": included,
                "raw_earned": raw_earned,
                "severity": severity,
                "evidence": evidence_txt,
            }
        )

    confirmed_points = 0.0
    unknown_points = 0.0
    risk_factors: List[Dict[str, Any]] = []
    breakdown_factors: List[Dict[str, Any]] = []

    for entry in factor_entries:
        if applicable_weight_sum > 0 and entry["included_in_denominator"]:
            norm_contrib = round((entry["raw_earned"] / applicable_weight_sum) * 100.0, 1)
            eff_weight = round((entry["configured_weight_pct"] / applicable_weight_sum) * 100.0, 1)
        else:
            norm_contrib = 0.0
            eff_weight = 0.0

        if entry["status"] == "fail":
            confirmed_points += norm_contrib
        elif entry["status"] == "unknown":
            unknown_points += norm_contrib

        breakdown_factors.append(
            {
                "factor_key": entry["factor_key"],
                "label": entry["label"],
                "configured_weight_pct": entry["configured_weight_pct"],
                "effective_weight_pct": eff_weight,
                "status": entry["status"],
                "contribution_points": norm_contrib,
                "severity": entry["severity"],
                "evidence": entry["evidence"],
                "description": entry["description"],
            }
        )

        if norm_contrib > 0.0:
            risk_factors.append(
                {
                    "factor": entry["label"] if entry["status"] == "fail" else f"{entry['label']} (Unknown Telemetry)",
                    "severity": entry["severity"],
                    "points": norm_contrib,
                    "detail": entry["evidence"],
                }
            )

    risk_score = min(100.0, round(confirmed_points + unknown_points, 1))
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
    if core_failures >= 2 or (av_state == "fail" and bool(controls_cfg.get("antivirus_protection", True))):
        protection_status = "Critical Exposure"
    elif core_failures == 1 or core_unknowns >= 1 or (patch_state == "fail" and bool(controls_cfg.get("os_updates", True))):
        protection_status = "At Risk"
    else:
        protection_status = "Protected"

    pass_bar = float(active_policy.get("compliance_pass_threshold", 85.0))
    partial_bar = max(40.0, pass_bar - 20.0)
    effective_comp = compliance_pct if policy is None else policy_compliance_pct
    if len(applicable_items) == 0 or effective_comp < partial_bar or core_failures >= 1:
        compliance_status = "Non-Compliant"
    elif effective_comp < pass_bar or unknown_cnt > 0:
        compliance_status = "Partially Compliant"
    else:
        compliance_status = "Compliant"

    # Tailored defensive recommendations
    recommendations: List[str] = []
    os_label = record.get("operating_system", "OS")
    if av_state != "pass" and bool(controls_cfg.get("antivirus_protection", True)):
        recommendations.append(
            f"Enable real-time {'Microsoft Defender' if os_label == 'Windows' else 'endpoint anti-malware/EDR'} and verify signature currency."
        )
    if enc_state != "pass" and bool(controls_cfg.get("disk_encryption", True)):
        enc_tool = "BitLocker + TPM" if os_label == "Windows" else ("FileVault" if os_label == "macOS" else "LUKS2 full-disk encryption")
        recommendations.append(f"Enforce {enc_tool} and escrow recovery keys safely via simulated MDM policy.")
    if fw_state != "pass" and bool(controls_cfg.get("firewall_status", True)):
        recommendations.append("Enable host-based firewall enforcement and restrict unneeded inbound ports.")
    if (patch_state != "pass" and bool(controls_cfg.get("os_updates", True))) or (
        _control_state(record.get("auto_update_status")) != "pass" and bool(controls_cfg.get("auto_updates", True))
    ):
        recommendations.append("Apply overdue OS security patches and enable automated security update rings.")
    if admin_state == "fail" and bool(controls_cfg.get("admin_privileges", True)):
        recommendations.append("Transition interactive users to Standard User accounts and apply Just-In-Time (JIT) privilege elevation.")
    if is_inactive:
        recommendations.append("Verify device asset status; quarantine or decommission stale corporate hardware beyond SLA check-in threshold.")
    if unknown_cnt > 0:
        recommendations.append("Investigate 'Unknown' telemetry sensors to ensure health check-ins are reporting accurately.")
    if not recommendations:
        recommendations.append("Maintain baseline configuration monitoring and continuous 24-hour policy attestation.")

    risk_breakdown = {
        "normalized_score": risk_score,
        "risk_level": risk_level,
        "confirmed_risk_points": round(confirmed_points, 1),
        "unknown_risk_points": round(unknown_points, 1),
        "applicable_weight_sum": round(applicable_weight_sum, 1),
        "unknown_penalty_ratio": unknown_ratio if treat_unknown else 0.0,
        "not_applicable_count": sum(1 for item in breakdown_factors if item["status"] == "not_applicable"),
        "waived_count": sum(1 for item in breakdown_factors if item["status"] == "waived"),
        "unknown_count": sum(1 for item in breakdown_factors if item["status"] == "unknown"),
        "fail_count": sum(1 for item in breakdown_factors if item["status"] == "fail"),
        "pass_count": sum(1 for item in breakdown_factors if item["status"] == "pass"),
        "experimental_model_notice": EXPERIMENTAL_MODEL_NOTICE,
        "profile_name": active_policy.get("profile_name", "Standard Enterprise"),
        "factors": breakdown_factors,
    }

    return {
        **record,
        "days_inactive": days_inactive,
        "is_inactive": is_inactive,
        "compliance_percentage": effective_comp,
        "policy_compliance_percentage": policy_compliance_pct,
        "policy_violations": policy_violations,
        "applicable_checks": len(applicable_items),
        "passed_checks": passed_cnt,
        "unknown_checks": unknown_cnt,
        "compliance_status": compliance_status,
        "protection_status": protection_status,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "os_controls": os_controls,
        "compliance_checklist": checklist,
        "policy_evaluations": policy_evals,
        "risk_factors": risk_factors,
        "risk_breakdown": risk_breakdown,
        "recommendations": recommendations,
    }


def _generate_synthetic_raw_dataset(
    seed: int = SIMULATED_SEED,
    count: int = TOTAL_SIMULATED_ENDPOINTS,
) -> List[Dict[str, Any]]:
    """Deterministically generate raw synthetic attributes for 150 enterprise endpoints."""
    rng = random.Random(seed)
    base_now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    raw_records: List[Dict[str, Any]] = []

    profile_pool = ["Windows"] * 69 + ["macOS"] * 42 + ["Linux"] * 21 + ["Server"] * 18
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

        roll = rng.random()
        online = rng.random() > 0.14
        stale_days = rng.randint(15, 42) if (not online and rng.random() < 0.55) else rng.randint(0, 5)
        last_checkin_dt = base_now - timedelta(days=stale_days, hours=rng.randint(0, 23), minutes=rng.randint(0, 59))

        if roll < 0.64:
            av, fw, enc, patch, auto_upd = "Protected", "Enabled", "Encrypted", "Up to Date", "Enabled"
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
            enc, patch, auto_upd = "Disabled", "Outdated", "Disabled"
            lock = "Not Applicable" if kind == "Server" else "Disabled"
            usb = "Not Applicable" if kind == "Server" else "Unrestricted"
            gk = "Disabled" if actual_os == "macOS" else "Not Applicable"
            admin_priv = "Root / Domain Admin" if kind == "Server" else "Local Admin Enabled"
        else:
            av = "Unknown" if rng.random() < 0.5 else "Protected"
            fw = "Unknown"
            enc = "Unknown" if rng.random() < 0.6 else "Encrypted"
            patch = "Unknown"
            auto_upd = "Unknown"
            lock = "Not Applicable" if kind == "Server" else "Unknown"
            usb = "Not Applicable" if kind == "Server" else "Restricted"
            gk = "Unknown" if actual_os == "macOS" else "Not Applicable"
            admin_priv = "Standard User"

        raw_records.append(
            {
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
        )

    return raw_records


def _build_events_and_evaluate(
    raw_records: List[Dict[str, Any]],
    policy: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Evaluate raw endpoint records under a policy and attach synthetic security events."""
    base_now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    endpoints: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []

    for idx, raw_ep in enumerate(raw_records):
        ep_num = idx + 1
        evaluated = evaluate_endpoint_posture(raw_ep, reference_now=base_now, policy=policy)
        ep_events: List[Dict[str, Any]] = []
        if evaluated["risk_factors"]:
            for f_idx, rf in enumerate(evaluated["risk_factors"][:3]):
                ev_dt = base_now - timedelta(hours=(ep_num * 3 + f_idx * 7) % 160)
                ev = {
                    "event_id": f"EVT-{ep_num:04d}-{f_idx + 1}",
                    "endpoint_id": raw_ep["endpoint_id"],
                    "hostname": raw_ep["hostname"],
                    "department": raw_ep["department"],
                    "operating_system": raw_ep["operating_system"],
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
                "endpoint_id": raw_ep["endpoint_id"],
                "hostname": raw_ep["hostname"],
                "department": raw_ep["department"],
                "operating_system": raw_ep["operating_system"],
                "severity": "Informational",
                "title": "Scheduled Compliance Attestation Passed",
                "detail": "All applicable endpoint protection controls reported healthy.",
                "timestamp": raw_ep["last_checkin"],
            }
            ep_events.append(ev)

        evaluated["recent_events"] = ep_events
        endpoints.append(evaluated)

    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return endpoints, events


def _generate_synthetic_dataset(
    seed: int = SIMULATED_SEED,
    count: int = TOTAL_SIMULATED_ENDPOINTS,
    policy: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Deterministically generate and evaluate 150 synthetic endpoints and recent security events."""
    raw = _generate_synthetic_raw_dataset(seed=seed, count=count)
    return _build_events_and_evaluate(raw, policy=policy)


_IMMUTABLE_BASELINE_RAW: Tuple[Dict[str, Any], ...] = tuple(_generate_synthetic_raw_dataset())


class EndpointSimulationManager:
    """Thread-safe in-memory Phase 2 Policy & Remediation Simulation State Manager.

    Guarantees that `_IMMUTABLE_BASELINE_RAW` is never mutated: simulated remediations
    live purely as sparse overlays (`remediation_overrides`) with a full undo stack.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.policy: Dict[str, Any] = default_policy_config()
        self.remediation_overrides: Dict[str, Dict[str, Any]] = {}
        self.undo_stack: List[Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]] = []
        self.history: List[Dict[str, Any]] = []

    def reset_all(self) -> None:
        """Reset both active policy and simulated remediations to factory Standard Enterprise baseline."""
        with self._lock:
            self.policy = default_policy_config()
            self.remediation_overrides = {}
            self.undo_stack = []
            self.history = []

    def reset_remediations(self) -> None:
        """Clear all simulated remediations while keeping the configured policy."""
        with self._lock:
            self.remediation_overrides = {}
            self.undo_stack = []
            self.history = []

    def get_policy(self) -> Dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self.policy)

    def apply_profile(self, profile_id: str) -> Dict[str, Any]:
        if profile_id not in POLICY_PROFILES:
            raise ValueError(f"Unknown policy profile '{profile_id}'.")
        with self._lock:
            self.policy = copy.deepcopy(POLICY_PROFILES[profile_id])
            return copy.deepcopy(self.policy)

    def update_policy(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            next_policy = copy.deepcopy(self.policy)
            if "controls" in updates and isinstance(updates["controls"], dict):
                for key in next_policy["controls"]:
                    if key in updates["controls"]:
                        next_policy["controls"][key] = bool(updates["controls"][key])

            if "weights" in updates and isinstance(updates["weights"], dict):
                for key in next_policy["weights"]:
                    if key in updates["weights"]:
                        next_policy["weights"][key] = max(0.0, min(100.0, float(updates["weights"][key])))

            if "inactive_threshold_days" in updates and updates["inactive_threshold_days"] is not None:
                next_policy["inactive_threshold_days"] = max(1, min(90, int(updates["inactive_threshold_days"])))

            if "compliance_pass_threshold" in updates and updates["compliance_pass_threshold"] is not None:
                next_policy["compliance_pass_threshold"] = max(50.0, min(100.0, float(updates["compliance_pass_threshold"])))

            if "treat_unknown_as_risk" in updates and updates["treat_unknown_as_risk"] is not None:
                next_policy["treat_unknown_as_risk"] = bool(updates["treat_unknown_as_risk"])

            if "unknown_penalty_ratio" in updates and updates["unknown_penalty_ratio"] is not None:
                next_policy["unknown_penalty_ratio"] = max(0.0, min(1.0, float(updates["unknown_penalty_ratio"])))

            # Detect whether updated config still matches a named preset or is custom
            matched_profile = "custom"
            matched_name = "Custom Policy Profile"
            for pid, pdata in POLICY_PROFILES.items():
                if (
                    pdata["controls"] == next_policy["controls"]
                    and pdata["weights"] == next_policy["weights"]
                    and pdata["inactive_threshold_days"] == next_policy["inactive_threshold_days"]
                    and float(pdata["compliance_pass_threshold"]) == float(next_policy["compliance_pass_threshold"])
                    and bool(pdata["treat_unknown_as_risk"]) == bool(next_policy["treat_unknown_as_risk"])
                ):
                    matched_profile = pid
                    matched_name = pdata["profile_name"]
                    break

            next_policy["profile_id"] = matched_profile
            next_policy["profile_name"] = matched_name
            self.policy = next_policy
            return copy.deepcopy(self.policy)

    def _evaluated_pairs(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
        """Evaluate baseline AND overlayed simulated fleet under current active policy."""
        with self._lock:
            pol = copy.deepcopy(self.policy)
            overrides = copy.deepcopy(self.remediation_overrides)

        baseline_raw = [copy.deepcopy(r) for r in _IMMUTABLE_BASELINE_RAW]
        baseline_eval, _ = _build_events_and_evaluate(baseline_raw, policy=pol)

        sim_raw: List[Dict[str, Any]] = []
        for r in _IMMUTABLE_BASELINE_RAW:
            merged = copy.deepcopy(r)
            ep_ov = overrides.get(merged["endpoint_id"])
            if ep_ov:
                merged.update(ep_ov)
            sim_raw.append(merged)

        sim_eval, sim_events = _build_events_and_evaluate(sim_raw, policy=pol)

        # Attach baseline comparison attributes to each simulated endpoint
        for base_ep, sim_ep in zip(baseline_eval, sim_eval):
            ep_id = sim_ep["endpoint_id"]
            ov_fields = overrides.get(ep_id, {})
            sim_ep["baseline_risk_score"] = base_ep["risk_score"]
            sim_ep["baseline_compliance_percentage"] = base_ep["compliance_percentage"]
            sim_ep["baseline_policy_violations"] = base_ep["policy_violations"]
            sim_ep["is_simulated_remediated"] = bool(ov_fields)
            sim_ep["remediated_fields"] = sorted(ov_fields.keys())

        return baseline_eval, sim_eval, sim_events, pol

    def simulate_remediation(
        self,
        mode: str = "individual",
        actions: Optional[List[str]] = None,
        endpoint_ids: Optional[List[str]] = None,
        os_filter: str = "",
        department: str = "",
        only_non_compliant: bool = False,
        only_high_risk: bool = False,
    ) -> Dict[str, Any]:
        """Apply simulated remediation overlays non-destructively with undo snapshot."""
        req_actions = actions or ["remediate_all_applicable"]
        if "remediate_all_applicable" in req_actions:
            resolved_actions = list(REMEDIATION_ACTION_DEFS.keys())
        else:
            invalid = [a for a in req_actions if a not in REMEDIATION_ACTION_DEFS]
            if invalid:
                raise ValueError(f"Unsupported remediation action(s): {', '.join(invalid)}")
            resolved_actions = req_actions

        with self._lock:
            _, sim_eval, _, _ = self._evaluated_pairs()
            prev_overrides = copy.deepcopy(self.remediation_overrides)
            prev_history = copy.deepcopy(self.history)

            target_set = {e_id.strip().upper() for e_id in (endpoint_ids or []) if e_id.strip()}
            candidates: List[Dict[str, Any]] = []
            for ep in sim_eval:
                if mode == "individual":
                    if ep["endpoint_id"] in target_set:
                        candidates.append(ep)
                else:
                    if target_set and ep["endpoint_id"] not in target_set:
                        continue
                    if os_filter and ep["operating_system"].lower() != os_filter.lower():
                        continue
                    if department and ep["department"].lower() != department.lower():
                        continue
                    if only_non_compliant and ep["compliance_status"] == "Compliant":
                        continue
                    if only_high_risk and ep["risk_level"] not in {"Critical", "High"}:
                        continue
                    candidates.append(ep)

            changed_ids: List[str] = []
            for ep in candidates:
                ep_id = ep["endpoint_id"]
                cat = ep["device_category"]
                os_name = ep["operating_system"]
                ep_patch: Dict[str, Any] = dict(self.remediation_overrides.get(ep_id, {}))
                modified_this_ep = False

                for act_key in resolved_actions:
                    defn = REMEDIATION_ACTION_DEFS[act_key]
                    if cat in defn.get("skip_categories", set()):
                        continue
                    only_os = defn.get("only_os")
                    if only_os and os_name not in only_os:
                        continue

                    field = defn["field"]
                    current_val = ep_patch.get(field, ep.get(field))
                    if str(current_val) == "Not Applicable":
                        continue

                    if act_key == "enforce_least_privilege":
                        target_val = (
                            defn["target_value_server"]
                            if cat == "Server"
                            else defn["target_value_workstation"]
                        )
                    else:
                        target_val = defn["target_value"]

                    if current_val != target_val:
                        ep_patch[field] = target_val
                        modified_this_ep = True

                if modified_this_ep:
                    self.remediation_overrides[ep_id] = ep_patch
                    changed_ids.append(ep_id)

            if changed_ids:
                self.undo_stack.append((prev_overrides, prev_history))
                action_desc = (
                    "Full Applicable Hardening"
                    if "remediate_all_applicable" in req_actions
                    else ", ".join(REMEDIATION_ACTION_DEFS[a]["label"] for a in resolved_actions[:3])
                )
                scope_desc = (
                    f"{changed_ids[0]}" if mode == "individual" and len(changed_ids) == 1
                    else f"Bulk ({len(changed_ids)} endpoints)"
                )
                self.history.insert(
                    0,
                    {
                        "step_id": f"SIM-{len(self.history) + 1:03d}",
                        "mode": mode,
                        "action_summary": action_desc,
                        "scope": scope_desc,
                        "affected_count": len(changed_ids),
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    },
                )

            return self.get_remediation_comparison()

    def undo_last(self) -> Dict[str, Any]:
        with self._lock:
            if self.undo_stack:
                prev_overrides, prev_history = self.undo_stack.pop()
                self.remediation_overrides = prev_overrides
                self.history = prev_history
            return self.get_remediation_comparison()

    def get_remediation_comparison(self) -> Dict[str, Any]:
        """Compute full Before vs After fleet comparison metrics and per-device diffs."""
        baseline_eval, sim_eval, _, pol = self._evaluated_pairs()
        before = _summarize_fleet(baseline_eval)
        after = _summarize_fleet(sim_eval)

        deltas = {
            "avg_risk_score_delta": round(after["avg_risk_score"] - before["avg_risk_score"], 1),
            "avg_compliance_pct_delta": round(after["avg_compliance_pct"] - before["avg_compliance_pct"], 1),
            "total_violations_delta": after["total_policy_violations"] - before["total_policy_violations"],
            "critical_devices_delta": after["critical_devices"] - before["critical_devices"],
            "high_risk_devices_delta": after["high_risk_endpoints"] - before["high_risk_endpoints"],
            "compliant_devices_delta": after["compliant_devices"] - before["compliant_devices"],
        }

        modified_diffs: List[Dict[str, Any]] = []
        for base_ep, sim_ep in zip(baseline_eval, sim_eval):
            if sim_ep.get("is_simulated_remediated"):
                modified_diffs.append(
                    {
                        "endpoint_id": sim_ep["endpoint_id"],
                        "hostname": sim_ep["hostname"],
                        "department": sim_ep["department"],
                        "operating_system": sim_ep["operating_system"],
                        "before_risk_score": base_ep["risk_score"],
                        "after_risk_score": sim_ep["risk_score"],
                        "risk_reduction": round(base_ep["risk_score"] - sim_ep["risk_score"], 1),
                        "before_compliance_pct": base_ep["compliance_percentage"],
                        "after_compliance_pct": sim_ep["compliance_percentage"],
                        "before_violations": base_ep["policy_violations"],
                        "after_violations": sim_ep["policy_violations"],
                        "remediated_fields": sim_ep.get("remediated_fields", []),
                    }
                )
        modified_diffs.sort(key=lambda d: (-d["risk_reduction"], d["endpoint_id"]))

        with self._lock:
            can_undo = len(self.undo_stack) > 0
            undo_depth = len(self.undo_stack)
            history_copy = copy.deepcopy(self.history[:20])

        return {
            "simulated_label": SIMULATED_LABEL,
            "experimental_model_notice": EXPERIMENTAL_MODEL_NOTICE,
            "active_profile_name": pol["profile_name"],
            "simulation_active": len(modified_diffs) > 0,
            "remediated_endpoints_count": len(modified_diffs),
            "can_undo": can_undo,
            "undo_depth": undo_depth,
            "before": before,
            "after": after,
            "deltas": deltas,
            "modified_devices": modified_diffs,
            "history": history_copy,
        }


SIMULATION_MANAGER = EndpointSimulationManager()


def _summarize_fleet(endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(endpoints)
    if total == 0:
        return {
            "total_endpoints": 0,
            "avg_risk_score": 0.0,
            "avg_compliance_pct": 0.0,
            "total_policy_violations": 0,
            "critical_devices": 0,
            "high_risk_endpoints": 0,
            "compliant_devices": 0,
            "partially_compliant_devices": 0,
            "non_compliant_devices": 0,
            "overall_security_score": 0.0,
        }
    avg_risk = round(sum(e["risk_score"] for e in endpoints) / total, 1)
    avg_comp = round(sum(e["compliance_percentage"] for e in endpoints) / total, 1)
    violations = sum(int(e.get("policy_violations", 0)) for e in endpoints)
    critical = sum(1 for e in endpoints if e["risk_level"] == "Critical")
    high_risk = sum(1 for e in endpoints if e["risk_level"] in {"Critical", "High"})
    compliant = sum(1 for e in endpoints if e["compliance_status"] == "Compliant")
    partial = sum(1 for e in endpoints if e["compliance_status"] == "Partially Compliant")
    non_comp = sum(1 for e in endpoints if e["compliance_status"] == "Non-Compliant")
    overall = round(max(0.0, min(100.0, (avg_comp * 0.6) + ((100.0 - avg_risk) * 0.4))), 1)
    return {
        "total_endpoints": total,
        "avg_risk_score": avg_risk,
        "avg_compliance_pct": avg_comp,
        "total_policy_violations": violations,
        "critical_devices": critical,
        "high_risk_endpoints": high_risk,
        "compliant_devices": compliant,
        "partially_compliant_devices": partial,
        "non_compliant_devices": non_comp,
        "overall_security_score": overall,
    }


def get_simulated_endpoints(use_active_simulation: bool = True) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return the 150 simulated endpoints evaluated under active policy/remediation overlays."""
    if not use_active_simulation:
        return _generate_synthetic_dataset()
    _, sim_eval, sim_events, _ = SIMULATION_MANAGER._evaluated_pairs()
    return sim_eval, sim_events


def compute_endpoint_compliance_dashboard(
    search: str = "",
    os_filter: str = "",
    department: str = "",
    compliance: str = "",
    page: int = 1,
    page_size: int = 15,
) -> Dict[str, Any]:
    """Return full Phase 2 Device Compliance Dashboard payload (policy matrix + before/after + table)."""
    baseline_eval, sim_eval, _, pol = SIMULATION_MANAGER._evaluated_pairs()
    remediation_summary = SIMULATION_MANAGER.get_remediation_comparison()

    # Build 8-control matrix from evaluated fleet
    control_matrix: List[Dict[str, Any]] = []
    for c_key, label, _field, desc in POLICY_CONTROL_CATALOG:
        enforced = bool(pol["controls"].get(c_key, True))
        pass_cnt = fail_cnt = unk_cnt = na_cnt = waived_cnt = 0
        for ep in sim_eval:
            ev = next((p for p in ep["policy_evaluations"] if p["control_key"] == c_key), None)
            if not ev:
                continue
            st = ev["state"]
            if st == "pass":
                pass_cnt += 1
            elif st == "fail":
                fail_cnt += 1
            elif st == "unknown":
                unk_cnt += 1
            elif st == "not_applicable":
                na_cnt += 1
            elif st == "waived":
                waived_cnt += 1

        app_cnt = pass_cnt + fail_cnt + unk_cnt
        pass_rate = round((pass_cnt / app_cnt) * 100.0, 1) if app_cnt > 0 else 100.0
        control_matrix.append(
            {
                "control_key": c_key,
                "label": label,
                "description": desc,
                "enforced": enforced,
                "passing_count": pass_cnt,
                "failing_count": fail_cnt,
                "unknown_count": unk_cnt,
                "not_applicable_count": na_cnt,
                "waived_count": waived_cnt,
                "applicable_count": app_cnt,
                "violation_count": fail_cnt + unk_cnt,
                "pass_rate_pct": pass_rate,
            }
        )

    # Department comparison under current policy & simulation
    dept_breakdown: List[Dict[str, Any]] = []
    for dept in DEPARTMENTS:
        sim_rows = [e for e in sim_eval if e["department"] == dept]
        base_rows = [e for e in baseline_eval if e["department"] == dept]
        d_total = len(sim_rows)
        if d_total == 0:
            continue
        dept_breakdown.append(
            {
                "department": dept,
                "device_count": d_total,
                "avg_compliance_pct": round(sum(r["compliance_percentage"] for r in sim_rows) / d_total, 1),
                "baseline_avg_compliance_pct": round(sum(r["compliance_percentage"] for r in base_rows) / d_total, 1),
                "avg_risk_score": round(sum(r["risk_score"] for r in sim_rows) / d_total, 1),
                "violations": sum(int(r["policy_violations"]) for r in sim_rows),
                "compliant_count": sum(1 for r in sim_rows if r["compliance_status"] == "Compliant"),
            }
        )

    devices_page = query_endpoints(
        endpoints=sim_eval,
        search=search,
        os_filter=os_filter,
        department=department,
        compliance=compliance,
        sort_by="risk_score",
        sort_dir="desc",
        page=page,
        page_size=page_size,
    )

    return {
        "simulated_label": SIMULATED_LABEL,
        "experimental_model_notice": EXPERIMENTAL_MODEL_NOTICE,
        "active_policy": pol,
        "remediation_summary": remediation_summary,
        "control_matrix": control_matrix,
        "department_breakdown": dept_breakdown,
        "devices": devices_page,
    }


def get_policy_manager_state() -> Dict[str, Any]:
    """Return active policy, all 4 preset profiles, catalog metadata, and live fleet impact."""
    _, sim_eval, _, pol = SIMULATION_MANAGER._evaluated_pairs()
    summary = _summarize_fleet(sim_eval)
    return {
        "simulated_label": SIMULATED_LABEL,
        "experimental_model_notice": EXPERIMENTAL_MODEL_NOTICE,
        "active_policy": pol,
        "profiles": list(POLICY_PROFILES.values()),
        "control_catalog": [
            {"key": key, "label": label, "field": field, "description": desc}
            for key, label, field, desc in POLICY_CONTROL_CATALOG
        ],
        "weight_catalog": [
            {"key": k, "label": RISK_FACTOR_META[k][0], "default_weight": DEFAULT_RISK_WEIGHTS[k], "description": RISK_FACTOR_META[k][2]}
            for k in DEFAULT_RISK_WEIGHTS
        ],
        "fleet_impact": summary,
    }


def compute_endpoint_overview(
    endpoints: Optional[List[Dict[str, Any]]] = None,
    events: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Dynamically calculate all Endpoint Overview statistics from the dataset."""
    if endpoints is None or events is None:
        endpoints, events = get_simulated_endpoints()

    total = len(endpoints)
    if total == 0:
        return {
            "simulated_label": SIMULATED_LABEL,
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

    os_colors = {"Windows": "#38BDF8", "macOS": "#A78BFA", "Linux": "#34D399"}
    os_counts: Dict[str, int] = {}
    for e in endpoints:
        os_counts[e["operating_system"]] = os_counts.get(e["operating_system"], 0) + 1
    os_distribution = [
        {"name": name, "value": cnt, "color": os_colors.get(name, "#94A3B8")}
        for name, cnt in sorted(os_counts.items(), key=lambda kv: -kv[1])
    ]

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
            progress_offset = -(day_offset / 29.0) * 6.5 + rng_trend.uniform(-1.1, 1.1)
            rate = round(max(0.0, min(100.0, current_compliant_rate + progress_offset)), 1)
            avg_c = round(max(0.0, min(100.0, avg_comp + progress_offset * 0.7)), 1)
        trend_30d.append(
            {
                "date": day_dt.strftime("%b %d"),
                "compliant_pct": rate,
                "avg_compliance_pct": avg_c,
            }
        )

    dept_comp: List[Dict[str, Any]] = []
    seen_depts = sorted({e["department"] for e in endpoints}, key=lambda d: DEPARTMENTS.index(d) if d in DEPARTMENTS else 99)
    for d in seen_depts:
        rows = [e for e in endpoints if e["department"] == d]
        d_total = len(rows)
        dept_comp.append(
            {
                "department": d,
                "device_count": d_total,
                "avg_compliance_pct": round(sum(r["compliance_percentage"] for r in rows) / d_total, 1),
                "avg_risk_score": round(sum(r["risk_score"] for r in rows) / d_total, 1),
                "high_risk_count": sum(1 for r in rows if r["risk_level"] in {"Critical", "High"}),
            }
        )

    attention = sorted(
        [e for e in endpoints if e["compliance_status"] != "Compliant" or e["risk_score"] >= 35],
        key=lambda e: (-e["risk_score"], e["compliance_percentage"], e["endpoint_id"]),
    )[:8]

    return {
        "simulated_label": SIMULATED_LABEL,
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
        "policy_violations": lambda r: r.get("policy_violations", 0),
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
        "simulated_label": SIMULATED_LABEL,
        "total": total,
        "page": safe_page,
        "page_size": safe_size,
        "total_pages": total_pages,
        "items": items,
    }
