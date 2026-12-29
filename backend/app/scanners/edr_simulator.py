"""Phase 3: Simulated Endpoint Detection and Response (EDR) & Alert Correlation Engine.

Security & Educational Boundaries:
- Generates 540 reproducible fictional security events across the 150 simulated endpoints.
- Performs purely in-memory correlation, duplicate alert suppression, Kanban state machine
  validation, virtual isolation/quarantine overlays, and educational attack-chain playback.
- Zero real OS commands, zero network isolation, zero real files/devices affected.
"""

from __future__ import annotations

import copy
import random
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.scanners.endpoint_simulator import (
    _IMMUTABLE_BASELINE_RAW,
    DEPARTMENTS,
    SIMULATED_LABEL,
    get_simulated_endpoints,
)

EDR_SEED = 20260303
TOTAL_SYNTHETIC_EVENTS = 540
BASE_EDR_NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)

EDR_DISCLAIMER = (
    "Educational Simulation Only: Synthetic EDR alerts, correlation incidents, virtual host "
    "isolation, and quarantine actions run inside VulnScope's isolated fictional model. No real "
    "devices, telemetry agents, networks, or OS processes are inspected or modified."
)

ALERT_CATEGORIES = [
    "Malware detection",
    "Suspicious user activity",
    "Unauthorized software installation",
    "Unusual authentication activity",
    "Disabled security controls",
    "Unapproved USB device connection",
    "Suspicious file modification",
    "Data protection policy violations",
]

CORRELATION_GROUPS: Dict[str, str] = {
    "Malware detection": "execution_tamper",
    "Suspicious file modification": "execution_tamper",
    "Unauthorized software installation": "execution_tamper",
    "Unusual authentication activity": "identity_evasion",
    "Suspicious user activity": "identity_evasion",
    "Disabled security controls": "identity_evasion",
    "Unapproved USB device connection": "exfiltration_media",
    "Data protection policy violations": "exfiltration_media",
}

INCIDENT_STATUSES = ["New", "Investigating", "Contained", "Remediated", "Closed"]

VALID_INCIDENT_TRANSITIONS: Dict[str, List[str]] = {
    "New": ["Investigating", "Closed"],
    "Investigating": ["Contained", "Remediated", "Closed", "New"],
    "Contained": ["Remediated", "Investigating", "Closed"],
    "Remediated": ["Closed", "Contained", "Investigating"],
    "Closed": ["Investigating"],
}

ANALYST_ROSTER = [
    "S. Mercer (Tier-2 SOC)",
    "A. Nair (IR Lead)",
    "D. Kowalski (EDR Specialist)",
    "R. Alvarez (Threat Hunter)",
    "K. Patel (Endpoint Security)",
]

CATEGORY_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "Malware detection": {
        "weights": {"Critical": 0.35, "High": 0.45, "Medium": 0.20},
        "source_by_os": {
            "Windows": "Microsoft Defender EDR (Sim)",
            "macOS": "macOS XProtect / EndpointSecurity (Sim)",
            "Linux": "Linux Auditd / ClamAV Sim",
        },
        "samples": [
            ("ransom_precursor_bin", "Suspicious Trojan Dropper Blocked", "Simulated unsigned payload staged inside user temp path triggered behavioral heuristic.", "C:\\Users\\Temp\\invoice_updater.exe"),
            ("beacon_loader_mem", "In-Memory Shellcode Loader Heuristic", "Simulated reflective DLL injection signature observed on interactive session.", "/tmp/.cache_helper/libload.so"),
        ],
        "recommendation": "Isolate simulated host, quarantine suspect binary, and verify full AV/EDR scan completion.",
    },
    "Suspicious user activity": {
        "weights": {"Critical": 0.15, "High": 0.45, "Medium": 0.30, "Low": 0.10},
        "source_by_os": {
            "Windows": "Windows Script & Process Telemetry (Sim)",
            "macOS": "macOS Unified Log & Zsh Monitor (Sim)",
            "Linux": "Linux Auditd / eBPF Process Sim",
        },
        "samples": [
            ("encoded_powershell_exec", "Obfuscated Command Interpreter Invocation", "Simulated Base64-encoded scripting flags spawned from document productivity parent process.", "powershell.exe -EncodedCommand [SIMULATED]"),
            ("cron_persistence_edit", "Unexpected Scheduled Task / Cron Registration", "User context created an undocumented persistence task outside maintenance window.", "/etc/cron.d/telemetry_sync_sim"),
        ],
        "recommendation": "Review parent process execution tree, inspect scheduled persistence entries, and rotate session tokens.",
    },
    "Unauthorized software installation": {
        "weights": {"High": 0.30, "Medium": 0.50, "Low": 0.20},
        "source_by_os": {
            "Windows": "AppLocker / Winget Policy Monitor (Sim)",
            "macOS": "macOS Gatekeeper Telemetry (Sim)",
            "Linux": "Package Integrity Watcher (Sim)",
        },
        "samples": [
            ("unapproved_rmm_tool", "Unapproved Remote Monitoring Tool Executed", "Portable RMM executable outside approved enterprise software catalog launched.", "AnyDesk-Portable-Sim.exe"),
            ("unsigned_archive_app", "Unsigned Application Bundle Launched", "Application executed without valid notarized enterprise developer certificate.", "/Users/Shared/UnverifiedTunnel.app"),
        ],
        "recommendation": "Remove unapproved binary via simulated quarantine and enforce application allow-listing policy.",
    },
    "Unusual authentication activity": {
        "weights": {"Critical": 0.10, "High": 0.40, "Medium": 0.35, "Low": 0.15},
        "source_by_os": {
            "Windows": "Windows Security Event 4625/4624 Sim",
            "macOS": "PAM / Kerberos SSO Monitor (Sim)",
            "Linux": "SSHd & Sudo Auth Analyzer (Sim)",
        },
        "samples": [
            ("brute_force_burst", "Repeated Failed Interactive Logon Burst", "18 consecutive failed local/SMB logon attempts within 4 minutes followed by logon.", "LogonType=10 / Source=10.42.9.18 (Sim)"),
            ("mfa_fatigue_sudo", "Off-Hours Sudo / Elevation Prompt Anomaly", "Privilege escalation requested outside normal employee working hours.", "sudo -u root /usr/bin/env_sim"),
        ],
        "recommendation": "Verify logon origin with assigned user, revoke active tokens, and review least-privilege group membership.",
    },
    "Disabled security controls": {
        "weights": {"Critical": 0.30, "High": 0.50, "Medium": 0.20},
        "source_by_os": {
            "Windows": "Defender Tamper Protection Sim",
            "macOS": "MDM Configuration Profile Watcher (Sim)",
            "Linux": "Systemd Security Unit Monitor (Sim)",
        },
        "samples": [
            ("realtime_av_disabled", "Real-Time Antivirus Protection Disabled", "Endpoint real-time scanning service transitioned to disabled state.", "WinDefend / Simulated Service State"),
            ("host_firewall_stopped", "Host Firewall Rule Profile Stopped", "Host packet filter daemon disabled outside change control ticket.", "pfctl / ufw service (Sim)"),
        ],
        "recommendation": "Re-enable endpoint protection agent via MDM/EDR policy enforcement and inspect administrative escalation events.",
    },
    "Unapproved USB device connection": {
        "weights": {"High": 0.25, "Medium": 0.50, "Low": 0.25},
        "source_by_os": {
            "Windows": "Device Control USB Guard (Sim)",
            "macOS": "IOKit Removable Media Sensor (Sim)",
            "Linux": "Udev Mass-Storage Policy Sim",
        },
        "samples": [
            ("unencrypted_usb_mount", "Unapproved Mass-Storage USB Mounted", "Unencrypted consumer flash drive vendor ID mounted despite corporate media policy.", "USB\\VID_0781&PID_5583 (Simulated)"),
        ],
        "recommendation": "Apply removable media read/write restriction and inspect file copy telemetry for sensitive data transfer.",
    },
    "Suspicious file modification": {
        "weights": {"Critical": 0.25, "High": 0.45, "Medium": 0.25, "Low": 0.05},
        "source_by_os": {
            "Windows": "Sysmon FileCreate / Rename Monitor (Sim)",
            "macOS": "FSEvents Ransomware Guard (Sim)",
            "Linux": "Fanotify Sensitive Path Watcher (Sim)",
        },
        "samples": [
            ("mass_ext_rename", "Rapid Multi-File Extension Rename Pattern", "Simulated high-velocity file renames consistent with ransomware encryption staging.", "C:\\Users\\Docs\\*.locked_sim"),
            ("sensitive_acl_mod", "Critical Configuration / Credential File Modified", "Unexpected write operation detected on host privilege configuration file.", "/etc/sudoers.d/99-temp-sim"),
        ],
        "recommendation": "Simulate immediate host isolation to halt file modifications and restore impacted files from immutable snapshot.",
    },
    "Data protection policy violations": {
        "weights": {"High": 0.45, "Medium": 0.40, "Low": 0.15},
        "source_by_os": {
            "Windows": "Enterprise DLP Sensor (Sim)",
            "macOS": "Endpoint DLP Content Inspector (Sim)",
            "Linux": "Egress Staging Policy Monitor (Sim)",
        },
        "samples": [
            ("bulk_archive_staging", "Large Sensitive Archive Staged for Egress", "Simulated 420 MB encrypted archive containing finance/HR keywords copied to staging path.", "Q4_Payroll_Export_Sim.zip"),
        ],
        "recommendation": "Block egress channel, quarantine staged archive, and confirm business justification with department owner.",
    },
}

DEMO_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "ransomware_chain": {
        "scenario_id": "ransomware_chain",
        "title": "Scenario 1: Ransomware Precursor & Rapid File Encryption Chain",
        "description": (
            "Demonstrates a realistic simulated workstation attack progression: trojan dropper execution, "
            "Defender tamper attempt, obfuscated PowerShell, and rapid file-rename detection."
        ),
        "endpoint_id": "EP-0014",
        "steps": [
            {
                "step_index": 1,
                "category": "Malware detection",
                "severity": "High",
                "title": "[SIM DEMO] Invoice Dropper Binary Executed",
                "detail": "Fictional workstation opened simulated macro attachment spawning payload in AppData.",
                "artifact": "C:\\Users\\Temp\\q4_remittance_sim.exe",
                "signature_key": "demo_ransom_dropper",
                "detect_latency_min": 3,
            },
            {
                "step_index": 2,
                "category": "Disabled security controls",
                "severity": "Critical",
                "title": "[SIM DEMO] Antivirus Real-Time Shield Tamper Attempt",
                "detail": "Simulated script attempted to add global exclusion path and disable real-time protection.",
                "artifact": "WinDefend Policy Tamper (Sim)",
                "signature_key": "demo_ransom_tamper",
                "detect_latency_min": 2,
            },
            {
                "step_index": 3,
                "category": "Suspicious user activity",
                "severity": "High",
                "title": "[SIM DEMO] Encoded PowerShell Shadow-Copy Deletion Blocked",
                "detail": "Simulated script command attempted shadow storage manipulation and was flagged by EDR.",
                "artifact": "powershell.exe -enc VnVsblNjb3BlU2lt [SIMULATED]",
                "signature_key": "demo_ransom_ps",
                "detect_latency_min": 2,
            },
            {
                "step_index": 4,
                "category": "Suspicious file modification",
                "severity": "Critical",
                "title": "[SIM DEMO] Rapid Document Rename Burst Detected",
                "detail": "18 simulated documents renamed with .simlocked extension within 45 seconds.",
                "artifact": "C:\\Users\\Finance\\*.simlocked",
                "signature_key": "demo_ransom_rename",
                "detect_latency_min": 1,
            },
        ],
    },
    "usb_exfiltration": {
        "scenario_id": "usb_exfiltration",
        "title": "Scenario 2: Unauthorized USB Exfiltration Attempt",
        "description": (
            "Simulates unapproved removable media attachment, bulk sensitive file staging, and "
            "Endpoint DLP violation triggering automated correlation on a Marketing laptop."
        ),
        "endpoint_id": "EP-0004",
        "steps": [
            {
                "step_index": 1,
                "category": "Unapproved USB device connection",
                "severity": "Medium",
                "title": "[SIM DEMO] Unencrypted External USB Storage Mounted",
                "detail": "Simulated USB flash storage mounted without hardware encryption identifier.",
                "artifact": "/Volumes/NO_NAME_SIM (VID:0781)",
                "signature_key": "demo_usb_mount",
                "detect_latency_min": 4,
            },
            {
                "step_index": 2,
                "category": "Unauthorized software installation",
                "severity": "Medium",
                "title": "[SIM DEMO] Portable Archive Utility Executed",
                "detail": "Unsigned compression utility invoked to bundle confidential campaign assets.",
                "artifact": "/tmp/zip_batch_sim",
                "signature_key": "demo_usb_archiver",
                "detect_latency_min": 5,
            },
            {
                "step_index": 3,
                "category": "Data protection policy violations",
                "severity": "Critical",
                "title": "[SIM DEMO] Endpoint DLP Blocked Bulk Customer Export",
                "detail": "Simulated transfer of 350 MB synthetic customer directory archive to USB volume.",
                "artifact": "/Volumes/NO_NAME_SIM/CustomerExport_Sim.tar",
                "signature_key": "demo_usb_dlp",
                "detect_latency_min": 2,
            },
        ],
    },
    "auth_lateral": {
        "scenario_id": "auth_lateral",
        "title": "Scenario 3: Credential Brute-Force & Privileged Shell Escalation",
        "description": (
            "Simulates SSH password spray activity followed by off-hours sudo escalation and "
            "firewall modification attempt on a simulated Infrastructure Linux server."
        ),
        "endpoint_id": "EP-0081",
        "steps": [
            {
                "step_index": 1,
                "category": "Unusual authentication activity",
                "severity": "High",
                "title": "[SIM DEMO] SSH Failed Logon Burst Followed by Success",
                "detail": "24 failed SSH public-key/password probes from simulated lab range 10.99.4.12.",
                "artifact": "sshd[4120]: Failed password storm (Sim)",
                "signature_key": "demo_auth_burst",
                "detect_latency_min": 6,
            },
            {
                "step_index": 2,
                "category": "Suspicious user activity",
                "severity": "High",
                "title": "[SIM DEMO] Off-Hours Interactive Root Shell Elevation",
                "detail": "Simulated non-scheduled sudo shell initiated immediately after anomalous SSH logon.",
                "artifact": "sudo -i (/dev/pts/3 Sim)",
                "signature_key": "demo_auth_sudo",
                "detect_latency_min": 3,
            },
            {
                "step_index": 3,
                "category": "Disabled security controls",
                "severity": "Critical",
                "title": "[SIM DEMO] UFW Firewall Disable Attempt",
                "detail": "Simulated process attempted to flush inbound firewall table on Linux server.",
                "artifact": "ufw --force disable [BLOCKED SIM]",
                "signature_key": "demo_auth_fw",
                "detect_latency_min": 2,
            },
        ],
    },
}


def _pick_weighted_severity(rng: random.Random, weights: Dict[str, float]) -> str:
    levels = list(weights.keys())
    probs = list(weights.values())
    return rng.choices(levels, weights=probs, k=1)[0]


def _generate_synthetic_edr_events(
    seed: int = EDR_SEED,
    total_events: int = TOTAL_SYNTHETIC_EVENTS,
) -> List[Dict[str, Any]]:
    """Deterministically generate 540 reproducible synthetic security events across 150 endpoints."""
    rng = random.Random(seed)
    endpoints = list(_IMMUTABLE_BASELINE_RAW)
    events: List[Dict[str, Any]] = []

    # Generate correlated clusters (~380 events in bursts on higher-risk or selected hosts) + individual noise events (~160)
    # Ensuring exact count == total_events (540)
    ev_counter = 0

    # Bias some hosts for multi-stage clusters so correlation & duplicate suppression look realistic
    hotspot_indices = list(range(len(endpoints)))
    rng.shuffle(hotspot_indices)
    cluster_hosts = [endpoints[i] for i in hotspot_indices[:75]]

    # 1. Create ~85 multi-alert / duplicate clusters (~380 raw events total)
    for c_idx in range(85):
        host = cluster_hosts[c_idx % len(cluster_hosts)]
        days_ago = (c_idx * 17) % 30
        base_dt = BASE_EDR_NOW - timedelta(
            days=days_ago,
            hours=rng.randint(1, 20),
            minutes=rng.randint(0, 50),
        )
        group_name = list(CORRELATION_GROUPS.values())[c_idx % len(set(CORRELATION_GROUPS.values()))]
        group_cats = [c for c, g in CORRELATION_GROUPS.items() if g == group_name]
        burst_size = rng.choice([3, 4, 5])

        primary_cat = rng.choice(group_cats)
        tmpl = CATEGORY_TEMPLATES[primary_cat]
        primary_sig, primary_title, primary_detail, primary_artifact = rng.choice(tmpl["samples"])

        for step in range(burst_size):
            if ev_counter >= total_events - 140:
                break
            ev_counter += 1
            # Repeat same signature twice occasionally to showcase duplicate alert suppression
            if step == 1 and rng.random() < 0.55:
                cat = primary_cat
                sig, title, detail, artifact = primary_sig, primary_title, primary_detail, primary_artifact
                offset_min = rng.randint(1, 7)
            else:
                cat = rng.choice(group_cats)
                c_tmpl = CATEGORY_TEMPLATES[cat]
                sig, title, detail, artifact = rng.choice(c_tmpl["samples"])
                offset_min = step * rng.randint(6, 18)

            ev_dt = base_dt + timedelta(minutes=offset_min)
            detect_lat = rng.randint(2, 24)
            det_dt = ev_dt + timedelta(minutes=detect_lat)
            c_tmpl = CATEGORY_TEMPLATES[cat]
            sev = _pick_weighted_severity(rng, c_tmpl["weights"])
            source = c_tmpl["source_by_os"].get(host["operating_system"], "Endpoint Sensor (Sim)")

            events.append(
                {
                    "event_id": f"EDREV-{ev_counter:04d}",
                    "timestamp": ev_dt.isoformat(),
                    "detected_at": det_dt.isoformat(),
                    "detect_latency_minutes": detect_lat,
                    "endpoint_id": host["endpoint_id"],
                    "hostname": host["hostname"],
                    "assigned_employee": host["assigned_employee"],
                    "department": host["department"],
                    "operating_system": host["operating_system"],
                    "category": cat,
                    "severity": sev,
                    "detection_source": source,
                    "signature_key": sig,
                    "title": title,
                    "detail": detail,
                    "artifact": artifact,
                    "recommended_action": c_tmpl["recommendation"],
                    "is_demo_injected": False,
                }
            )

    # 2. Fill remaining up to exact total_events (540) distributed over 30 days & all 8 categories
    while ev_counter < total_events:
        ev_counter += 1
        host = endpoints[rng.randint(0, len(endpoints) - 1)]
        cat = ALERT_CATEGORIES[ev_counter % len(ALERT_CATEGORIES)]
        c_tmpl = CATEGORY_TEMPLATES[cat]
        sig, title, detail, artifact = rng.choice(c_tmpl["samples"])
        days_ago = rng.randint(0, 29)
        ev_dt = BASE_EDR_NOW - timedelta(
            days=days_ago,
            hours=rng.randint(0, 23),
            minutes=rng.randint(0, 59),
        )
        detect_lat = rng.randint(2, 28)
        det_dt = ev_dt + timedelta(minutes=detect_lat)
        sev = _pick_weighted_severity(rng, c_tmpl["weights"])
        source = c_tmpl["source_by_os"].get(host["operating_system"], "Endpoint Sensor (Sim)")

        events.append(
            {
                "event_id": f"EDREV-{ev_counter:04d}",
                "timestamp": ev_dt.isoformat(),
                "detected_at": det_dt.isoformat(),
                "detect_latency_minutes": detect_lat,
                "endpoint_id": host["endpoint_id"],
                "hostname": host["hostname"],
                "assigned_employee": host["assigned_employee"],
                "department": host["department"],
                "operating_system": host["operating_system"],
                "category": cat,
                "severity": sev,
                "detection_source": source,
                "signature_key": sig,
                "title": title,
                "detail": detail,
                "artifact": artifact,
                "recommended_action": c_tmpl["recommendation"],
                "is_demo_injected": False,
            }
        )

    events.sort(key=lambda e: (e["timestamp"], e["event_id"]))
    return events


_IMMUTABLE_EDR_EVENTS: Tuple[Dict[str, Any], ...] = tuple(_generate_synthetic_edr_events())

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _correlate_events(
    raw_events: List[Dict[str, Any]],
    time_window_minutes: int = 60,
    deduplicate_alerts: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Group synthetic events into correlated Incidents with optional duplicate suppression."""
    sorted_ev = sorted(raw_events, key=lambda e: (e["endpoint_id"], e["timestamp"], e["event_id"]))

    # Step 1: Optional Duplicate Alert Suppression within 12-minute sensor cooldown per endpoint+signature
    suppressed_total = 0
    deduped: List[Dict[str, Any]] = []
    last_seen_sig: Dict[Tuple[str, str], datetime] = {}

    for ev in sorted_ev:
        ev_copy = copy.deepcopy(ev)
        ev_copy["suppressed_count"] = 0
        sig_key = (ev["endpoint_id"], ev["signature_key"])
        ev_dt = _parse_iso(ev["timestamp"])

        if deduplicate_alerts and sig_key in last_seen_sig and (ev_dt - last_seen_sig[sig_key]) <= timedelta(minutes=12):
            suppressed_total += 1
            # Find prior matching deduped record to record its raw event association
            for prev in reversed(deduped):
                if prev["endpoint_id"] == ev["endpoint_id"] and prev["signature_key"] == ev["signature_key"]:
                    prev["suppressed_count"] += 1
                    prev.setdefault("duplicate_events", []).append(copy.deepcopy(ev))
                    break
            continue

        last_seen_sig[sig_key] = ev_dt
        deduped.append(ev_copy)

    # Step 2: Correlate deduped events on common endpoint + related category group within time_window_minutes
    clusters: List[Dict[str, Any]] = []
    active_by_host: Dict[Tuple[str, str], Dict[str, Any]] = {}
    window_delta = timedelta(minutes=max(5, time_window_minutes))

    for ev in deduped:
        ev_dt = _parse_iso(ev["timestamp"])
        grp = CORRELATION_GROUPS.get(ev["category"], "general")
        host_grp_key = (ev["endpoint_id"], grp)

        existing = active_by_host.get(host_grp_key)
        # Always keep demo scenarios correlated on the endpoint within window
        if existing and (ev_dt - existing["last_dt"]) <= window_delta:
            existing["events"].append(ev)
            existing["last_dt"] = ev_dt
        else:
            cluster = {
                "endpoint_id": ev["endpoint_id"],
                "group": grp,
                "first_dt": ev_dt,
                "last_dt": ev_dt,
                "events": [ev],
            }
            active_by_host[host_grp_key] = cluster
            clusters.append(cluster)

    # Sort newest clusters first for deterministic INC numbering with demo clusters clearly identifiable
    clusters.sort(key=lambda c: (c["first_dt"], c["endpoint_id"]), reverse=True)

    incidents: List[Dict[str, Any]] = []
    for idx, cl in enumerate(clusters):
        evs = cl["events"]
        raw_records: List[Dict[str, Any]] = []
        suppressed_cnt = 0
        for d in evs:
            raw_records.append({k: v for k, v in d.items() if k not in {"duplicate_events", "suppressed_count"}})
            dups = d.get("duplicate_events") or []
            suppressed_cnt += len(dups)
            raw_records.extend(dups)
        raw_records.sort(key=lambda r: r["timestamp"])

        first_ev = raw_records[0]
        last_ev = raw_records[-1]
        best_sev_ev = max(raw_records, key=lambda r: SEVERITY_RANK.get(r["severity"], 0))
        unique_cats = sorted({r["category"] for r in raw_records})
        span_minutes = max(1, int((_parse_iso(last_ev["timestamp"]) - _parse_iso(first_ev["timestamp"])).total_seconds() // 60))
        avg_detect = round(sum(r["detect_latency_minutes"] for r in raw_records) / len(raw_records), 1)
        is_demo = any(r.get("is_demo_injected") for r in raw_records)

        if len(raw_records) > 1:
            reason = (
                f"Grouped {len(raw_records)} synthetic alerts on {first_ev['hostname']} within a {span_minutes}-minute "
                f"window (policy <= {time_window_minutes}m) sharing related category vector ({', '.join(unique_cats)})."
            )
            if suppressed_cnt > 0:
                reason += f" Suppressed {suppressed_cnt} duplicate signature alert(s)."
        else:
            reason = (
                f"Single synthetic alert on {first_ev['hostname']} ({first_ev['category']}) with no additional "
                f"correlated activity within {time_window_minutes} minutes."
            )

        # Deterministic baseline workflow status seeded cleanly based on age & index
        age_days = max(0, (BASE_EDR_NOW - _parse_iso(last_ev["timestamp"])).days)
        rng_stat = random.Random(f"{EDR_SEED}-{first_ev['event_id']}")
        if is_demo:
            default_status = "New"
            default_analyst = ""
            resolved_at = None
            contained_at = None
        elif age_days >= 10:
            default_status = rng_stat.choices(["Closed", "Remediated", "Investigating"], weights=[0.55, 0.30, 0.15], k=1)[0]
            default_analyst = ANALYST_ROSTER[idx % len(ANALYST_ROSTER)]
            det_dt = _parse_iso(first_ev["detected_at"])
            contained_at = (det_dt + timedelta(minutes=rng_stat.randint(15, 45))).isoformat()
            resolved_at = (det_dt + timedelta(minutes=rng_stat.randint(35, 110))).isoformat() if default_status in {"Remediated", "Closed"} else None
        elif age_days >= 4:
            default_status = rng_stat.choices(["Investigating", "Contained", "Remediated", "New"], weights=[0.35, 0.25, 0.20, 0.20], k=1)[0]
            default_analyst = ANALYST_ROSTER[idx % len(ANALYST_ROSTER)] if default_status != "New" else ""
            det_dt = _parse_iso(first_ev["detected_at"])
            contained_at = (det_dt + timedelta(minutes=rng_stat.randint(18, 55))).isoformat() if default_status in {"Contained", "Remediated"} else None
            resolved_at = (det_dt + timedelta(minutes=rng_stat.randint(45, 120))).isoformat() if default_status == "Remediated" else None
        else:
            default_status = rng_stat.choices(["New", "Investigating", "Contained"], weights=[0.50, 0.35, 0.15], k=1)[0]
            default_analyst = ANALYST_ROSTER[idx % len(ANALYST_ROSTER)] if default_status != "New" else ""
            det_dt = _parse_iso(first_ev["detected_at"])
            contained_at = (det_dt + timedelta(minutes=rng_stat.randint(14, 38))).isoformat() if default_status == "Contained" else None
            resolved_at = None

        inc_num = idx + 1
        incidents.append(
            {
                "incident_id": f"INC-{inc_num:04d}",
                "correlation_key": f"{first_ev['event_id']}:{cl['group']}",
                "timestamp": first_ev["timestamp"],
                "last_event_timestamp": last_ev["timestamp"],
                "detected_at": first_ev["detected_at"],
                "detect_latency_minutes": avg_detect,
                "endpoint_id": first_ev["endpoint_id"],
                "hostname": first_ev["hostname"],
                "assigned_employee": first_ev["assigned_employee"],
                "department": first_ev["department"],
                "operating_system": first_ev["operating_system"],
                "category": best_sev_ev["category"],
                "categories": unique_cats,
                "severity": best_sev_ev["severity"],
                "detection_source": best_sev_ev["detection_source"],
                "title": best_sev_ev["title"],
                "recommended_action": best_sev_ev["recommended_action"],
                "correlation_reason": reason,
                "raw_event_count": len(raw_records),
                "deduped_alert_count": len(evs),
                "suppressed_duplicates": suppressed_cnt,
                "raw_events": raw_records,
                "default_status": default_status,
                "default_analyst": default_analyst,
                "default_contained_at": contained_at,
                "default_resolved_at": resolved_at,
                "is_demo_incident": is_demo,
            }
        )

    stats = {
        "raw_event_count": len(raw_events),
        "deduped_alert_count": len(deduped),
        "suppressed_duplicates": suppressed_total,
        "incident_count": len(incidents),
    }
    return incidents, stats


class EDRSimulationManager:
    """Thread-safe in-memory Phase 3 EDR state & correlation manager."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.time_window_minutes: int = 60
        self.deduplicate_alerts: bool = True
        self.demo_events: List[Dict[str, Any]] = []
        self.demo_scenario_id: Optional[str] = None
        self.demo_step: int = 0
        # Keyed by stable correlation_key (first raw event ID + group) so window resize keeps user actions
        self.incident_overrides: Dict[str, Dict[str, Any]] = {}
        self.isolated_endpoints: set[str] = set()

    def reset_all(self) -> None:
        with self._lock:
            self.time_window_minutes = 60
            self.deduplicate_alerts = True
            self.demo_events = []
            self.demo_scenario_id = None
            self.demo_step = 0
            self.incident_overrides = {}
            self.isolated_endpoints = set()

    def reset_demo(self) -> None:
        with self._lock:
            self.demo_events = []
            self.demo_scenario_id = None
            self.demo_step = 0

    def update_correlation(self, time_window_minutes: Optional[int] = None, deduplicate_alerts: Optional[bool] = None) -> None:
        with self._lock:
            if time_window_minutes is not None:
                self.time_window_minutes = max(5, min(1440, int(time_window_minutes)))
            if deduplicate_alerts is not None:
                self.deduplicate_alerts = bool(deduplicate_alerts)

    def _all_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            combined = [copy.deepcopy(e) for e in _IMMUTABLE_EDR_EVENTS] + copy.deepcopy(self.demo_events)
        combined.sort(key=lambda e: (e["timestamp"], e["event_id"]), reverse=True)
        return combined

    def _build_incidents(self) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
        with self._lock:
            all_ev = [copy.deepcopy(e) for e in _IMMUTABLE_EDR_EVENTS] + copy.deepcopy(self.demo_events)
            tw = self.time_window_minutes
            dedup = self.deduplicate_alerts
            overrides = copy.deepcopy(self.incident_overrides)
            iso_set = set(self.isolated_endpoints)

        correlated, corr_stats = _correlate_events(all_ev, time_window_minutes=tw, deduplicate_alerts=dedup)
        # Re-hydrate user simulation overrides & build rich chronological timelines
        hydrated: List[Dict[str, Any]] = []
        for inc in correlated:
            ckey = inc["correlation_key"]
            ov = overrides.get(ckey, {})
            status = ov.get("status", inc["default_status"])
            analyst = ov.get("assigned_analyst", inc["default_analyst"])
            ack = ov.get("acknowledged", status != "New")
            ep_isolated = inc["endpoint_id"] in iso_set or bool(ov.get("isolated_endpoint", status == "Contained"))
            quarantined = list(ov.get("quarantined_files", []))
            false_pos = bool(ov.get("false_positive", False))
            notes = list(ov.get("analyst_notes", []))
            history = list(ov.get("response_history", []))
            contained_at = ov.get("contained_at", inc["default_contained_at"])
            resolved_at = ov.get("resolved_at", inc["default_resolved_at"])

            # Seed default history if workflow is already in Contained/Remediated/Closed baseline state
            if not history and status != "New":
                history = [
                    {
                        "timestamp": inc["detected_at"],
                        "actor": analyst or "Simulated EDR Automation",
                        "action": "Investigation Started",
                        "detail": f"Correlated {inc['raw_event_count']} telemetry event(s) under {tw}m window.",
                    }
                ]
                if contained_at:
                    history.append(
                        {
                            "timestamp": contained_at,
                            "actor": analyst or "SOC Analyst",
                            "action": "Simulated Containment Verified",
                            "detail": "Endpoint containment workflow policy verified in lab environment.",
                        }
                    )
                if resolved_at:
                    history.append(
                        {
                            "timestamp": resolved_at,
                            "actor": analyst or "SOC Analyst",
                            "action": f"Incident Marked {status}",
                            "detail": "Verified closure & posture restoration inside simulated environment.",
                        }
                    )

            inv_done = status in {"Investigating", "Contained", "Remediated", "Closed"} or ack or bool(notes)
            cont_done = ep_isolated or bool(contained_at) or bool(quarantined) or status in {"Contained", "Remediated", "Closed"}
            rem_done = status in {"Remediated", "Closed"} or bool(quarantined)
            res_done = status == "Closed" or (status == "Remediated" and resolved_at is not None)

            timeline = [
                {
                    "stage_key": "initial_event",
                    "label": "Initial Synthetic Event",
                    "timestamp": inc["timestamp"],
                    "completed": True,
                    "color": "blue",
                    "detail": f"{inc['raw_events'][0]['title']} — {inc['raw_events'][0]['artifact']}",
                },
                {
                    "stage_key": "detection",
                    "label": "Detection Timestamp",
                    "timestamp": inc["detected_at"],
                    "completed": True,
                    "color": "sky",
                    "detail": f"Detected by {inc['detection_source']} in {inc['detect_latency_minutes']} min.",
                },
                {
                    "stage_key": "alert_generation",
                    "label": "Alert Generation & Correlation",
                    "timestamp": inc["last_event_timestamp"],
                    "completed": True,
                    "color": "amber",
                    "detail": inc["correlation_reason"],
                },
                {
                    "stage_key": "investigation",
                    "label": "Investigation Activity",
                    "timestamp": history[0]["timestamp"] if history else None,
                    "completed": inv_done,
                    "color": "yellow",
                    "detail": (
                        f"Assigned to {analyst or 'SOC Queue'}; {len(notes)} note(s) logged."
                        if inv_done
                        else "Awaiting analyst acknowledgement and triage."
                    ),
                },
                {
                    "stage_key": "containment",
                    "label": "Simulated Containment",
                    "timestamp": contained_at,
                    "completed": cont_done,
                    "color": "orange",
                    "detail": (
                        "Virtual endpoint isolation / containment engaged."
                        if ep_isolated or status == "Contained"
                        else ("Containment milestone completed." if cont_done else "No simulated isolation applied yet.")
                    ),
                },
                {
                    "stage_key": "remediation",
                    "label": "Remediation",
                    "timestamp": resolved_at if status in {"Remediated", "Closed"} else None,
                    "completed": rem_done,
                    "color": "purple",
                    "detail": (
                        f"Quarantined artifacts: {', '.join(quarantined)}"
                        if quarantined
                        else ("Remediation checks completed." if rem_done else "Pending remediation confirmation.")
                    ),
                },
                {
                    "stage_key": "resolution",
                    "label": "Resolution",
                    "timestamp": resolved_at,
                    "completed": res_done,
                    "color": "emerald",
                    "detail": (
                        "Resolved as False Positive (benign administrative behavior)."
                        if false_pos
                        else (f"Incident resolved ({status})." if res_done else "Open investigation.")
                    ),
                },
            ]

            recs = [
                inc["recommended_action"],
                "Confirm post-remediation telemetry health and verify no recurring duplicate signatures within 24 hours.",
                "Document analyst findings and export PDF annex if escalated to compliance audit.",
            ]

            hydrated.append(
                {
                    "incident_id": inc["incident_id"],
                    "correlation_key": ckey,
                    "timestamp": inc["timestamp"],
                    "last_event_timestamp": inc["last_event_timestamp"],
                    "detected_at": inc["detected_at"],
                    "detect_latency_minutes": inc["detect_latency_minutes"],
                    "endpoint_id": inc["endpoint_id"],
                    "hostname": inc["hostname"],
                    "assigned_employee": inc["assigned_employee"],
                    "department": inc["department"],
                    "operating_system": inc["operating_system"],
                    "category": inc["category"],
                    "categories": inc["categories"],
                    "severity": inc["severity"],
                    "detection_source": inc["detection_source"],
                    "title": inc["title"],
                    "status": status,
                    "assigned_analyst": analyst,
                    "acknowledged": ack,
                    "isolated_endpoint": ep_isolated,
                    "quarantined_files": quarantined,
                    "false_positive": false_pos,
                    "recommended_action": inc["recommended_action"],
                    "recommendations": recs,
                    "correlation_reason": inc["correlation_reason"],
                    "raw_event_count": inc["raw_event_count"],
                    "deduped_alert_count": inc["deduped_alert_count"],
                    "suppressed_duplicates": inc["suppressed_duplicates"],
                    "raw_events": inc["raw_events"],
                    "timeline": timeline,
                    "analyst_notes": notes,
                    "response_history": history,
                    "contained_at": contained_at,
                    "resolved_at": resolved_at,
                    "is_demo_incident": inc["is_demo_incident"],
                }
            )

        return hydrated, corr_stats

    def _find_incident_mut(self, incident_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        clean = incident_id.strip().upper()
        incidents, _ = self._build_incidents()
        target = next((i for i in incidents if i["incident_id"] == clean), None)
        if not target:
            raise ValueError(f"Simulated incident '{incident_id}' not found.")
        ckey = target["correlation_key"]
        ov = self.incident_overrides.setdefault(
            ckey,
            {
                "status": target["status"],
                "assigned_analyst": target["assigned_analyst"],
                "acknowledged": target["acknowledged"],
                "isolated_endpoint": target["isolated_endpoint"],
                "quarantined_files": list(target["quarantined_files"]),
                "false_positive": target["false_positive"],
                "analyst_notes": list(target["analyst_notes"]),
                "response_history": list(target["response_history"]),
                "contained_at": target["contained_at"],
                "resolved_at": target["resolved_at"],
            },
        )
        return target, ov

    def transition_status(self, incident_id: str, new_status: str, note: str = "", actor: str = "SOC Analyst") -> Dict[str, Any]:
        if new_status not in INCIDENT_STATUSES:
            raise ValueError(f"Invalid incident status '{new_status}'.")
        with self._lock:
            target, ov = self._find_incident_mut(incident_id)
            cur = ov["status"]
            if new_status != cur:
                allowed = VALID_INCIDENT_TRANSITIONS.get(cur, [])
                if new_status not in allowed:
                    raise ValueError(
                        f"Invalid transition '{cur}' -> '{new_status}'. Allowed next stages: {', '.join(allowed)}."
                    )
                now_iso = datetime.now(timezone.utc).isoformat()
                ov["status"] = new_status
                ov["acknowledged"] = True
                if new_status == "Contained":
                    self.isolated_endpoints.add(target["endpoint_id"])
                    ov["isolated_endpoint"] = True
                    ov["contained_at"] = ov.get("contained_at") or now_iso
                elif new_status in {"Remediated", "Closed"}:
                    ov["resolved_at"] = ov.get("resolved_at") or now_iso
                    if target["endpoint_id"] in self.isolated_endpoints and new_status == "Closed":
                        self.isolated_endpoints.discard(target["endpoint_id"])
                        ov["isolated_endpoint"] = False

                ov["response_history"].append(
                    {
                        "timestamp": now_iso,
                        "actor": actor or "SOC Analyst",
                        "action": f"Status Changed: {cur} -> {new_status}",
                        "detail": note.strip() or f"Moved incident {target['incident_id']} to {new_status} stage.",
                    }
                )
            elif note.strip():
                ov["analyst_notes"].append(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "author": actor or "SOC Analyst",
                        "note": note.strip(),
                    }
                )
        return self.get_incident(incident_id)

    def perform_action(
        self,
        incident_id: str,
        action: str,
        analyst: str = "",
        note: str = "",
    ) -> Dict[str, Any]:
        valid_actions = {
            "acknowledge",
            "assign_analyst",
            "start_investigation",
            "isolate_endpoint",
            "quarantine_file",
            "restore_endpoint",
            "mark_false_positive",
            "resolve_incident",
            "add_note",
        }
        if action not in valid_actions:
            raise ValueError(f"Unsupported EDR response action '{action}'.")

        with self._lock:
            target, ov = self._find_incident_mut(incident_id)
            now_iso = datetime.now(timezone.utc).isoformat()
            actor = analyst or ov.get("assigned_analyst") or "SOC Analyst"
            cur = ov["status"]

            if action == "acknowledge":
                ov["acknowledged"] = True
                ov["response_history"].append(
                    {"timestamp": now_iso, "actor": actor, "action": "Alert Acknowledged", "detail": note or "Alert triaged by SOC."}
                )
            elif action == "assign_analyst":
                assigned = analyst.strip() or ANALYST_ROSTER[0]
                ov["assigned_analyst"] = assigned
                ov["acknowledged"] = True
                ov["response_history"].append(
                    {"timestamp": now_iso, "actor": assigned, "action": "Analyst Assigned", "detail": f"Assigned investigation ownership to {assigned}."}
                )
            elif action == "start_investigation":
                if cur == "New":
                    ov["status"] = "Investigating"
                ov["acknowledged"] = True
                if analyst:
                    ov["assigned_analyst"] = analyst
                elif not ov.get("assigned_analyst"):
                    ov["assigned_analyst"] = ANALYST_ROSTER[0]
                ov["response_history"].append(
                    {"timestamp": now_iso, "actor": ov["assigned_analyst"], "action": "Investigation Started", "detail": note or "Inspecting correlated event artifacts and process lineage."}
                )
            elif action == "isolate_endpoint":
                self.isolated_endpoints.add(target["endpoint_id"])
                ov["isolated_endpoint"] = True
                ov["acknowledged"] = True
                ov["contained_at"] = ov.get("contained_at") or now_iso
                if cur in {"New", "Investigating"}:
                    ov["status"] = "Contained"
                ov["response_history"].append(
                    {
                        "timestamp": now_iso,
                        "actor": actor,
                        "action": "Simulated Endpoint Isolation",
                        "detail": f"Applied virtual containment quarantine flag to {target['hostname']} (simulation overlay only).",
                    }
                )
            elif action == "quarantine_file":
                artifact = target["raw_events"][0].get("artifact", "suspect_artifact_sim")
                if artifact not in ov["quarantined_files"]:
                    ov["quarantined_files"].append(artifact)
                ov["acknowledged"] = True
                if cur == "New":
                    ov["status"] = "Investigating"
                ov["response_history"].append(
                    {
                        "timestamp": now_iso,
                        "actor": actor,
                        "action": "Simulated File Quarantine",
                        "detail": f"Moved simulated artifact '{artifact}' into virtual vault.",
                    }
                )
            elif action == "restore_endpoint":
                self.isolated_endpoints.discard(target["endpoint_id"])
                ov["isolated_endpoint"] = False
                if cur == "Contained":
                    ov["status"] = "Remediated"
                    ov["resolved_at"] = ov.get("resolved_at") or now_iso
                ov["response_history"].append(
                    {
                        "timestamp": now_iso,
                        "actor": actor,
                        "action": "Endpoint Restored (Simulated)",
                        "detail": f"Lifted virtual network isolation on {target['hostname']} after remediation verification.",
                    }
                )
            elif action == "mark_false_positive":
                ov["false_positive"] = True
                ov["acknowledged"] = True
                ov["status"] = "Closed"
                ov["resolved_at"] = ov.get("resolved_at") or now_iso
                self.isolated_endpoints.discard(target["endpoint_id"])
                ov["isolated_endpoint"] = False
                ov["response_history"].append(
                    {
                        "timestamp": now_iso,
                        "actor": actor,
                        "action": "Marked False Positive",
                        "detail": note or "Confirmed benign administrative activity; closed with false-positive tag.",
                    }
                )
            elif action == "resolve_incident":
                ov["status"] = "Closed" if cur == "Remediated" else "Remediated"
                ov["acknowledged"] = True
                ov["resolved_at"] = ov.get("resolved_at") or now_iso
                self.isolated_endpoints.discard(target["endpoint_id"])
                ov["isolated_endpoint"] = False
                ov["response_history"].append(
                    {
                        "timestamp": now_iso,
                        "actor": actor,
                        "action": f"Incident Resolved ({ov['status']})",
                        "detail": note or "Verified remediation controls healthy and released containment.",
                    }
                )
            elif action == "add_note":
                if not note.strip():
                    raise ValueError("Analyst note cannot be empty.")
                ov["analyst_notes"].append({"timestamp": now_iso, "author": actor, "note": note.strip()})

        return self.get_incident(incident_id)

    def step_demo_scenario(self, scenario_id: str, step_index: Optional[int] = None) -> Dict[str, Any]:
        if scenario_id not in DEMO_SCENARIOS:
            raise ValueError(f"Unknown EDR demo scenario '{scenario_id}'.")
        scen = DEMO_SCENARIOS[scenario_id]
        steps = scen["steps"]
        host = next((r for r in _IMMUTABLE_BASELINE_RAW if r["endpoint_id"] == scen["endpoint_id"]), _IMMUTABLE_BASELINE_RAW[0])

        with self._lock:
            if self.demo_scenario_id != scenario_id:
                self.demo_events = []
                self.demo_scenario_id = scenario_id
                self.demo_step = 0

            next_idx = step_index if step_index is not None else self.demo_step + 1
            if next_idx > len(steps):
                return {
                    "scenario_id": scenario_id,
                    "title": scen["title"],
                    "current_step": self.demo_step,
                    "total_steps": len(steps),
                    "completed": True,
                    "injected_event": None,
                }

            step_def = steps[next_idx - 1]
            ev_dt = BASE_EDR_NOW + timedelta(minutes=next_idx * 3)
            det_dt = ev_dt + timedelta(minutes=step_def["detect_latency_min"])
            tmpl = CATEGORY_TEMPLATES[step_def["category"]]
            source = tmpl["source_by_os"].get(host["operating_system"], "Endpoint Sensor (Sim)")

            ev_record = {
                "event_id": f"EDRDEMO-{scenario_id[:4].upper()}-{next_idx:02d}",
                "timestamp": ev_dt.isoformat(),
                "detected_at": det_dt.isoformat(),
                "detect_latency_minutes": step_def["detect_latency_min"],
                "endpoint_id": host["endpoint_id"],
                "hostname": host["hostname"],
                "assigned_employee": host["assigned_employee"],
                "department": host["department"],
                "operating_system": host["operating_system"],
                "category": step_def["category"],
                "severity": step_def["severity"],
                "detection_source": source,
                "signature_key": step_def["signature_key"],
                "title": step_def["title"],
                "detail": step_def["detail"],
                "artifact": step_def["artifact"],
                "recommended_action": tmpl["recommendation"],
                "is_demo_injected": True,
            }
            # Avoid duplicating same step if re-requested idempotently
            if not any(e["event_id"] == ev_record["event_id"] for e in self.demo_events):
                self.demo_events.append(ev_record)
            self.demo_step = next_idx

            return {
                "scenario_id": scenario_id,
                "title": scen["title"],
                "current_step": self.demo_step,
                "total_steps": len(steps),
                "completed": self.demo_step >= len(steps),
                "injected_event": ev_record,
            }

    def get_incident(self, incident_id: str) -> Dict[str, Any]:
        clean = incident_id.strip().upper()
        incidents, _ = self._build_incidents()
        match = next((i for i in incidents if i["incident_id"] == clean), None)
        if not match:
            raise ValueError(f"Simulated incident '{incident_id}' not found.")
        return match

    def query_events(
        self,
        search: str = "",
        severity: str = "",
        category: str = "",
        department: str = "",
        os_filter: str = "",
        date_range: str = "all",
        page: int = 1,
        page_size: int = 20,
    ) -> Dict[str, Any]:
        raw = self._all_events()
        q = (search or "").strip().lower()
        cutoff = _date_cutoff(date_range)

        filtered = []
        for e in raw:
            if severity and e["severity"].lower() != severity.lower():
                continue
            if category and e["category"].lower() != category.lower():
                continue
            if department and e["department"].lower() != department.lower():
                continue
            if os_filter and e["operating_system"].lower() != os_filter.lower():
                continue
            if cutoff and _parse_iso(e["timestamp"]) < cutoff:
                continue
            if q:
                hay = f"{e['event_id']} {e['hostname']} {e['endpoint_id']} {e['assigned_employee']} {e['category']} {e['title']}".lower()
                if q not in hay:
                    continue
            filtered.append(e)

        total = len(filtered)
        safe_size = max(5, min(100, page_size))
        total_pages = max(1, (total + safe_size - 1) // safe_size)
        safe_page = max(1, min(total_pages, page))
        start = (safe_page - 1) * safe_size

        return {
            "simulated_label": SIMULATED_LABEL,
            "total": total,
            "page": safe_page,
            "page_size": safe_size,
            "total_pages": total_pages,
            "items": filtered[start : start + safe_size],
        }

    def get_dashboard_overview(
        self,
        search: str = "",
        severity: str = "",
        category: str = "",
        department: str = "",
        os_filter: str = "",
        status: str = "",
        date_range: str = "all",
        page: int = 1,
        page_size: int = 12,
    ) -> Dict[str, Any]:
        incidents, corr_stats = self._build_incidents()
        all_events = self._all_events()
        endpoints_eval, _ = get_simulated_endpoints()

        with self._lock:
            tw = self.time_window_minutes
            dedup = self.deduplicate_alerts
            iso_set = set(self.isolated_endpoints)
            demo_state = {
                "active_scenario_id": self.demo_scenario_id,
                "current_step": self.demo_step,
                "scenarios": [
                    {
                        "scenario_id": s["scenario_id"],
                        "title": s["title"],
                        "description": s["description"],
                        "total_steps": len(s["steps"]),
                    }
                    for s in DEMO_SCENARIOS.values()
                ],
            }

        # Top KPIs calculated directly from synthetic records
        total_alerts = len(all_events)
        critical_incidents = sum(1 for i in incidents if i["severity"] == "Critical")
        active_investigations = sum(1 for i in incidents if i["status"] in {"New", "Investigating", "Contained"})
        resolved_incidents = sum(1 for i in incidents if i["status"] in {"Remediated", "Closed"})
        isolated_count = len({i["endpoint_id"] for i in incidents if i["isolated_endpoint"]} | iso_set)

        # MTTD from raw events detection latency (minutes)
        mttd_minutes = round(sum(e["detect_latency_minutes"] for e in all_events) / len(all_events), 1) if all_events else 0.0

        # MTTR from incidents with resolved_at timestamp (or simulated resolution baseline in minutes)
        mttr_samples: List[float] = []
        for i in incidents:
            if i["resolved_at"]:
                det = _parse_iso(i["detected_at"])
                res = _parse_iso(i["resolved_at"])
                mins = max(1.0, (res - det).total_seconds() / 60.0)
                # Cap interactive live responses so test resets don't skew historical averages over weeks
                mttr_samples.append(min(240.0, mins))
        mttr_minutes = round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else 0.0

        protected_count = sum(1 for e in endpoints_eval if e["protection_status"] == "Protected" and e["endpoint_id"] not in iso_set)
        protection_coverage_pct = round((protected_count / len(endpoints_eval)) * 100.0, 1) if endpoints_eval else 0.0

        # Charts from all synthetic records
        sev_colors = [("Critical", "#EF4444"), ("High", "#F97316"), ("Medium", "#EAB308"), ("Low", "#3B82F6")]
        severity_distribution = [
            {"severity": s_lbl, "count": sum(1 for e in all_events if e["severity"] == s_lbl), "color": col}
            for s_lbl, col in sev_colors
        ]

        os_colors = {"Windows": "#38BDF8", "macOS": "#A78BFA", "Linux": "#34D399"}
        alerts_by_os = [
            {"name": os_name, "count": sum(1 for e in all_events if e["operating_system"] == os_name), "color": col}
            for os_name, col in os_colors.items()
        ]

        alerts_by_department = [
            {"department": dept, "count": sum(1 for e in all_events if e["department"] == dept)}
            for dept in DEPARTMENTS
        ]

        # 30-day incident & resolution trends
        incidents_trend_30d: List[Dict[str, Any]] = []
        resolution_trend_30d: List[Dict[str, Any]] = []
        for day_offset in range(29, -1, -1):
            day_dt = BASE_EDR_NOW - timedelta(days=day_offset)
            day_str = day_dt.strftime("%Y-%m-%d")
            day_lbl = day_dt.strftime("%b %d")
            day_inc = [i for i in incidents if i["timestamp"].startswith(day_str)]
            day_res = [i for i in day_inc if i["status"] in {"Remediated", "Closed"}]
            day_crit = [i for i in day_inc if i["severity"] in {"Critical", "High"}]
            incidents_trend_30d.append(
                {
                    "date": day_lbl,
                    "incidents": len(day_inc),
                    "critical_high": len(day_crit),
                }
            )
            resolution_trend_30d.append(
                {
                    "date": day_lbl,
                    "opened": len(day_inc),
                    "resolved": len(day_res),
                }
            )

        endpoint_security_status = [
            {"status": "Protected", "count": protected_count, "color": "#10B981"},
            {
                "status": "At Risk",
                "count": sum(1 for e in endpoints_eval if e["protection_status"] == "At Risk" and e["endpoint_id"] not in iso_set),
                "color": "#F59E0B",
            },
            {
                "status": "Critical Exposure",
                "count": sum(1 for e in endpoints_eval if e["protection_status"] == "Critical Exposure" and e["endpoint_id"] not in iso_set),
                "color": "#EF4444",
            },
            {"status": "Isolated (Simulated)", "count": isolated_count, "color": "#38BDF8"},
        ]

        # Kanban column groupings across ALL correlated incidents (before table pagination)
        kanban_board = {st: [i for i in incidents if i["status"] == st] for st in INCIDENT_STATUSES}

        # Filter Incident Investigation Centre table
        q = (search or "").strip().lower()
        cutoff = _date_cutoff(date_range)
        filtered_inc = []
        for i in incidents:
            if severity and i["severity"].lower() != severity.lower():
                continue
            if category and category.lower() not in [c.lower() for c in i["categories"]]:
                continue
            if department and i["department"].lower() != department.lower():
                continue
            if os_filter and i["operating_system"].lower() != os_filter.lower():
                continue
            if status and i["status"].lower() != status.lower():
                continue
            if cutoff and _parse_iso(i["timestamp"]) < cutoff:
                continue
            if q:
                hay = f"{i['incident_id']} {i['hostname']} {i['endpoint_id']} {i['assigned_employee']} {i['category']} {i['title']}".lower()
                if q not in hay:
                    continue
            filtered_inc.append(i)

        total_inc = len(filtered_inc)
        safe_size = max(5, min(100, page_size))
        total_pages = max(1, (total_inc + safe_size - 1) // safe_size)
        safe_page = max(1, min(total_pages, page))
        start = (safe_page - 1) * safe_size

        return {
            "simulated_label": SIMULATED_LABEL,
            "educational_disclaimer": EDR_DISCLAIMER,
            "correlation_config": {
                "time_window_minutes": tw,
                "deduplicate_alerts": dedup,
                **corr_stats,
            },
            "kpis": {
                "total_security_alerts": total_alerts,
                "deduplicated_alerts": corr_stats["deduped_alert_count"],
                "suppressed_duplicates": corr_stats["suppressed_duplicates"],
                "total_incidents": len(incidents),
                "critical_incidents": critical_incidents,
                "active_investigations": active_investigations,
                "resolved_incidents": resolved_incidents,
                "simulated_isolated_endpoints": isolated_count,
                "mttd_minutes": mttd_minutes,
                "mttr_minutes": mttr_minutes,
                "endpoint_protection_coverage_pct": protection_coverage_pct,
            },
            "charts": {
                "severity_distribution": severity_distribution,
                "incidents_trend_30d": incidents_trend_30d,
                "alerts_by_os": alerts_by_os,
                "alerts_by_department": alerts_by_department,
                "resolution_trend_30d": resolution_trend_30d,
                "endpoint_security_status": endpoint_security_status,
            },
            "kanban_counts": {st: len(kanban_board[st]) for st in INCIDENT_STATUSES},
            "kanban_board": kanban_board,
            "incidents": {
                "total": total_inc,
                "page": safe_page,
                "page_size": safe_size,
                "total_pages": total_pages,
                "items": filtered_inc[start : start + safe_size],
            },
            "analysts": ANALYST_ROSTER,
            "categories": ALERT_CATEGORIES,
            "demo_state": demo_state,
        }


def _date_cutoff(date_range: str) -> Optional[datetime]:
    key = (date_range or "all").lower()
    if key == "24h":
        return BASE_EDR_NOW - timedelta(hours=24)
    if key == "7d":
        return BASE_EDR_NOW - timedelta(days=7)
    if key == "14d":
        return BASE_EDR_NOW - timedelta(days=14)
    if key == "30d":
        return BASE_EDR_NOW - timedelta(days=30)
    return None


EDR_MANAGER = EDRSimulationManager()
