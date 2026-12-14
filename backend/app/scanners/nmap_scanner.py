"""Authorized Nmap Network Reconnaissance & Service Identification Module.

Security Controls:
- Enforces explicit authorization and SSRF scope boundaries via validate_authorized_target().
- Passes validated resolved_ip and integer ports directly to asyncio.create_subprocess_exec()
  with shell=False to eliminate command-injection and DNS-rebinding risks.
- Uses unprivileged TCP connect scan (-sT) with conservative timing (-T3), bounded port count
  (<= 25), and strict execution timeout.
"""

import asyncio
import ipaddress
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from defusedxml import ElementTree as SafeET

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import ValidatedTarget
from app.scanners.network_scanner import COMMON_PORT_CATALOG

logger = get_logger(__name__)

# Contextual security concerns & remediation guidance keyed by service or port
SERVICE_SECURITY_GUIDANCE: Dict[str, Tuple[str, str, str]] = {
    "http": (
        "Low",
        "Plaintext HTTP service exposes traffic to network eavesdropping and active MITM tampering unless redirected to HTTPS.",
        "Enforce TLS 1.2+ on port 443/8443, redirect HTTP to HTTPS, and apply HSTS and OWASP security headers.",
    ),
    "https": (
        "Informational",
        "Encrypted TLS web endpoint detected. Verify certificate validity, key strength, and modern TLS 1.2/1.3 ciphers.",
        "Disable TLS 1.0/1.1, enforce AEAD cipher suites, and automate certificate rotation.",
    ),
    "ssh": (
        "Low",
        "Remote SSH administration port reachable. Exposed SSH invites brute-force attempts if password auth is enabled.",
        "Disable password authentication (`PasswordAuthentication no`), use Ed25519 keys, and restrict source IPs.",
    ),
    "mysql": (
        "Medium",
        "MySQL relational database port is directly reachable on the network interface.",
        "Bind MySQL to loopback or an isolated private subnet, require TLS, and block direct external/app-tier ingress.",
    ),
    "postgresql": (
        "Medium",
        "PostgreSQL database port is directly reachable on the network interface.",
        "Restrict `pg_hba.conf` and firewall rules to authorized application hosts and enforce SCRAM-SHA-256 + TLS.",
    ),
    "redis": (
        "Medium",
        "Redis in-memory datastore is reachable; default installations often run without authentication.",
        "Bind Redis to 127.0.0.1/private bridge, enable `requirepass`/ACL users, and disable dangerous commands.",
    ),
}


class NmapExecutionError(RuntimeError):
    """Raised when Nmap is unavailable, times out, or fails to produce valid XML."""


def _build_nmap_argv(
    nmap_bin: str,
    resolved_ip: str,
    ports: List[int],
) -> List[str]:
    """Construct a strict, injection-safe Nmap argument vector (no shell interpolation)."""
    # Re-validate resolved_ip via ipaddress so no option-like strings (starting with '-') can pass
    ip_obj = ipaddress.ip_address(resolved_ip)
    safe_ip = str(ip_obj)
    safe_ports = ",".join(str(int(p)) for p in sorted({p for p in ports if 1 <= p <= 65535})[:25])

    argv = [
        nmap_bin,
        "-sT",                    # Unprivileged TCP connect scan (non-root compatible)
        "-sV",                    # Service & version probing on open ports
        "--version-intensity",
        "3",
        "-Pn",                    # Skip host discovery probes; target is scoped lab host
        "--reason",               # Include state reason (syn-ack, conn-refused, no-response)
        "-T3",                    # Conservative standard timing
        "-p",
        safe_ports,
        "-oX",
        "-",                      # Emit XML to stdout
    ]
    if ip_obj.version == 6:
        argv.append("-6")
    argv.append("--")             # End-of-options marker prevents IP/flag confusion
    argv.append(safe_ip)
    return argv


def _assess_port_concern(
    port: int,
    state: str,
    service: str,
    product: str,
    version: str,
) -> Tuple[str, str, str]:
    """Return (risk_level, security_concern, remediation) for a parsed Nmap port."""
    if state == "closed":
        return (
            "Informational",
            "Port is closed (RST received); no listening service is exposed on this port.",
            "No action required; keep unused services disabled.",
        )
    if state != "open":
        return (
            "Informational",
            f"Port state is '{state}' (packets filtered or dropped by firewall/network policy).",
            "Verify firewall rules match intended service exposure.",
        )

    svc_key = service.lower().strip()
    if svc_key in SERVICE_SECURITY_GUIDANCE:
        risk, concern, rem = SERVICE_SECURITY_GUIDANCE[svc_key]
    elif port in {3306, 5432, 6379}:
        fallback_map = {3306: "mysql", 5432: "postgresql", 6379: "redis"}
        risk, concern, rem = SERVICE_SECURITY_GUIDANCE[fallback_map[port]]
    else:
        _, desc, default_risk = COMMON_PORT_CATALOG.get(
            port, ("Unknown", "Listening TCP service", "Low")
        )
        risk = default_risk
        concern = f"{desc} is accepting TCP connections on port {port}."
        rem = "Confirm this service is required, enforce authentication/TLS, and restrict network access."

    if product or version:
        ver_str = f"{product} {version}".strip()
        concern += (
            f" Service banner detected: '{ver_str}'. Note: verify distribution patch levels "
            "before attributing version-based CVEs."
        )
    return risk, concern, rem


def parse_nmap_xml(xml_text: str, requested_ports: List[int]) -> Tuple[Optional[str], List[Dict[str, Any]], Dict[str, Any]]:
    """Safely parse Nmap XML output using defusedxml into structured port & summary dicts."""
    if not xml_text.strip():
        raise NmapExecutionError("Nmap returned empty XML output.")

    try:
        root = SafeET.fromstring(xml_text)
    except Exception as exc:
        raise NmapExecutionError(f"Failed to parse Nmap XML output: {exc}") from exc

    nmap_version = root.attrib.get("version")
    results_by_port: Dict[int, Dict[str, Any]] = {}

    for host_el in root.findall("host"):
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            port_id = int(port_el.attrib.get("portid", "0"))
            protocol = port_el.attrib.get("protocol", "tcp")
            state_el = port_el.find("state")
            raw_state = state_el.attrib.get("state", "filtered") if state_el is not None else "filtered"
            reason = state_el.attrib.get("reason", "") if state_el is not None else ""

            # Normalize compound states like open|filtered into filtered unless confirmed open
            norm_state = raw_state if raw_state in {"open", "closed", "filtered"} else "filtered"

            svc_el = port_el.find("service")
            if svc_el is not None:
                svc_name = svc_el.attrib.get("name", "unknown")
                product = svc_el.attrib.get("product", "")
                version = svc_el.attrib.get("version", "")
                extrainfo = svc_el.attrib.get("extrainfo", "")
            else:
                catalog_name = COMMON_PORT_CATALOG.get(port_id, ("unknown", "", ""))[0]
                svc_name = catalog_name.lower()
                product = ""
                version = ""
                extrainfo = ""

            risk, concern, remediation = _assess_port_concern(
                port=port_id,
                state=norm_state,
                service=svc_name,
                product=product,
                version=version,
            )

            results_by_port[port_id] = {
                "port": port_id,
                "protocol": protocol,
                "state": norm_state,
                "reason": reason,
                "service": svc_name,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
                "risk_level": risk,
                "security_concern": concern,
                "remediation": remediation,
            }

    # Ensure every requested port is represented cleanly
    ordered_results: List[Dict[str, Any]] = []
    for p in sorted(requested_ports):
        if p in results_by_port:
            ordered_results.append(results_by_port[p])
        else:
            ordered_results.append(
                {
                    "port": p,
                    "protocol": "tcp",
                    "state": "filtered",
                    "reason": "no-response",
                    "service": COMMON_PORT_CATALOG.get(p, ("unknown", "", ""))[0].lower(),
                    "product": "",
                    "version": "",
                    "extrainfo": "",
                    "risk_level": "Informational",
                    "security_concern": "No port response received within Nmap probe window.",
                    "remediation": "Verify firewall rules match intended service exposure.",
                }
            )

    open_cnt = sum(1 for r in ordered_results if r["state"] == "open")
    closed_cnt = sum(1 for r in ordered_results if r["state"] == "closed")
    filtered_cnt = sum(1 for r in ordered_results if r["state"] == "filtered")
    versions_cnt = sum(1 for r in ordered_results if r["state"] == "open" and (r["product"] or r["version"]))

    summary = {
        "total_ports": len(ordered_results),
        "open_count": open_cnt,
        "closed_count": closed_cnt,
        "filtered_count": filtered_cnt,
        "versions_identified": versions_cnt,
    }
    return nmap_version, ordered_results, summary


async def run_nmap_recon(
    validated_target: ValidatedTarget,
    requested_ports: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Execute Nmap safely against an explicitly authorized local laboratory target."""
    settings = get_settings()
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        raise NmapExecutionError(
            "Nmap binary is not installed in this runtime environment. "
            "Run VulnScope via Docker Compose (`docker compose up --build -d`) or install nmap locally."
        )

    if requested_ports:
        ports_to_scan = sorted({p for p in requested_ports if 1 <= p <= 65535})[:25]
    else:
        ports_to_scan = list(settings.default_lab_ports)[:25]

    if validated_target.port and validated_target.port not in ports_to_scan:
        ports_to_scan = sorted(set(ports_to_scan + [validated_target.port]))[:25]

    argv = _build_nmap_argv(nmap_bin, validated_target.resolved_ip, ports_to_scan)
    start_mono = time.monotonic()

    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=settings.nmap_timeout_seconds,
        )
    except asyncio.TimeoutError as exc:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        raise NmapExecutionError(
            f"Nmap scan exceeded timeout of {settings.nmap_timeout_seconds} seconds."
        ) from exc

    duration_ms = max(1, int((time.monotonic() - start_mono) * 1000))
    if proc.returncode != 0:
        err_text = stderr_b.decode("utf-8", errors="replace").strip()
        raise NmapExecutionError(f"Nmap exited with status {proc.returncode}: {err_text}")

    xml_text = stdout_b.decode("utf-8", errors="replace")
    nmap_version, port_results, summary = parse_nmap_xml(xml_text, ports_to_scan)

    logger.info(
        "Completed authorized Nmap recon",
        extra={
            "extra_data": {
                "target": validated_target.normalized_url,
                "ip": validated_target.resolved_ip,
                "open_ports": summary["open_count"],
                "duration_ms": duration_ms,
            }
        },
    )
    return {
        "nmap_version": nmap_version,
        "ports_scanned": ports_to_scan,
        "port_results": port_results,
        "summary": summary,
        "duration_ms": duration_ms,
    }
