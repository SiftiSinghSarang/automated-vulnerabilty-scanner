"""Authorized Network Assessment Module (Module A)."""

import asyncio
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import ValidatedTarget
from app.risk.engine import RawFinding

logger = get_logger(__name__)

# Common service descriptions and contextual exposure notes
COMMON_PORT_CATALOG: Dict[int, Tuple[str, str, str]] = {
    22: ("SSH", "Remote shell administration", "Low"),
    80: ("HTTP", "Unencrypted web service", "Low"),
    443: ("HTTPS", "Encrypted TLS web service", "Informational"),
    3000: ("Dev Web / Node", "Development frontend or API server", "Low"),
    3306: ("MySQL", "Relational database service", "Medium"),
    5000: ("Flask / Python Web", "Application server", "Low"),
    5432: ("PostgreSQL", "Relational database service", "Medium"),
    6379: ("Redis", "In-memory datastore (often unauthenticated by default)", "Medium"),
    8000: ("FastAPI / HTTP Alt", "API or development web service", "Low"),
    8080: ("HTTP Proxy / App", "Alternative HTTP application port", "Low"),
    8081: ("Demo Web App", "Laboratory HTTP service", "Low"),
    8082: ("Demo Web App", "Laboratory HTTP service", "Low"),
    8443: ("HTTPS Alt", "Alternative TLS web service", "Informational"),
    8444: ("Demo TLS App", "Laboratory TLS service", "Informational"),
    9000: ("App / Admin Service", "Internal application or management port", "Low"),
}


async def _probe_tcp_port(
    ip_address: str,
    port: int,
    timeout: float,
) -> Dict[str, object]:
    """Perform a single non-intrusive TCP connect check with strict timeout."""
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        conn = asyncio.open_connection(ip_address, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        service_name, service_desc, _ = COMMON_PORT_CATALOG.get(
            port, ("Unknown", "Unmapped TCP service", "Informational")
        )
        return {
            "port": port,
            "status": "open",
            "service": service_name,
            "description": service_desc,
            "checked_at": checked_at,
        }
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        service_name, service_desc, _ = COMMON_PORT_CATALOG.get(
            port, ("Unknown", "Unmapped TCP service", "Informational")
        )
        return {
            "port": port,
            "status": "closed_or_filtered",
            "service": service_name,
            "description": service_desc,
            "checked_at": checked_at,
        }


async def run_network_assessment(
    validated_target: ValidatedTarget,
    requested_ports: Optional[List[int]] = None,
) -> Tuple[List[RawFinding], Dict]:
    """Assess a bounded list of TCP ports on an explicitly authorized local lab target.

    Note: An open port is NOT automatically classified as a vulnerability. Only exposed
    sensitive internal services (e.g., databases or unencrypted management ports) are
    flagged above Informational, with remediation focused on network segmentation.
    """
    settings = get_settings()
    allowed_ports = settings.default_lab_ports

    if requested_ports:
        # Enforce bounded, sanitized port list (max 25 ports)
        ports_to_check = sorted({p for p in requested_ports if 1 <= p <= 65535})[:25]
    else:
        ports_to_check = list(allowed_ports)

    if validated_target.port and validated_target.port not in ports_to_check:
        ports_to_check.append(validated_target.port)
        ports_to_check = sorted(set(ports_to_check))

    port_results: List[Dict] = []
    # Conservative sequential/small-batch probing with brief pacing to avoid aggressive traffic
    for port in ports_to_check:
        result = await _probe_tcp_port(
            validated_target.resolved_ip,
            port,
            timeout=settings.scan_timeout_seconds,
        )
        port_results.append(result)
        await asyncio.sleep(0.02)

    open_ports = [item for item in port_results if item["status"] == "open"]
    findings: List[RawFinding] = []

    if not open_ports:
        findings.append(
            RawFinding(
                title="No Accessible Ports Detected in Authorized Port Scope",
                category="Network Exposure",
                module="network",
                severity="Informational",
                confidence="Confirmed",
                finding_classification="Informational Observation",
                description=(
                    f"Tested {len(ports_to_check)} bounded TCP ports on {validated_target.hostname} "
                    f"({validated_target.resolved_ip}); none accepted a TCP connection."
                ),
                evidence=f"Ports checked: {ports_to_check}; Open ports: []",
                impact="No exposed TCP services were observed within the checked port list.",
                remediation="Continue restricting host firewall rules to required services only.",
                references=["https://csrc.nist.gov/publications/detail/sp/800-123/final"],
            )
        )
    else:
        summary_ports = ", ".join(f"{p['port']}/{p['service']}" for p in open_ports)
        findings.append(
            RawFinding(
                title="Accessible TCP Services Inventory",
                category="Network Exposure",
                module="network",
                severity="Informational",
                confidence="Confirmed",
                finding_classification="Informational Observation",
                description=(
                    f"Identified {len(open_ports)} reachable TCP port(s) out of {len(ports_to_check)} "
                    f"checked on {validated_target.hostname} ({validated_target.resolved_ip}). "
                    "An open port alone is not a vulnerability; verify each service is intentionally exposed."
                ),
                evidence=f"Open ports discovered: {summary_ports}",
                impact=(
                    "Each reachable network service expands the attack surface if unnecessary "
                    "for the host's intended role."
                ),
                remediation=(
                    "Review the service inventory, bind internal-only services to 127.0.0.1, "
                    "and enforce host-based firewall rules (pf/iptables/Security Groups)."
                ),
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/",
                    "https://csrc.nist.gov/publications/detail/sp/800-123/final",
                ],
            )
        )

        # Flag sensitive datastore/admin ports if reachable
        sensitive_ports = {3306, 5432, 6379}
        for item in open_ports:
            port_num = int(item["port"])
            if port_num in sensitive_ports:
                findings.append(
                    RawFinding(
                        title=f"Database or Cache Service Reachable on Port {port_num} ({item['service']})",
                        category="Service Exposure",
                        module="network",
                        severity="Medium",
                        confidence="High",
                        finding_classification="Confirmed Configuration Finding",
                        description=(
                            f"The {item['service']} service on port {port_num} accepted a TCP connection "
                            f"on {validated_target.resolved_ip}. Datastores should not be directly reachable "
                            "outside tightly scoped application subnets."
                        ),
                        evidence=f"TCP connect succeeded to {validated_target.resolved_ip}:{port_num} at {item['checked_at']}",
                        impact=(
                            "If exposed beyond localhost or lacking strong authentication/TLS, "
                            "unauthorized clients could attempt direct datastore access."
                        ),
                        remediation=(
                            f"Bind {item['service']} to loopback or an isolated backend Docker network, "
                            "require TLS and authentication, and block external port access."
                        ),
                        references=[
                            "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html"
                        ],
                    )
                )

    metadata = {
        "resolved_ip": validated_target.resolved_ip,
        "ports_checked": len(ports_to_check),
        "open_ports": open_ports,
        "port_results": port_results,
    }
    logger.info(
        "Completed authorized network assessment",
        extra={"extra_data": {"host": validated_target.hostname, "open_count": len(open_ports)}},
    )
    return findings, metadata
