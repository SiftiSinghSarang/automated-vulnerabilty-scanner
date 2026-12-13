"""TLS and Digital Certificate Assessment Module (Module C)."""

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import ValidatedTarget
from app.risk.engine import RawFinding

logger = get_logger(__name__)


def _format_x509_name(name: x509.Name) -> str:
    """Format an X.509 Distinguished Name into a readable string."""
    return ", ".join(f"{attr.oid._name}={attr.value}" for attr in name)


def _extract_san_dns_and_ips(cert: x509.Certificate) -> Tuple[List[str], List[str]]:
    """Extract Subject Alternative Name DNS entries and IP entries."""
    dns_names: List[str] = []
    ip_names: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns_names = san_ext.value.get_values_for_type(x509.DNSName)
        ip_names = [str(ip) for ip in san_ext.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    return dns_names, ip_names


def _hostname_matches_cert(hostname: str, cert: x509.Certificate) -> bool:
    """Verify whether the target hostname or IP matches the certificate SANs or CN."""
    clean_host = hostname.lower().strip("[]")
    dns_names, ip_names = _extract_san_dns_and_ips(cert)

    try:
        ipaddress.ip_address(clean_host)
        return clean_host in ip_names
    except ValueError:
        pass

    candidates = [d.lower() for d in dns_names]
    if not candidates:
        # Legacy fallback to Common Name when SAN extension is absent
        for attr in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME):
            candidates.append(str(attr.value).lower())

    for pattern in candidates:
        if pattern == clean_host:
            return True
        if pattern.startswith("*.") and clean_host.count(".") >= 1:
            suffix = pattern[1:]  # '.example.local'
            if clean_host.endswith(suffix) and clean_host.count(".") == suffix.count("."):
                return True
    return False


def analyze_certificate_bytes(
    der_bytes: bytes,
    hostname: str,
    tls_version: Optional[str] = None,
    cipher_info: Optional[Tuple[str, str, int]] = None,
) -> Tuple[List[RawFinding], Dict]:
    """Inspect a DER-encoded X.509 certificate and TLS session metadata."""
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    subject_str = _format_x509_name(cert.subject)
    issuer_str = _format_x509_name(cert.issuer)
    dns_sans, ip_sans = _extract_san_dns_and_ips(cert)
    is_self_signed = cert.issuer == cert.subject
    validity_days = (not_after - not_before).days
    days_remaining = (not_after - now).days
    hostname_match = _hostname_matches_cert(hostname, cert)

    public_key = cert.public_key()
    key_info = "Unknown"
    weak_key = False
    if isinstance(public_key, rsa.RSAPublicKey):
        key_info = f"RSA-{public_key.key_size}"
        weak_key = public_key.key_size < 2048
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_info = f"ECDSA-{public_key.key_size}"
        weak_key = public_key.key_size < 256

    findings: List[RawFinding] = []

    # 1. Expiration & Not-Yet-Valid
    if now > not_after:
        findings.append(
            RawFinding(
                title="TLS Certificate Expired",
                category="TLS & Certificate Management",
                module="tls",
                severity="High",
                confidence="Confirmed",
                finding_classification="Confirmed Configuration Finding",
                description=(
                    f"The TLS certificate for '{hostname}' expired on {not_after.isoformat()} "
                    f"({abs(days_remaining)} day(s) ago)."
                ),
                evidence=f"Subject: {subject_str}; NotAfter: {not_after.isoformat()}",
                impact=(
                    "Clients cannot verify server identity and modern browsers block connections "
                    "or train users to bypass certificate warnings."
                ),
                remediation="Renew and deploy a valid certificate immediately; automate renewal via ACME/certbot.",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
            )
        )
    elif now < not_before:
        findings.append(
            RawFinding(
                title="TLS Certificate Not Yet Valid",
                category="TLS & Certificate Management",
                module="tls",
                severity="High",
                confidence="Confirmed",
                description=f"Certificate NotBefore date ({not_before.isoformat()}) is in the future.",
                evidence=f"Subject: {subject_str}; NotBefore: {not_before.isoformat()}",
                impact="TLS clients reject certificates whose validity period has not started.",
                remediation="Check system clock synchronization (NTP) and re-issue the certificate.",
                references=["https://datatracker.ietf.org/doc/html/rfc5280"],
            )
        )
    elif days_remaining <= 30:
        findings.append(
            RawFinding(
                title=f"TLS Certificate Expiring Soon ({days_remaining} Days Remaining)",
                category="TLS & Certificate Management",
                module="tls",
                severity="Medium",
                confidence="Confirmed",
                description=f"The certificate expires on {not_after.isoformat()} ({days_remaining} days left).",
                evidence=f"Subject: {subject_str}; NotAfter: {not_after.isoformat()}",
                impact="Unmonitored certificate expiration causes sudden service outages.",
                remediation="Rotate the certificate before expiration and enable automated monitoring.",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
            )
        )

    # 2. Hostname mismatch
    if not hostname_match:
        findings.append(
            RawFinding(
                title="TLS Certificate Hostname Mismatch",
                category="TLS & Certificate Management",
                module="tls",
                severity="High",
                confidence="Confirmed",
                description=(
                    f"Target hostname '{hostname}' does not match the certificate Subject Alternative Names "
                    f"(DNS={dns_sans}, IP={ip_sans})."
                ),
                evidence=f"Target: {hostname}; Cert SAN DNS: {dns_sans}; Cert SAN IP: {ip_sans}",
                impact=(
                    "Hostname mismatch breaks RFC 6125 identity verification, preventing clients from "
                    "distinguishing legitimate services from misdirected or impersonated hosts."
                ),
                remediation="Re-issue the certificate with the exact target hostname/IP included in the SAN extension.",
                references=["https://datatracker.ietf.org/doc/html/rfc6125"],
            )
        )

    # 3. Self-signed distinction (Dev lab vs Production)
    if is_self_signed:
        is_local_host = hostname in {"localhost", "127.0.0.1", "::1", "demo-tls", "insecure-app", "secure-app"}
        findings.append(
            RawFinding(
                title="Self-Signed TLS Certificate Detected",
                category="TLS & Certificate Management",
                module="tls",
                severity="Low" if is_local_host else "Medium",
                confidence="Confirmed",
                description=(
                    "The certificate's Issuer matches its Subject (self-signed). "
                    + (
                        "In a local development or laboratory environment, self-signed certificates are expected "
                        "for testing encryption, but in production they lack third-party CA trust."
                        if is_local_host
                        else "Self-signed certificates should not be exposed in production environments."
                    )
                ),
                evidence=f"Issuer: {issuer_str} | Subject: {subject_str}",
                impact=(
                    "Without a trusted Certificate Authority (CA) chain, clients cannot verify server "
                    "authenticity unless the certificate is explicitly pinned or trusted locally."
                ),
                remediation=(
                    "Keep self-signed certificates strictly confined to isolated lab/dev hosts; "
                    "use a trusted public CA (e.g., Let's Encrypt) or internal enterprise PKI for production."
                ),
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
            )
        )

    # 4. Excessive validity period (> 398 days CA/Browser Forum guideline)
    if validity_days > 398:
        findings.append(
            RawFinding(
                title=f"Excessively Long Certificate Validity Period ({validity_days} Days)",
                category="TLS & Certificate Management",
                module="tls",
                severity="Low",
                confidence="Confirmed",
                description=(
                    f"The certificate validity span is {validity_days} days, exceeding modern CA/Browser Forum "
                    "398-day maximum lifetime standards."
                ),
                evidence=f"NotBefore: {not_before.isoformat()}; NotAfter: {not_after.isoformat()}",
                impact="Long-lived certificates increase exposure windows if private keys are compromised.",
                remediation="Issue shorter-lived certificates (90 to 398 days) with automated rotation.",
                references=["https://cabforum.org/"],
            )
        )

    # 5. Weak key size
    if weak_key:
        findings.append(
            RawFinding(
                title=f"Weak Certificate Public Key Size ({key_info})",
                category="Cryptographic Strength",
                module="tls",
                severity="High",
                confidence="Confirmed",
                description=f"Certificate uses {key_info}, which falls below modern minimum key strength requirements.",
                evidence=f"Public key algorithm/size: {key_info}",
                impact="Insufficient key lengths weaken cryptographic resistance against factoring or discrete-log attacks.",
                remediation="Generate certificates using RSA >= 2048 bits or ECDSA P-256/P-384.",
                references=["https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final"],
            )
        )

    # 6. TLS Protocol Version
    if tls_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        findings.append(
            RawFinding(
                title=f"Deprecated TLS Protocol Version Negotiated ({tls_version})",
                category="Cryptographic Strength",
                module="tls",
                severity="High",
                confidence="Confirmed",
                description=f"The server negotiated {tls_version}, which is deprecated by RFC 8996.",
                evidence=f"Negotiated TLS version: {tls_version}; Cipher: {cipher_info}",
                impact="Legacy TLS versions suffer from known protocol weaknesses (e.g., POODLE, BEAST).",
                remediation="Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
                references=["https://datatracker.ietf.org/doc/html/rfc8996"],
            )
        )
    elif tls_version:
        findings.append(
            RawFinding(
                title=f"TLS Handshake Summary ({tls_version})",
                category="TLS & Certificate Management",
                module="tls",
                severity="Informational",
                confidence="Confirmed",
                finding_classification="Informational Observation",
                description=(
                    f"Successfully inspected TLS configuration on {hostname}. "
                    f"Negotiated {tls_version} with cipher {cipher_info[0] if cipher_info else 'unknown'}."
                ),
                evidence=(
                    f"TLS Version: {tls_version}; Cipher: {cipher_info}; Key: {key_info}; "
                    f"Issuer: {issuer_str}; Valid until: {not_after.isoformat()}"
                ),
                impact="Informational baseline record of active cryptographic configuration.",
                remediation="Continue prioritizing TLS 1.3 and AEAD cipher suites (AES-GCM, ChaCha20-Poly1305).",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
            )
        )

    metadata = {
        "subject": subject_str,
        "issuer": issuer_str,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "validity_days": validity_days,
        "is_self_signed": is_self_signed,
        "hostname_match": hostname_match,
        "san_dns": dns_sans,
        "san_ip": ip_sans,
        "public_key": key_info,
        "tls_version": tls_version,
        "cipher": cipher_info,
    }
    return findings, metadata


def _sync_tls_inspect(
    resolved_ip: str,
    hostname: str,
    port: int,
    timeout: float,
) -> Tuple[List[RawFinding], Dict]:
    """Perform synchronous TLS handshake and extract peer certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Intentionally inspect untrusted/self-signed lab certs so Module C can report exact flaws
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((resolved_ip, port), timeout=timeout) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)
            tls_version = tls_sock.version()
            cipher_info = tls_sock.cipher()

    if not der_cert:
        raise ValueError("Server did not present a peer X.509 certificate.")

    return analyze_certificate_bytes(
        der_bytes=der_cert,
        hostname=hostname,
        tls_version=tls_version,
        cipher_info=cipher_info,
    )


async def run_tls_assessment(validated_target: ValidatedTarget) -> Tuple[List[RawFinding], Dict]:
    """Run TLS and certificate inspection against an authorized laboratory endpoint."""
    settings = get_settings()
    port = validated_target.port or (443 if validated_target.scheme == "https" else 8444)

    try:
        findings, metadata = await asyncio.to_thread(
            _sync_tls_inspect,
            validated_target.resolved_ip,
            validated_target.hostname,
            port,
            settings.web_request_timeout_seconds,
        )
        logger.info(
            "Completed TLS certificate assessment",
            extra={"extra_data": {"host": validated_target.hostname, "port": port}},
        )
        return findings, metadata
    except (ssl.SSLError, ConnectionRefusedError, TimeoutError, OSError, ValueError) as exc:
        finding = RawFinding(
            title=f"TLS Service Unavailable or Handshake Failed on Port {port}",
            category="TLS & Certificate Management",
            module="tls",
            severity="Informational" if validated_target.scheme == "http" else "Medium",
            confidence="Confirmed",
            finding_classification="Confirmed Configuration Finding",
            description=(
                f"Could not complete a TLS handshake with {validated_target.hostname}:{port}. "
                f"Detail: {exc}"
            ),
            evidence=f"Target {validated_target.resolved_ip}:{port} TLS error: {exc}",
            impact="No TLS encryption is available on the tested port, or the service only speaks plaintext HTTP.",
            remediation="Ensure a TLS listener is configured on the HTTPS port with valid X.509 certificates.",
            references=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
        )
        return [finding], {"port": port, "tls_available": False, "error": str(exc)}
