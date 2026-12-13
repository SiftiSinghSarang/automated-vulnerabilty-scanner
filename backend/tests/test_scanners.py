"""Unit tests for Network, Web, and TLS assessment modules (Modules A, B, C)."""

import ipaddress
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.core.security import ScopeValidationError, validate_authorized_target
from app.scanners import network_scanner, tls_scanner
from app.scanners.web_scanner import run_web_assessment


class _FakeWriter:
    def close(self):
        return None

    async def wait_closed(self):
        return None


@pytest.mark.asyncio
async def test_network_scanner_detects_open_ports_and_sensitive_datastore(monkeypatch):
    async def fake_open_connection(_ip, port):
        if port in (8081, 5432):
            return object(), _FakeWriter()
        raise ConnectionRefusedError("closed")

    monkeypatch.setattr(network_scanner.asyncio, "open_connection", fake_open_connection)

    target = validate_authorized_target("http://127.0.0.1:8081", True)
    findings, meta = await network_scanner.run_network_assessment(
        target,
        requested_ports=[8081, 5432, 59999],
    )
    assert len(meta["open_ports"]) == 2
    assert findings[0].severity == "Informational"  # Open ports are not blindly labeled vulnerable
    titles = {f.title for f in findings}
    assert "Accessible TCP Services Inventory" in titles
    assert "Database or Cache Service Reachable on Port 5432 (PostgreSQL)" in titles


@pytest.mark.asyncio
async def test_web_scanner_insecure_vs_hardened_and_redirect_ssrf():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port == 8081:
            return httpx.Response(
                200,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Server", "DemoApache/2.4.49"),
                    ("X-Powered-By", "DemoFramework/1.2"),
                    ("Set-Cookie", "sid=abc123; Path=/"),
                ],
                text="<html><body>Insecure</body></html>",
            )
        if request.url.port == 8082:
            return httpx.Response(
                200,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "geolocation=()"),
                    ("Set-Cookie", "sid=abc123; Path=/; HttpOnly; Secure; SameSite=Strict"),
                ],
                text="<html><body>Hardened</body></html>",
            )
        if request.url.port == 8099:
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)

    # Insecure app checks
    target_ins = validate_authorized_target("http://127.0.0.1:8081", True)
    ins_findings, _ = await run_web_assessment(target_ins, transport=transport)
    ins_titles = {f.title for f in ins_findings}
    assert "Web Application Served Over Unencrypted HTTP" in ins_titles
    assert "Missing Content-Security-Policy (CSP) Header" in ins_titles
    assert "Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)" in ins_titles
    assert "Missing or Misconfigured X-Content-Type-Options Header" in ins_titles
    assert "Insecure Cookie Attributes on 'sid'" in ins_titles
    assert "Web Server Technology Information Disclosure" in ins_titles

    # Hardened HTTPS app checks
    target_sec = validate_authorized_target("https://127.0.0.1:8082", True)
    sec_findings, _ = await run_web_assessment(target_sec, transport=transport)
    assert sec_findings == []

    # Redirect SSRF block check
    target_redir = validate_authorized_target("http://127.0.0.1:8099", True)
    with pytest.raises(ScopeValidationError, match="Blocked unsafe redirect target"):
        await run_web_assessment(target_redir, transport=transport)


def test_tls_certificate_analyzer_detects_expired_and_mismatch():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wronghost.local")])
    now = datetime.now(timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=450))
        .not_valid_after(now - timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("wronghost.local"), x509.IPAddress(ipaddress.ip_address("10.0.0.5"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)

    findings, meta = tls_scanner.analyze_certificate_bytes(
        der,
        hostname="localhost",
        tls_version="TLSv1.0",
        cipher_info=("TLS_RSA_WITH_AES_128_CBC_SHA", "TLSv1.0", 128),
    )
    titles = {f.title for f in findings}
    assert meta["is_self_signed"] is True
    assert meta["hostname_match"] is False
    assert "TLS Certificate Expired" in titles
    assert "TLS Certificate Hostname Mismatch" in titles
    assert "Self-Signed TLS Certificate Detected" in titles
    assert "Deprecated TLS Protocol Version Negotiated (TLSv1.0)" in titles


@pytest.mark.asyncio
async def test_tls_assessment_handles_connection_failure(monkeypatch):
    def fail_sync(*_args, **_kwargs):
        raise ConnectionRefusedError("Connection refused")

    monkeypatch.setattr(tls_scanner, "_sync_tls_inspect", fail_sync)
    target = validate_authorized_target("https://127.0.0.1:8444", True)
    findings, meta = await tls_scanner.run_tls_assessment(target)
    assert meta["tls_available"] is False
    assert len(findings) == 1
    assert findings[0].severity == "Medium"
