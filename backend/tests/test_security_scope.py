"""Tests for authorization enforcement, target validation, and SSRF scope controls."""

import pytest

from app.core.config import Settings
from app.core.security import (
    ScopeValidationError,
    validate_authorized_ldap_target,
    validate_authorized_target,
)


def test_rejects_missing_authorization_confirmation():
    with pytest.raises(ScopeValidationError, match="Explicit authorization confirmation"):
        validate_authorized_target("http://127.0.0.1:8081", authorization_confirmed=False)


def test_allows_localhost_and_loopback():
    res = validate_authorized_target("http://127.0.0.1:8081", authorization_confirmed=True)
    assert res.hostname == "127.0.0.1"
    assert res.port == 8081
    assert res.resolved_ip == "127.0.0.1"

    res_local = validate_authorized_target("localhost:8082", authorization_confirmed=True)
    assert res_local.hostname == "localhost"
    assert res_local.scheme == "http"


def test_blocks_public_internet_ips_and_domains():
    with pytest.raises(ScopeValidationError):
        validate_authorized_target("http://8.8.8.8", authorization_confirmed=True)

    with pytest.raises(ScopeValidationError):
        validate_authorized_target("https://example.com", authorization_confirmed=True)


def test_blocks_aws_metadata_and_link_local_ssrf():
    with pytest.raises(ScopeValidationError):
        validate_authorized_target("http://169.254.169.254/latest/meta-data/", authorization_confirmed=True)


def test_blocks_unsupported_schemes_and_embedded_credentials():
    with pytest.raises(ScopeValidationError, match="Unsupported URL scheme"):
        validate_authorized_target("file:///etc/passwd", authorization_confirmed=True)

    with pytest.raises(ScopeValidationError, match="Embedded credentials"):
        validate_authorized_target("http://admin:secret@127.0.0.1:8081", authorization_confirmed=True)


def test_blocks_dns_resolving_to_public_ip(monkeypatch):
    settings = Settings(ALLOWED_LAB_HOSTS="evil-rebind.local")

    def fake_getaddrinfo(_host, _port, **_kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr("app.core.security.socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ScopeValidationError, match="unauthorized address"):
        validate_authorized_target("http://evil-rebind.local", authorization_confirmed=True, settings=settings)


def test_rejects_unauthorized_targets_before_dns_or_network_io(monkeypatch):
    def fail_if_dns_called(*_args, **_kwargs):
        raise AssertionError("socket.getaddrinfo must NOT be called for unpermitted hostnames/IPs")

    monkeypatch.setattr("app.core.security.socket.getaddrinfo", fail_if_dns_called)
    with pytest.raises(ScopeValidationError):
        validate_authorized_target("https://unauthorized-public.example", authorization_confirmed=True)
    with pytest.raises(ScopeValidationError):
        validate_authorized_target("http://8.8.8.8", authorization_confirmed=True)
    with pytest.raises(ScopeValidationError):
        validate_authorized_ldap_target("unauthorized-public.example", 389, authorization_confirmed=True)
    with pytest.raises(ScopeValidationError):
        validate_authorized_ldap_target("169.254.169.254", 389, authorization_confirmed=True)
