"""Unit and API integration tests for Active Directory Asset Discovery & Security Auditing."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from app.core.security import ScopeValidationError, validate_authorized_ldap_target
from app.scanners.ad_auditor import (
    UAC_DISABLED,
    UAC_DONT_EXPIRE_PASSWORD,
    UAC_DONT_REQ_PREAUTH,
    UAC_PASSWD_NOTREQD,
    UAC_SERVER_TRUST_ACCOUNT,
    UAC_TRUSTED_FOR_DELEGATION,
    analyze_directory_entries,
    decode_uac_flags,
    load_ldif_entries,
    query_ldap_entries,
)


def test_ldap_scope_rejects_unconfirmed_authorization():
    with pytest.raises(ScopeValidationError, match="Explicit authorization confirmation"):
        validate_authorized_ldap_target("127.0.0.1", 3389, authorization_confirmed=False)


def test_ldap_scope_allows_authorized_loopback():
    host, resolved_ip, port = validate_authorized_ldap_target(
        "127.0.0.1",
        3389,
        authorization_confirmed=True,
    )
    assert host == "127.0.0.1"
    assert resolved_ip == "127.0.0.1"
    assert port == 3389


def test_ldap_scope_blocks_public_targets_and_metadata_ssrf():
    with pytest.raises(ScopeValidationError):
        validate_authorized_ldap_target("example.com", 389, authorization_confirmed=True)

    with pytest.raises(ScopeValidationError):
        validate_authorized_ldap_target("8.8.8.8", 389, authorization_confirmed=True)

    with pytest.raises(ScopeValidationError):
        validate_authorized_ldap_target("169.254.169.254", 389, authorization_confirmed=True)


def test_decode_uac_flags_bitmask():
    combined = (
        UAC_DISABLED
        | UAC_PASSWD_NOTREQD
        | UAC_DONT_EXPIRE_PASSWORD
        | UAC_TRUSTED_FOR_DELEGATION
        | UAC_DONT_REQ_PREAUTH
    )
    flags = decode_uac_flags(combined)
    assert "DISABLED" in flags
    assert "PASSWD_NOTREQD" in flags
    assert "DONT_EXPIRE_PASSWORD" in flags
    assert "TRUSTED_FOR_DELEGATION" in flags
    assert "DONT_REQ_PREAUTH" in flags

    dc_flags = decode_uac_flags(UAC_SERVER_TRUST_ACCOUNT)
    assert "ENABLED" in dc_flags
    assert "DOMAIN_CONTROLLER" in dc_flags


def test_analyze_synthetic_seed_ldif_inventory_and_findings():
    entries = load_ldif_entries()
    assert len(entries) > 20

    # Ensure no entry retains userPassword
    for _dn, attrs in entries:
        assert all(k.lower() != "userpassword" for k in attrs)

    result = analyze_directory_entries(
        entries=entries,
        base_dn="dc=vulnscope,dc=lab",
        inactive_days_threshold=90,
    )

    counts = result["counts"]
    assert counts["domain_controllers"] == 2
    assert counts["computers"] == 4
    assert counts["users"] == 9
    assert counts["groups"] == 5
    assert counts["gpos"] == 3
    assert counts["trusts"] == 2
    assert counts["privileged_accounts"] >= 3
    assert counts["service_accounts"] >= 2
    assert counts["inactive_accounts"] >= 1

    # Verify nested OU tree preserves Engineering and Finance inside CorpUsers
    root = result["ou_tree"]
    corp_ou = next((child for child in root["children"] if "CorpUsers" in child["name"]), None)
    assert corp_ou is not None
    nested_names = {c["name"] for c in corp_ou["children"]}
    assert "OU=Engineering" in nested_names
    assert "OU=Finance" in nested_names

    # Verify expected security findings are flagged
    titles = [f.title for f in result["raw_findings"]]
    assert any("Weak Domain Minimum Password Length" in t for t in titles)
    assert any("Account Lockout Threshold Disabled" in t for t in titles)
    assert any("Unconstrained Kerberos Delegation" in t for t in titles)
    assert any("SID Filtering Disabled on Domain Trust" in t for t in titles)
    assert any("Kerberoastable" in t for t in titles)
    assert any("AS-REP Roasting" in t for t in titles)
    assert any("Over-Privileged Service Account" in t for t in titles)
    assert any("Password Not Required" in t for t in titles)


def test_query_ldap_entries_enforces_read_only_and_strips_passwords():
    fake_entry = SimpleNamespace(
        entry_dn="cn=alice.chen,ou=Engineering,ou=CorpUsers,dc=vulnscope,dc=lab",
        entry_attributes_as_dict={
            "objectClass": ["inetOrgPerson", "vulnAdUser"],
            "sAMAccountName": ["alice.chen"],
            "userPassword": ["SecretShouldNotLeak"],
        },
    )
    mock_conn = MagicMock()
    mock_conn.entries = [fake_entry]

    with patch("app.scanners.ad_auditor.Server") as mock_server_cls, patch(
        "app.scanners.ad_auditor.Connection", return_value=mock_conn
    ) as mock_conn_cls:
        entries = query_ldap_entries(
            resolved_ip="127.0.0.1",
            port=3389,
            base_dn="dc=vulnscope,dc=lab",
            bind_dn="cn=svc-vulnscope-ro,ou=ServiceAccounts,dc=vulnscope,dc=lab",
            bind_password="readonly-pass",
        )

    mock_server_cls.assert_called_once()
    _, kwargs = mock_conn_cls.call_args
    assert kwargs["read_only"] is True
    assert kwargs["auto_bind"] is True
    mock_conn.unbind.assert_called_once()

    assert len(entries) == 1
    dn, attrs = entries[0]
    assert dn.startswith("cn=alice.chen")
    assert attrs["sAMAccountName"] == ["alice.chen"]
    assert "userPassword" not in attrs


def test_ad_api_scope_enforcement_and_fixture_audit_exports(client):
    # 1. Reject missing authorization
    r_unauth = client.post(
        "/api/ad/audit",
        json={
            "host": "127.0.0.1",
            "port": 3389,
            "base_dn": "dc=vulnscope,dc=lab",
            "authorization_confirmed": False,
            "use_demo_fixture": True,
        },
    )
    assert r_unauth.status_code == 403

    # 2. Reject public domain target even when authorization is checked
    r_public = client.post(
        "/api/ad/audit",
        json={
            "host": "example.com",
            "port": 389,
            "base_dn": "dc=example,dc=com",
            "authorization_confirmed": True,
            "use_demo_fixture": True,
        },
    )
    assert r_public.status_code == 403

    # 3. Succeed against authorized loopback using synthetic LDIF fixture
    r_ok = client.post(
        "/api/ad/audit",
        json={
            "host": "127.0.0.1",
            "port": 3389,
            "base_dn": "dc=vulnscope,dc=lab",
            "authorization_confirmed": True,
            "inactive_days_threshold": 90,
            "use_demo_fixture": True,
        },
    )
    assert r_ok.status_code == 201
    data = r_ok.json()
    audit_id = data["id"]
    assert data["provenance"] == "ldif_fixture"
    assert len(data["domain_controllers"]) == 2
    assert len(data["users"]) == 9
    assert len(data["findings"]) >= 8

    # 4. List & detail retrieval
    r_list = client.get("/api/ad/audits")
    assert r_list.status_code == 200
    assert any(item["id"] == audit_id for item in r_list.json())

    r_detail = client.get(f"/api/ad/audits/{audit_id}")
    assert r_detail.status_code == 200
    assert r_detail.json()["base_dn"] == "dc=vulnscope,dc=lab"

    # 5. Export JSON, CSV, and PDF
    r_json = client.get(f"/api/ad/audits/{audit_id}/export?format=json")
    assert r_json.status_code == 200
    assert r_json.json()["provenance"] == "ldif_fixture"

    r_csv = client.get(f"/api/ad/audits/{audit_id}/export?format=csv")
    assert r_csv.status_code == 200
    assert "DomainController" in r_csv.text
    assert "DC01-LAB" in r_csv.text

    r_pdf = client.get(f"/api/ad/audits/{audit_id}/export?format=pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF")


def test_ad_api_live_ldap_path_with_mocked_directory(client):
    sample_entries = load_ldif_entries()
    with patch("app.scanners.ad_auditor.query_ldap_entries", return_value=sample_entries):
        res = client.post(
            "/api/ad/audit",
            json={
                "host": "127.0.0.1",
                "port": 3389,
                "base_dn": "dc=vulnscope,dc=lab",
                "authorization_confirmed": True,
                "use_demo_fixture": False,
            },
        )
    assert res.status_code == 201
    assert res.json()["provenance"] == "ldap_live"
