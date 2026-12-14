"""Tests for Authorized Nmap Recon and Passive Subdomain Discovery (crt.sh + DoH)."""

import httpx
import pytest

from app.scanners.nmap_scanner import (
    NmapExecutionError,
    _build_nmap_argv,
    parse_nmap_xml,
)
from app.services import subdomain_discovery_service
from app.services.subdomain_discovery_service import (
    build_domain_tree,
    discover_subdomains_passively,
    extract_unique_subdomains,
)

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="conn-refused" />
        <service name="ssh" />
      </port>
      <port protocol="tcp" portid="5432">
        <state state="filtered" reason="no-response" />
        <service name="postgresql" />
      </port>
      <port protocol="tcp" portid="8081">
        <state state="open" reason="syn-ack" />
        <service name="http" product="DemoApache" version="2.4.49" extrainfo="LabPython" />
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_nmap_argv_prevents_flag_and_shell_injection():
    argv = _build_nmap_argv("/usr/bin/nmap", "127.0.0.1", [8081, 22, 99999, -1])
    assert argv[0] == "/usr/bin/nmap"
    assert "-sT" in argv
    assert "-sV" in argv
    assert "--" in argv
    assert argv[-1] == "127.0.0.1"
    # Invalid ports excluded; valid ports sorted
    p_idx = argv.index("-p")
    assert argv[p_idx + 1] == "22,8081"

    with pytest.raises(ValueError):
        _build_nmap_argv("/usr/bin/nmap", "127.0.0.1; rm -rf /", [80])


def test_parse_nmap_xml_extracts_open_closed_filtered_and_versions():
    ver, results, summary = parse_nmap_xml(SAMPLE_NMAP_XML, [22, 5432, 8081])
    assert ver == "7.94"
    assert summary["open_count"] == 1
    assert summary["closed_count"] == 1
    assert summary["filtered_count"] == 1
    assert summary["versions_identified"] == 1

    by_port = {r["port"]: r for r in results}
    assert by_port[22]["state"] == "closed"
    assert by_port[5432]["state"] == "filtered"
    assert by_port[8081]["state"] == "open"
    assert by_port[8081]["product"] == "DemoApache"
    assert by_port[8081]["version"] == "2.4.49"
    assert "DemoApache 2.4.49" in by_port[8081]["security_concern"]


def test_nmap_xml_rejects_xxe_and_empty_output():
    with pytest.raises(NmapExecutionError):
        parse_nmap_xml("", [80])

    xxe_payload = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>'
    with pytest.raises(NmapExecutionError):
        parse_nmap_xml(xxe_payload, [80])


def test_nmap_api_enforces_scope_and_persists_results(client, monkeypatch):
    # 1. Missing authorization -> 403
    r_no_auth = client.post(
        "/api/recon/nmap",
        json={"target": "http://127.0.0.1:8081", "authorization_confirmed": False},
    )
    assert r_no_auth.status_code == 403

    # 2. Public target -> 403
    r_pub = client.post(
        "/api/recon/nmap",
        json={"target": "https://example.com", "authorization_confirmed": True},
    )
    assert r_pub.status_code == 403

    # 3. Metadata SSRF -> 403
    r_meta = client.post(
        "/api/recon/nmap",
        json={"target": "http://169.254.169.254/", "authorization_confirmed": True},
    )
    assert r_meta.status_code == 403

    # 4. Out-of-range port -> 422
    r_bad_port = client.post(
        "/api/recon/nmap",
        json={"target": "http://127.0.0.1:8081", "authorization_confirmed": True, "ports": [70000]},
    )
    assert r_bad_port.status_code == 422

    # 5. Mocked Nmap execution -> 201 + persisted history
    from app.api.routes import recon as recon_route

    async def fake_run_nmap(_validated, requested_ports=None):
        ports = requested_ports or [22, 8081]
        _ver, results, summary = parse_nmap_xml(SAMPLE_NMAP_XML, ports)
        return {
            "nmap_version": "7.94",
            "ports_scanned": ports,
            "port_results": results,
            "summary": summary,
            "duration_ms": 42,
        }

    monkeypatch.setattr(recon_route, "run_nmap_recon", fake_run_nmap)
    r_ok = client.post(
        "/api/recon/nmap",
        json={"target": "http://127.0.0.1:8081", "authorization_confirmed": True, "ports": [22, 5432, 8081]},
    )
    assert r_ok.status_code == 201
    data = r_ok.json()
    assert data["summary"]["open_count"] == 1
    assert data["summary"]["closed_count"] == 1
    assert data["summary"]["filtered_count"] == 1

    hist = client.get("/api/recon/nmap/history")
    assert hist.status_code == 200
    assert len(hist.json()) == 1


def test_subdomain_deduplication_and_tree_hierarchy():
    ct_entries = [
        {
            "common_name": "api.example.org",
            "issuer_name": "CA1",
            "not_before": "2025-01-01T00:00:00",
            "not_after": "2025-06-01T00:00:00",
            "name_value": "api.example.org\nv2.api.example.org\nunrelated.com",
        },
        {
            "common_name": "api.example.org",
            "issuer_name": "CA2",
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2026-06-01T00:00:00",
            "name_value": "api.example.org\nold.example.org",
        },
    ]
    unique = extract_unique_subdomains("example.org", ct_entries)
    names = [u["subdomain"] for u in unique]
    assert "unrelated.com" not in names
    assert names.count("api.example.org") == 1
    api_rec = next(u for u in unique if u["subdomain"] == "api.example.org")
    assert api_rec["cert_count"] == 2
    assert api_rec["first_seen"].startswith("2025-01-01")
    assert api_rec["last_seen"].startswith("2026-06-01")

    tree = build_domain_tree(
        "example.org",
        [
            {
                "subdomain": "api.example.org",
                "status": "verified_current",
                "dns_a": ["93.184.216.34"],
                "dns_aaaa": [],
                "dns_cname": [],
            },
            {
                "subdomain": "v2.api.example.org",
                "status": "historical_or_unresolved",
                "dns_a": [],
                "dns_aaaa": [],
                "dns_cname": [],
            },
        ],
    )
    assert tree["full_domain"] == "example.org"
    api_node = next(c for c in tree["children"] if c["full_domain"] == "api.example.org")
    assert api_node["status"] == "verified_current"
    assert api_node["children"][0]["full_domain"] == "v2.api.example.org"
    assert api_node["children"][0]["status"] == "historical_or_unresolved"


@pytest.mark.asyncio
async def test_passive_subdomain_discovery_with_mocked_crtsh_and_doh(db_session):
    def ct_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "common_name": "mail.example.org",
                    "issuer_name": "Let's Encrypt",
                    "not_before": "2026-01-01T00:00:00",
                    "not_after": "2026-04-01T00:00:00",
                    "name_value": "mail.example.org\nold-dev.example.org\n*.example.org",
                }
            ],
        )

    def doh_handler(req: httpx.Request) -> httpx.Response:
        name = req.url.params.get("name", "")
        rtype = req.url.params.get("type", "")
        if name == "mail.example.org" and rtype == "A":
            return httpx.Response(200, json={"Answer": [{"name": "mail.example.org", "data": "93.184.216.34", "TTL": 300}]})
        return httpx.Response(200, json={"Answer": []})

    run = await discover_subdomains_passively(
        db=db_session,
        raw_domain="example.org",
        ct_transport=httpx.MockTransport(ct_handler),
        dns_transport=httpx.MockTransport(doh_handler),
    )
    assert run.provenance == "passive_live"
    assert run.unique_subdomains == 3
    assert run.verified_count == 1
    assert run.historical_count == 2


def test_subdomain_api_endpoints_and_fixture_fallback(client):
    assert subdomain_discovery_service._is_in_domain_scope("a.google.com", "google.com") is True
    assert client.post("/api/recon/subdomains", json={"domain": "127.0.0.1"}).status_code == 400
    assert client.post("/api/recon/subdomains", json={"domain": "db.internal"}).status_code == 400

    res = client.post("/api/recon/subdomains", json={"domain": "google.com"})
    assert res.status_code == 201
    payload = res.json()
    assert payload["provenance"] == "demo_fixture"
    assert payload["verified_count"] >= 4
    assert payload["historical_count"] >= 1  # legacy-staging-2021.google.com + wildcard

    hist = client.get("/api/recon/subdomains/history")
    assert hist.status_code == 200
    assert len(hist.json()) == 1


@pytest.mark.asyncio
async def test_run_nmap_recon_subprocess_success_timeout_and_errors(monkeypatch):
    import asyncio
    import shutil

    from app.core.security import validate_authorized_target
    from app.scanners import nmap_scanner

    target = validate_authorized_target("http://127.0.0.1:8081", authorization_confirmed=True)

    # 1. Missing nmap binary raises NmapExecutionError
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(NmapExecutionError, match="not installed"):
        await nmap_scanner.run_nmap_recon(target, [8081])

    # 2. Successful mocked subprocess execution returning XML
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/nmap")

    class FakeSuccessProc:
        returncode = 0

        async def communicate(self):
            return SAMPLE_NMAP_XML.encode("utf-8"), b""

    async def fake_exec_ok(*argv, **_kwargs):
        assert argv[0] == "/usr/bin/nmap"
        assert "--" in argv and argv[-1] == "127.0.0.1"
        return FakeSuccessProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_ok)
    res = await nmap_scanner.run_nmap_recon(target, [22, 5432])
    assert res["nmap_version"] == "7.94"
    assert res["summary"]["open_count"] == 1
    assert 8081 in res["ports_scanned"]

    # 3. Non-zero exit code raises NmapExecutionError
    class FakeFailProc:
        returncode = 2

        async def communicate(self):
            return b"", b"Invalid option"

    async def fake_exec_fail(*_argv, **_kwargs):
        return FakeFailProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_fail)
    with pytest.raises(NmapExecutionError, match="exited with status 2"):
        await nmap_scanner.run_nmap_recon(target, [8081])

    # 4. Timeout kills child process cleanly
    killed = {"flag": False}

    class FakeSlowProc:
        returncode = None

        async def communicate(self):
            await asyncio.sleep(5)
            return b"", b""

        def kill(self):
            killed["flag"] = True

        async def wait(self):
            return -9

    async def fake_exec_timeout(*_argv, **_kwargs):
        return FakeSlowProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_timeout)
    monkeypatch.setattr(nmap_scanner, "get_settings", lambda: type("S", (), {"default_lab_ports": [8081], "nmap_timeout_seconds": 0.01})())
    with pytest.raises(NmapExecutionError, match="exceeded timeout"):
        await nmap_scanner.run_nmap_recon(target, [8081])
    assert killed["flag"] is True


def test_nmap_api_banner_to_cve_correlation(client, monkeypatch):
    from app.api.routes import recon as recon_route

    xml_openssl = """<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun scanner="nmap" version="7.95">
      <host>
        <ports>
          <port protocol="tcp" portid="8444">
            <state state="open" reason="syn-ack" />
            <service name="https" product="OpenSSL" version="3.0.2" />
          </port>
        </ports>
      </host>
    </nmaprun>
    """

    async def fake_run_nmap(_validated, requested_ports=None):
        ports = requested_ports or [8444]
        _ver, results, summary = parse_nmap_xml(xml_openssl, ports)
        return {
            "nmap_version": "7.95",
            "ports_scanned": ports,
            "port_results": results,
            "summary": summary,
            "duration_ms": 25,
        }

    monkeypatch.setattr(recon_route, "run_nmap_recon", fake_run_nmap)
    res = client.post(
        "/api/recon/nmap",
        json={"target": "https://127.0.0.1:8444", "authorization_confirmed": True, "ports": [8444]},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["summary"]["cve_candidates_count"] >= 1
    assert "Verify" in data["summary"]["cve_disclaimer"] or "Backport" in data["summary"]["cve_disclaimer"] or "Potential" in data["summary"]["cve_disclaimer"]
    port_row = data["port_results"][0]
    assert any(c["cve_id"] == "CVE-2022-3602" for c in port_row["cve_candidates"])
    assert all(c["confidence"] in {"Medium", "Low"} for c in port_row["cve_candidates"])
    assert all("Verify" in c["verification_status"] for c in port_row["cve_candidates"])
