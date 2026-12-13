"""Unit and integration tests for Passive Website Analysis (public OSINT only)."""

import httpx
import pytest

from app.core.security import validate_passive_domain
from app.services.passive_intel_service import analyze_public_domain_passively


def test_passive_domain_validator_accepts_public_domains():
    assert validate_passive_domain("google.com") == "google.com"
    assert validate_passive_domain("https://Sub.Example.COM/path?q=1") == "sub.example.com"


def test_passive_domain_validator_rejects_local_ips_and_internal_hosts():
    for invalid in (
        "127.0.0.1",
        "169.254.169.254",
        "localhost",
        "insecure-app.local",
        "db.internal",
        "http://admin:pass@google.com",
        "not_a_domain",
    ):
        with pytest.raises(ValueError):
            validate_passive_domain(invalid)


@pytest.mark.asyncio
async def test_passive_service_parses_mocked_dns_and_ct_records(db_session):
    def doh_handler(request: httpx.Request) -> httpx.Response:
        qname = request.url.params.get("name", "")
        rtype = request.url.params.get("type", "")
        if qname == "example.org" and rtype == "A":
            return httpx.Response(200, json={"Answer": [{"name": "example.org", "data": "93.184.216.34", "TTL": 300}]})
        if qname == "example.org" and rtype == "TXT":
            return httpx.Response(200, json={"Answer": [{"name": "example.org", "data": '"v=spf1 -all"', "TTL": 3600}]})
        if qname == "_dmarc.example.org" and rtype == "TXT":
            return httpx.Response(200, json={"Answer": []})
        return httpx.Response(200, json={"Answer": []})

    def ct_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "common_name": "*.example.org",
                    "issuer_name": "C=US, O=DigiCert Inc",
                    "not_before": "2026-01-01T00:00:00",
                    "not_after": "2027-01-01T00:00:00",
                    "name_value": "*.example.org\nexample.org",
                }
            ],
        )

    record = await analyze_public_domain_passively(
        db=db_session,
        raw_domain="example.org",
        dns_transport=httpx.MockTransport(doh_handler),
        ct_transport=httpx.MockTransport(ct_handler),
    )

    assert record.domain == "example.org"
    assert record.provenance == "passive_live"
    assert len(record.dns_records["A"]) == 1
    assert record.certificate_summary["wildcard_certs_observed"] == 1

    obs_by_id = {o["observation_id"]: o for o in record.observations}
    assert "PASSIVE-DNS-SPF" in obs_by_id
    assert "strict fail" in obs_by_id["PASSIVE-DNS-SPF"]["summary"].lower()
    assert obs_by_id["PASSIVE-DNS-DMARC"]["severity"] == "Low"
    assert "Not a Confirmed Vulnerability" in obs_by_id["PASSIVE-DNS-DMARC"]["classification"]


def test_passive_api_endpoints_and_active_guard_preserved(client):
    # 1. Active assessment endpoint MUST STILL block google.com with 403
    active_res = client.post(
        "/api/assessments",
        json={
            "target": "https://google.com",
            "assessment_types": ["web"],
            "authorization_confirmed": True,
        },
    )
    assert active_res.status_code == 403

    # 2. Passive endpoint accepts google.com (uses offline demo fixture when live APIs disabled)
    passive_res = client.post("/api/passive/analyze", json={"domain": "google.com"})
    assert passive_res.status_code == 201
    payload = passive_res.json()
    assert payload["domain"] == "google.com"
    assert payload["provenance"] == "demo_fixture"
    assert "Passive Reconnaissance Only" in payload["disclaimer"]
    assert len(payload["dns_records"]["A"]) >= 1

    # 3. Passive endpoint rejects loopback/metadata IPs
    bad_passive = client.post("/api/passive/analyze", json={"domain": "127.0.0.1"})
    assert bad_passive.status_code == 400

    # 4. Passive history endpoint returns persisted record
    hist = client.get("/api/passive/history")
    assert hist.status_code == 200
    assert len(hist.json()) == 1
    assert hist.json()[0]["domain"] == "google.com"


def test_passive_analysis_serializes_cached_nvd_datetime(client, db_session):
    from datetime import datetime, timezone

    from app.models.models import VulnerabilityIntel

    db_session.add(
        VulnerabilityIntel(
            cve_id="CVE-2026-0001",
            description="OpenSSL cached advisory for passive serialization regression test.",
            published_date="2026-01-01T00:00:00",
            last_modified_date="2026-01-02T00:00:00",
            cvss_score=7.5,
            cvss_version="3.1",
            severity="High",
            references=["https://nvd.nist.gov/vuln/detail/CVE-2026-0001"],
            source="nvd_live",
            cached_at=datetime.now(timezone.utc),
        )
    )
    db_session.commit()

    res = client.post("/api/passive/analyze", json={"domain": "google.com"})
    assert res.status_code == 201
    assert res.json()["vulnerability_context"][0]["cve_id"] == "CVE-2026-0001"
