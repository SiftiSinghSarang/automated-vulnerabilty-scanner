"""Tests for NIST NVD Vulnerability Intelligence caching and mocked API responses (Module D)."""

import pytest

from app.services import nvd_service


@pytest.mark.asyncio
async def test_nvd_fixture_fallback_when_live_disabled(db_session):
    res = await nvd_service.search_cves(db_session, "CVE-2024-3094")
    assert res["source_summary"] == "demo_fixture"
    assert res["total_results"] == 1
    assert res["items"][0]["cve_id"] == "CVE-2024-3094"
    assert res["items"][0]["cvss_score"] == 10.0


@pytest.mark.asyncio
async def test_nvd_live_mock_and_sqlite_cache(db_session, monkeypatch):
    mock_item = {
        "cve_id": "CVE-2025-9999",
        "description": "Mocked test vulnerability in lab component.",
        "published_date": "2025-01-01T00:00:00.000",
        "last_modified_date": "2025-01-02T00:00:00.000",
        "cvss_score": 8.1,
        "cvss_version": "3.1",
        "severity": "High",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-9999"],
        "source": "nvd_live",
    }

    async def fake_fetch(_query):
        return [mock_item], None

    monkeypatch.setattr(nvd_service, "_fetch_from_nvd_api", fake_fetch)

    first = await nvd_service.search_cves(db_session, "CVE-2025-9999")
    assert first["source_summary"] == "nvd_live"
    assert first["items"][0]["cve_id"] == "CVE-2025-9999"

    # Second query should hit local SQLite cache without calling _fetch_from_nvd_api
    async def fail_if_called(_query):
        raise AssertionError("Should have served from local cache")

    monkeypatch.setattr(nvd_service, "_fetch_from_nvd_api", fail_if_called)
    second = await nvd_service.search_cves(db_session, "CVE-2025-9999")
    assert second["source_summary"] == "local_cache"
    assert second["items"][0]["source"] == "local_cache"


@pytest.mark.asyncio
async def test_software_version_cve_matching_confidence_and_disclaimers(db_session):
    # OpenSSL 3.0.2 matches CVE-2022-3602 description referencing 3.0.0 through 3.0.6 -> Medium confidence
    ssl_res = await nvd_service.match_software_version_cves(db_session, product="OpenSSL", version="3.0.2")
    assert ssl_res["normalized_query"] == "openssl"
    assert "do not account for OS vendor" in ssl_res["disclaimer"]
    assert ssl_res["total_matches"] >= 1
    top = next(m for m in ssl_res["matches"] if m["cve_id"] == "CVE-2022-3602")
    assert top["confidence"] == "Medium"
    assert "Potential Vulnerability" in top["verification_status"]

    # Product match without matching version token in advisory -> Low confidence
    ssh_res = await nvd_service.match_software_version_cves(db_session, product="OpenSSH", version="9.9p9")
    assert ssh_res["total_matches"] >= 1
    assert ssh_res["matches"][0]["confidence"] == "Low"

    # Verify version-specific fixture still surfaces even when older unrelated CVEs exist in SQLite cache
    nvd_service._upsert_cache(
        db_session,
        [
            {
                "cve_id": "CVE-2002-0655",
                "description": "Legacy issue in OpenSSL before 0.9.6e.",
                "published_date": "2002-07-30T00:00:00.000",
                "last_modified_date": "2002-07-30T00:00:00.000",
                "cvss_score": 10.0,
                "cvss_version": "2.0",
                "severity": "Critical",
                "references": [],
                "source": "nvd_live",
            }
        ],
    )
    ssl_with_cache = await nvd_service.match_software_version_cves(db_session, product="OpenSSL", version="3.0.2")
    assert ssl_with_cache["matches"][0]["cve_id"] == "CVE-2022-3602"
    assert ssl_with_cache["matches"][0]["confidence"] == "Medium"


def test_vulnerability_match_api_endpoint(client):
    res = client.get("/api/vulnerabilities/match?product=xz&version=5.6.0")
    assert res.status_code == 200
    body = res.json()
    assert body["normalized_query"] == "xz"
    assert any(m["cve_id"] == "CVE-2024-3094" and m["confidence"] == "Medium" for m in body["matches"])
    assert "backport" in body["disclaimer"].lower()

    bad = client.get("/api/vulnerabilities/match?product=%20%20")
    assert bad.status_code == 400
