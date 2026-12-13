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
