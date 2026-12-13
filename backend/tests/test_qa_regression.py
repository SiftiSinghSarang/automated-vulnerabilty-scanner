"""QA and security regression tests covering SSRF edge cases, validation, rate limits, and exports."""

import io
from types import SimpleNamespace

import pytest

from app.core.security import ScopeValidationError, SlidingWindowRateLimiter, validate_authorized_target
from app.reports.pdf_generator import generate_csv_export
from app.scanners.cloud_scanner import analyze_aws_config


def test_blocks_ipv4_mapped_ipv6_ssrf():
    with pytest.raises(ScopeValidationError):
        validate_authorized_target("http://[::ffff:169.254.169.254]/latest/meta-data/", True)

    with pytest.raises(ScopeValidationError):
        validate_authorized_target("http://[::ffff:8.8.8.8]/", True)


def test_sliding_window_rate_limiter_enforces_limit():
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.check("127.0.0.1")[0] is True
    assert limiter.check("127.0.0.1")[0] is True
    allowed, retry_after = limiter.check("127.0.0.1")
    assert allowed is False
    assert retry_after >= 1


def test_csv_export_neutralizes_formula_injection(tmp_path, monkeypatch):
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path))
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        finding = SimpleNamespace(
            finding_uid="VS-WEB-TEST1",
            title="=CMD|'/C calc'!A0",
            severity="Low",
            confidence="Confirmed",
            finding_classification="Confirmed Configuration Finding",
            module="web",
            category="Header",
            cvss_score=None,
            internal_risk_score=2.8,
            cve_id=None,
            status="Open",
            evidence="+SUM(1,2)",
            remediation="@malicious",
            discovered_at=None,
        )
        _uid, out_path, _size = generate_csv_export([finding])
        content = out_path.read_text(encoding="utf-8")
        assert "'=CMD|'/C calc'!A0" in content
        assert "'+SUM(1,2)" in content
        assert "'@malicious" in content
    finally:
        get_settings.cache_clear()


def test_cloud_scanner_handles_malformed_ports_and_unknown_sections():
    malformed = {
        "security_groups": [
            {
                "name": "weird-sg",
                "ingress": [{"protocol": "tcp", "from_port": None, "to_port": "invalid", "cidr_blocks": ["0.0.0.0/0"]}],
            }
        ]
    }
    findings, meta = analyze_aws_config(malformed)
    assert meta["total_checks"] == 1
    assert isinstance(findings, list)

    empty_keys = {"unexpected_key": [1, 2, 3]}
    findings2, meta2 = analyze_aws_config(empty_keys)
    assert meta2["total_checks"] == 0
    assert findings2[0].severity == "Informational"


def test_api_validation_404s_upload_limits_and_filters(client):
    # Invalid ports rejected with 422
    bad_port = client.post(
        "/api/assessments",
        json={
            "target": "http://127.0.0.1:8081",
            "assessment_types": ["network"],
            "authorization_confirmed": True,
            "ports": [99999],
        },
    )
    assert bad_port.status_code == 422

    # > 25 ports rejected with 422
    too_many_ports = client.post(
        "/api/assessments",
        json={
            "target": "http://127.0.0.1:8081",
            "assessment_types": ["network"],
            "authorization_confirmed": True,
            "ports": list(range(8000, 8030)),
        },
    )
    assert too_many_ports.status_code == 422

    # 404 endpoints
    assert client.get("/api/assessments/99999").status_code == 404
    assert client.get("/api/findings/99999").status_code == 404
    assert client.patch("/api/findings/99999/status", json={"status": "Resolved"}).status_code == 404
    assert client.get("/api/reports/NOPE/download").status_code == 404
    assert client.get("/api/assessments/compare?baseline_id=999&current_id=998").status_code == 404
    assert client.get("/api/cloud/samples/unknown.json").status_code == 404

    # Findings invalid date filter -> 400
    assert client.get("/api/findings?date_from=not-a-date").status_code == 400
    assert client.get("/api/findings?date_to=not-a-date").status_code == 400

    # Valid date filters & assets list
    assert client.get("/api/findings?date_from=2025-01-01T00:00:00&date_to=2030-01-01T00:00:00").status_code == 200
    assert client.get("/api/assessments/assets/list").status_code == 200

    # Upload > 1MB rejected with 413
    oversized = b'{"data":"' + (b"a" * 1_050_000) + b'"}'
    big_res = client.post(
        "/api/cloud/assess",
        files={"file": ("huge.json", io.BytesIO(oversized), "application/json")},
    )
    assert big_res.status_code == 413

    # Top-level JSON array rejected with 400
    arr_res = client.post(
        "/api/cloud/assess",
        files={"file": ("array.json", io.BytesIO(b"[1, 2, 3]"), "application/json")},
    )
    assert arr_res.status_code == 400

    # Passive rejects IPv6 loopback / mapped IP
    assert client.post("/api/passive/analyze", json={"domain": "[::1]"}).status_code == 400
    assert client.post("/api/passive/analyze", json={"domain": "::ffff:127.0.0.1"}).status_code == 400
