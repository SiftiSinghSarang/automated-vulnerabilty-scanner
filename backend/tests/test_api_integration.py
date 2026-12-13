"""End-to-end API, Database, Upload Validation, Comparison, and Report Generation tests."""

import io
import json
from pathlib import Path

from app.risk.engine import RawFinding
from app.services import assessment_orchestrator


def test_health_and_dashboard_empty_state(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

    overview = client.get("/api/dashboard/overview")
    assert overview.status_code == 200
    data = overview.json()
    assert data["total_assessments"] == 0
    assert data["total_findings"] == 0


def test_assessment_endpoint_blocks_unauthorized_and_public_targets(client):
    resp1 = client.post(
        "/api/assessments",
        json={
            "target": "http://127.0.0.1:8081",
            "assessment_types": ["network"],
            "authorization_confirmed": False,
        },
    )
    assert resp1.status_code == 403

    resp2 = client.post(
        "/api/assessments",
        json={
            "target": "https://example.com",
            "assessment_types": ["web"],
            "authorization_confirmed": True,
        },
    )
    assert resp2.status_code == 403


def test_orchestrated_assessment_history_and_comparison(client, monkeypatch):
    call_idx = {"count": 0}

    async def fake_web(_validated):
        call_idx["count"] += 1
        if call_idx["count"] == 1:
            return [
                RawFinding(
                    title="Missing CSP",
                    category="HTTP Security Headers",
                    module="web",
                    severity="Medium",
                    confidence="Confirmed",
                    description="CSP missing",
                    evidence="Absent",
                    impact="XSS risk",
                    remediation="Add CSP",
                ),
                RawFinding(
                    title="Missing Referrer-Policy",
                    category="HTTP Security Headers",
                    module="web",
                    severity="Low",
                    confidence="Confirmed",
                    description="Referrer missing",
                    evidence="Absent",
                    impact="Leak risk",
                    remediation="Add Referrer-Policy",
                ),
            ], {"status_code": 200}
        return [
            RawFinding(
                title="Missing Referrer-Policy",
                category="HTTP Security Headers",
                module="web",
                severity="Low",
                confidence="Confirmed",
                description="Referrer missing",
                evidence="Absent",
                impact="Leak risk",
                remediation="Add Referrer-Policy",
            ),
        ], {"status_code": 200}

    monkeypatch.setattr(assessment_orchestrator, "run_web_assessment", fake_web)

    r1 = client.post(
        "/api/assessments",
        json={
            "target": "http://127.0.0.1:8081",
            "assessment_types": ["web"],
            "authorization_confirmed": True,
        },
    )
    assert r1.status_code == 201
    a1 = r1.json()["id"]

    r2 = client.post(
        "/api/assessments",
        json={
            "target": "http://127.0.0.1:8081",
            "assessment_types": ["web"],
            "authorization_confirmed": True,
        },
    )
    assert r2.status_code == 201
    a2 = r2.json()["id"]

    # History & single assessment detail
    hist = client.get("/api/assessments").json()
    assert len(hist) == 2

    detail = client.get(f"/api/assessments/{a1}")
    assert detail.status_code == 200
    assert len(detail.json()["findings"]) == 2

    # Comparison endpoint shows Missing CSP was resolved
    cmp_res = client.get(f"/api/assessments/compare?baseline_id={a1}&current_id={a2}")
    assert cmp_res.status_code == 200
    cmp_data = cmp_res.json()
    assert cmp_data["resolved_findings"] == ["Missing CSP"]
    assert cmp_data["persisting_findings"] == ["Missing Referrer-Policy"]
    assert cmp_data["severity_delta"]["Medium"] == -1

    # Dashboard overview reflects populated metrics
    ov = client.get("/api/dashboard/overview").json()
    assert ov["total_assessments"] == 2
    assert ov["total_findings"] == 3


def test_cloud_upload_validation_samples_and_report_generation(client):
    # Samples list & download
    samples_res = client.get("/api/cloud/samples")
    assert samples_res.status_code == 200
    assert len(samples_res.json()) == 2

    dl_sample = client.get("/api/cloud/samples/secure-aws-env.json")
    assert dl_sample.status_code == 200

    # Reject non-JSON extension
    bad_ext = client.post(
        "/api/cloud/assess",
        files={"file": ("notes.txt", b"{}", "text/plain")},
    )
    assert bad_ext.status_code == 400

    # Reject malformed JSON
    bad_json = client.post(
        "/api/cloud/assess",
        files={"file": ("bad.json", b"{not valid json", "application/json")},
    )
    assert bad_json.status_code == 400

    # Valid synthetic insecure AWS JSON
    repo_root = Path(__file__).resolve().parents[2]
    sample_bytes = (repo_root / "demo" / "cloud-configs" / "insecure-aws-env.json").read_bytes()
    good_res = client.post(
        "/api/cloud/assess",
        files={"file": ("insecure-aws-env.json", io.BytesIO(sample_bytes), "application/json")},
    )
    assert good_res.status_code == 200
    payload = good_res.json()
    assert payload["failed_checks"] >= 5
    assessment_id = payload["assessment_id"]

    # Cloud assessments list
    cloud_list = client.get("/api/cloud/assessments")
    assert cloud_list.status_code == 200
    assert len(cloud_list.json()) == 1

    # Findings list, search, detail & status update
    findings_res = client.get("/api/findings?module=cloud&severity=Critical&search=S3")
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert len(findings) >= 1
    first_id = findings[0]["id"]

    single = client.get(f"/api/findings/{first_id}")
    assert single.status_code == 200

    patch_res = client.patch(
        f"/api/findings/{first_id}/status",
        json={"status": "Acknowledged"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "Acknowledged"

    # Vulnerabilities search endpoint
    vuln_res = client.get("/api/vulnerabilities/search?q=CVE-2024-3094")
    assert vuln_res.status_code == 200
    assert vuln_res.json()["total_results"] == 1

    # PDF, CSV, JSON Report generation & download
    for fmt, prefix in (("pdf", b"%PDF"), ("csv", b"finding_uid"), ("json", b"{")):
        rpt = client.post(f"/api/reports/generate?format={fmt}", json={"assessment_id": assessment_id})
        assert rpt.status_code == 200
        dl = client.get(rpt.json()["download_url"])
        assert dl.status_code == 200
        assert dl.content.startswith(prefix)
        if fmt == "json":
            parsed = json.loads(dl.content)
            assert parsed["findings_count"] >= 5

    reports_list = client.get("/api/reports")
    assert reports_list.status_code == 200
    assert len(reports_list.json()) == 3
