"""Unit tests for Risk Assessment Engine (Module F)."""

from app.risk.engine import (
    RawFinding,
    classify_finding,
    compute_internal_risk_score,
    severity_from_cvss,
    summarize_findings,
)


def test_cvss_to_severity_mapping():
    assert severity_from_cvss(9.8) == "Critical"
    assert severity_from_cvss(7.5) == "High"
    assert severity_from_cvss(5.0) == "Medium"
    assert severity_from_cvss(2.1) == "Low"
    assert severity_from_cvss(None) == "Informational"


def test_classify_finding_separates_cvss_and_internal_score():
    raw = RawFinding(
        title="Missing CSP",
        category="HTTP Security Headers",
        module="web",
        severity="Medium",
        confidence="Confirmed",
        description="CSP absent",
        evidence="Header missing",
        impact="XSS risk",
        remediation="Add CSP",
    )
    classified = classify_finding(raw)
    assert classified["finding_uid"].startswith("VS-WEB-")
    assert classified["cvss_score"] is None
    assert classified["internal_risk_score"] == compute_internal_risk_score("Medium", "Confirmed")
    assert classified["status"] == "Open"


def test_summarize_findings_computes_counts_and_rating():
    findings = [
        {"severity": "Critical"},
        {"severity": "High"},
        {"severity": "Informational"},
    ]
    summary = summarize_findings(findings)
    assert summary["total_findings"] == 3
    assert summary["severity_counts"]["Critical"] == 1
    assert summary["severity_counts"]["High"] == 1
    assert summary["overall_risk_rating"] == "Critical"
