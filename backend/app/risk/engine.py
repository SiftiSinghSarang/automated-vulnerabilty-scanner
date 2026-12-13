"""Transparent Risk Assessment Engine (Module F) for normalizing and scoring findings."""

import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}

INTERNAL_SCORE_MAP = {
    "Critical": 9.3,
    "High": 7.5,
    "Medium": 5.2,
    "Low": 2.8,
    "Informational": 0.5,
}

CONFIDENCE_MULTIPLIER = {
    "Confirmed": 1.0,
    "High": 0.95,
    "Medium": 0.8,
    "Low": 0.6,
}


@dataclass
class RawFinding:
    """Intermediate finding emitted by an assessment scanner prior to risk classification."""

    title: str
    category: str
    module: str
    severity: str
    confidence: str
    description: str
    evidence: str
    impact: str
    remediation: str
    references: List[str] = field(default_factory=list)
    finding_classification: str = "Confirmed Configuration Finding"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cve_id: Optional[str] = None


def severity_from_cvss(cvss_score: Optional[float]) -> str:
    """Map an official CVSS v3.x base score to VulnScope severity tier."""
    if cvss_score is None:
        return "Informational"
    if cvss_score >= 9.0:
        return "Critical"
    if cvss_score >= 7.0:
        return "High"
    if cvss_score >= 4.0:
        return "Medium"
    if cvss_score >= 0.1:
        return "Low"
    return "Informational"


def compute_internal_risk_score(
    severity: str,
    confidence: str,
    cvss_score: Optional[float] = None,
) -> float:
    """Compute a transparent 0.0-10.0 internal risk score.

    When an official CVSS score is provided, it anchors the calculation while remaining
    clearly separated in the stored record (`cvss_score` vs `internal_risk_score`).
    """
    base = cvss_score if cvss_score is not None else INTERNAL_SCORE_MAP.get(severity, 1.0)
    multiplier = CONFIDENCE_MULTIPLIER.get(confidence, 0.85)
    return round(min(10.0, max(0.0, base * multiplier)), 2)


def generate_finding_uid(module: str) -> str:
    """Generate a readable unique finding identifier such as VS-WEB-A1B2C3D4."""
    prefix = module[:4].upper()
    return f"VS-{prefix}-{uuid.uuid4().hex[:8].upper()}"


def classify_finding(raw: RawFinding) -> Dict:
    """Normalize a raw scanner finding with severity, risk score, and unique ID."""
    normalized_severity = raw.severity if raw.severity in SEVERITY_ORDER else "Informational"
    if raw.cvss_score is not None and raw.severity not in SEVERITY_ORDER:
        normalized_severity = severity_from_cvss(raw.cvss_score)

    internal_score = compute_internal_risk_score(
        severity=normalized_severity,
        confidence=raw.confidence,
        cvss_score=raw.cvss_score,
    )

    return {
        "finding_uid": generate_finding_uid(raw.module),
        "title": raw.title,
        "category": raw.category,
        "module": raw.module,
        "severity": normalized_severity,
        "confidence": raw.confidence,
        "finding_classification": raw.finding_classification,
        "cvss_score": raw.cvss_score,
        "cvss_vector": raw.cvss_vector,
        "internal_risk_score": internal_score,
        "cve_id": raw.cve_id,
        "description": raw.description,
        "evidence": raw.evidence,
        "impact": raw.impact,
        "remediation": raw.remediation,
        "references": raw.references,
        "status": "Open",
    }


def summarize_findings(findings: List[Dict]) -> Dict:
    """Build severity breakdown, overall risk score, and posture rating for an assessment."""
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    weighted_sum = 0.0
    weights = {
        "Critical": 10.0,
        "High": 7.0,
        "Medium": 4.0,
        "Low": 1.5,
        "Informational": 0.2,
    }

    for item in findings:
        sev = item.get("severity", "Informational")
        if sev in counts:
            counts[sev] += 1
            weighted_sum += weights[sev]

    total = len(findings)
    # Normalized posture score on 0-100 risk scale (capped at 100)
    overall_risk_score = round(min(100.0, weighted_sum * 2.5), 1) if total > 0 else 0.0

    if counts["Critical"] > 0 or overall_risk_score >= 75:
        risk_rating = "Critical"
    elif counts["High"] > 0 or overall_risk_score >= 50:
        risk_rating = "High"
    elif counts["Medium"] > 0 or overall_risk_score >= 25:
        risk_rating = "Medium"
    elif counts["Low"] > 0 or overall_risk_score > 0:
        risk_rating = "Low"
    else:
        risk_rating = "Minimal"

    return {
        "total_findings": total,
        "severity_counts": counts,
        "overall_risk_score": overall_risk_score,
        "overall_risk_rating": risk_rating,
    }
