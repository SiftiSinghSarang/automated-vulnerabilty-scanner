"""Overview Dashboard aggregation endpoints."""

from collections import Counter, defaultdict
from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import Assessment, Asset, SecurityFinding
from app.schemas.schemas import AssessmentListItem, DashboardOverviewResponse

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])

SEVERITY_COLORS = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#3B82F6",
    "Informational": "#64748B",
}


@router.get("/overview", response_model=DashboardOverviewResponse)
def get_dashboard_overview(db: Session = Depends(get_db)):
    """Aggregate real-time assessment posture metrics from SQLite."""
    total_assets = db.query(Asset).count()
    assessments = db.query(Assessment).order_by(Assessment.started_at.desc()).all()
    findings = db.query(SecurityFinding).all()

    sev_counts = Counter(f.severity for f in findings)
    critical = sev_counts.get("Critical", 0)
    high = sev_counts.get("High", 0)
    medium = sev_counts.get("Medium", 0)
    low = sev_counts.get("Low", 0)
    info = sev_counts.get("Informational", 0)

    # Calculate overall risk score from open findings
    open_findings = [f for f in findings if f.status in {"Open", "Acknowledged"}]
    weights = {"Critical": 10.0, "High": 7.0, "Medium": 4.0, "Low": 1.5, "Informational": 0.2}
    weighted = sum(weights.get(f.severity, 0.0) for f in open_findings)
    overall_score = round(min(100.0, weighted * 1.5), 1) if open_findings else 0.0

    if critical > 0 or overall_score >= 75:
        rating = "Critical"
    elif high > 0 or overall_score >= 50:
        rating = "High"
    elif medium > 0 or overall_score >= 25:
        rating = "Medium"
    elif low > 0 or overall_score > 0:
        rating = "Low"
    else:
        rating = "Minimal"

    severity_distribution = [
        {
            "name": sev,
            "value": sev_counts.get(sev, 0),
            "color": SEVERITY_COLORS[sev],
        }
        for sev in ["Critical", "High", "Medium", "Low", "Informational"]
    ]

    # Build historical risk trend across recent completed assessments
    trend_buckets: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"label": "", "Critical": 0, "High": 0, "Medium": 0, "Low": 0, "risk_score": 0.0}
    )
    ordered_assessments = list(reversed(assessments[:12]))
    historical_trend: List[Dict[str, Any]] = []
    for idx, a in enumerate(ordered_assessments, start=1):
        summary = a.summary or {}
        sc = summary.get("severity_counts", {})
        date_lbl = a.started_at.strftime("%b %d %H:%M") if a.started_at else f"Run {idx}"
        historical_trend.append(
            {
                "label": f"#{a.id} ({date_lbl})",
                "risk_score": summary.get("overall_risk_score", 0.0),
                "Critical": sc.get("Critical", 0),
                "High": sc.get("High", 0),
                "Medium": sc.get("Medium", 0),
                "Low": sc.get("Low", 0),
            }
        )
    _ = trend_buckets

    # Recent assessments
    recent_items: List[AssessmentListItem] = []
    for a in assessments[:6]:
        f_count = db.query(SecurityFinding).filter(SecurityFinding.assessment_id == a.id).count()
        recent_items.append(
            AssessmentListItem(
                id=a.id,
                asset_id=a.asset_id,
                target=a.target,
                assessment_types=a.assessment_types or [],
                status=a.status,
                started_at=a.started_at,
                completed_at=a.completed_at,
                duration_ms=a.duration_ms,
                summary=a.summary or {},
                findings_count=f_count,
            )
        )

    # Top recurring issues
    issue_counter = Counter((f.title, f.severity, f.module) for f in findings if f.severity != "Informational")
    top_issues = [
        {"title": title, "severity": sev, "module": mod, "occurrences": count}
        for (title, sev, mod), count in issue_counter.most_common(6)
    ]

    return DashboardOverviewResponse(
        total_assets=total_assets,
        total_assessments=len(assessments),
        total_findings=len(findings),
        critical_findings=critical,
        high_findings=high,
        medium_findings=medium,
        low_findings=low,
        informational_findings=info,
        overall_risk_score=overall_score,
        overall_risk_rating=rating,
        severity_distribution=severity_distribution,
        historical_trend=historical_trend,
        recent_assessments=recent_items,
        top_issues=top_issues,
    )
