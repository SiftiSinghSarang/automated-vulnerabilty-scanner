"""Assessment execution, history, and posture comparison endpoints."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import ScopeValidationError, enforce_rate_limit
from app.database.session import get_db
from app.models.models import Assessment, Asset, SecurityFinding
from app.schemas.schemas import (
    AssessmentComparisonResponse,
    AssessmentCreateRequest,
    AssessmentListItem,
    AssessmentResponse,
    FindingResponse,
)
from app.services.assessment_orchestrator import execute_target_assessment

router = APIRouter(prefix="/api/assessments", tags=["Assessments"])


def _serialize_finding(f: SecurityFinding, asset_target: str | None = None) -> FindingResponse:
    return FindingResponse(
        id=f.id,
        finding_uid=f.finding_uid,
        assessment_id=f.assessment_id,
        asset_id=f.asset_id,
        asset_target=asset_target,
        title=f.title,
        category=f.category,
        module=f.module,
        severity=f.severity,
        confidence=f.confidence,
        finding_classification=f.finding_classification,
        cvss_score=f.cvss_score,
        cvss_vector=f.cvss_vector,
        internal_risk_score=f.internal_risk_score,
        cve_id=f.cve_id,
        description=f.description,
        evidence=f.evidence,
        impact=f.impact,
        remediation=f.remediation,
        references=f.references or [],
        status=f.status,
        discovered_at=f.discovered_at,
    )


@router.post(
    "",
    response_model=AssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit)],
)
async def create_assessment(
    payload: AssessmentCreateRequest,
    db: Session = Depends(get_db),
):
    """Execute an authorized assessment against a localhost or private lab target."""
    try:
        assessment = await execute_target_assessment(
            db=db,
            target=payload.target,
            assessment_types=[t.value for t in payload.assessment_types],
            authorization_confirmed=payload.authorization_confirmed,
            asset_name=payload.asset_name,
            ports=payload.ports,
        )
    except ScopeValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.assessment_id == assessment.id)
        .all()
    )
    return AssessmentResponse(
        id=assessment.id,
        asset_id=assessment.asset_id,
        target=assessment.target,
        assessment_types=assessment.assessment_types or [],
        status=assessment.status,
        authorization_confirmed=assessment.authorization_confirmed,
        started_at=assessment.started_at,
        completed_at=assessment.completed_at,
        duration_ms=assessment.duration_ms,
        summary=assessment.summary or {},
        error_message=assessment.error_message,
        findings=[_serialize_finding(f, assessment.target) for f in findings],
    )


@router.get("", response_model=List[AssessmentListItem])
def list_assessments(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """List historical assessments ordered newest first."""
    rows = db.query(Assessment).order_by(Assessment.started_at.desc()).limit(limit).all()
    items: List[AssessmentListItem] = []
    for row in rows:
        count = db.query(SecurityFinding).filter(SecurityFinding.assessment_id == row.id).count()
        items.append(
            AssessmentListItem(
                id=row.id,
                asset_id=row.asset_id,
                target=row.target,
                assessment_types=row.assessment_types or [],
                status=row.status,
                started_at=row.started_at,
                completed_at=row.completed_at,
                duration_ms=row.duration_ms,
                summary=row.summary or {},
                findings_count=count,
            )
        )
    return items


@router.get("/compare", response_model=AssessmentComparisonResponse)
def compare_assessments(
    baseline_id: int = Query(..., ge=1),
    current_id: int = Query(..., ge=1),
    db: Session = Depends(get_db),
):
    """Compare two assessments to track newly introduced or resolved security findings."""
    baseline = db.query(Assessment).filter(Assessment.id == baseline_id).first()
    current = db.query(Assessment).filter(Assessment.id == current_id).first()
    if not baseline or not current:
        raise HTTPException(status_code=404, detail="One or both assessments were not found.")

    base_findings = db.query(SecurityFinding).filter(SecurityFinding.assessment_id == baseline.id).all()
    curr_findings = db.query(SecurityFinding).filter(SecurityFinding.assessment_id == current.id).all()

    base_titles = {f.title for f in base_findings}
    curr_titles = {f.title for f in curr_findings}

    base_sc = (baseline.summary or {}).get("severity_counts", {})
    curr_sc = (current.summary or {}).get("severity_counts", {})
    delta = {
        sev: curr_sc.get(sev, 0) - base_sc.get(sev, 0)
        for sev in ["Critical", "High", "Medium", "Low", "Informational"]
    }

    return AssessmentComparisonResponse(
        baseline=AssessmentListItem(
            id=baseline.id,
            asset_id=baseline.asset_id,
            target=baseline.target,
            assessment_types=baseline.assessment_types or [],
            status=baseline.status,
            started_at=baseline.started_at,
            completed_at=baseline.completed_at,
            duration_ms=baseline.duration_ms,
            summary=baseline.summary or {},
            findings_count=len(base_findings),
        ),
        current=AssessmentListItem(
            id=current.id,
            asset_id=current.asset_id,
            target=current.target,
            assessment_types=current.assessment_types or [],
            status=current.status,
            started_at=current.started_at,
            completed_at=current.completed_at,
            duration_ms=current.duration_ms,
            summary=current.summary or {},
            findings_count=len(curr_findings),
        ),
        severity_delta=delta,
        new_findings=sorted(curr_titles - base_titles),
        resolved_findings=sorted(base_titles - curr_titles),
        persisting_findings=sorted(base_titles & curr_titles),
    )


@router.get("/{assessment_id}", response_model=AssessmentResponse)
def get_assessment(assessment_id: int, db: Session = Depends(get_db)):
    """Retrieve full details and findings for a specific assessment."""
    assessment = db.query(Assessment).filter(Assessment.id == assessment_id).first()
    if not assessment:
        raise HTTPException(status_code=404, detail="Assessment not found.")

    findings = db.query(SecurityFinding).filter(SecurityFinding.assessment_id == assessment.id).all()
    return AssessmentResponse(
        id=assessment.id,
        asset_id=assessment.asset_id,
        target=assessment.target,
        assessment_types=assessment.assessment_types or [],
        status=assessment.status,
        authorization_confirmed=assessment.authorization_confirmed,
        started_at=assessment.started_at,
        completed_at=assessment.completed_at,
        duration_ms=assessment.duration_ms,
        summary=assessment.summary or {},
        error_message=assessment.error_message,
        findings=[_serialize_finding(f, assessment.target) for f in findings],
    )


@router.get("/assets/list")
def list_assets(db: Session = Depends(get_db)):
    """Return all recorded laboratory and synthetic cloud assets."""
    assets = db.query(Asset).order_by(Asset.updated_at.desc()).all()
    return [
        {
            "id": a.id,
            "name": a.name,
            "target_uri": a.target_uri,
            "asset_type": a.asset_type,
            "environment": a.environment,
        }
        for a in assets
    ]
