"""Security Findings querying, filtering, and lifecycle status management endpoints."""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.models import Asset, SecurityFinding
from app.schemas.schemas import FindingResponse, FindingStatusUpdateRequest

router = APIRouter(prefix="/api/findings", tags=["Findings"])


@router.get("", response_model=List[FindingResponse])
def list_findings(
    severity: Optional[str] = Query(default=None),
    module: Optional[str] = Query(default=None),
    asset_id: Optional[int] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = Query(default=None, max_length=120),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """Search and filter security findings across assessments and assets."""
    query = db.query(SecurityFinding, Asset.target_uri).join(
        Asset, SecurityFinding.asset_id == Asset.id
    )

    if severity:
        query = query.filter(SecurityFinding.severity == severity)
    if module:
        query = query.filter(SecurityFinding.module == module)
    if asset_id is not None:
        query = query.filter(SecurityFinding.asset_id == asset_id)
    if status_filter:
        query = query.filter(SecurityFinding.status == status_filter)
    if search:
        pat = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityFinding.title.ilike(pat),
                SecurityFinding.finding_uid.ilike(pat),
                SecurityFinding.category.ilike(pat),
                SecurityFinding.description.ilike(pat),
                Asset.target_uri.ilike(pat),
            )
        )
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            query = query.filter(SecurityFinding.discovered_at >= dt_from)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from ISO format.")
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            query = query.filter(SecurityFinding.discovered_at <= dt_to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to ISO format.")

    rows = query.order_by(SecurityFinding.discovered_at.desc()).limit(limit).all()
    return [
        FindingResponse(
            id=f.id,
            finding_uid=f.finding_uid,
            assessment_id=f.assessment_id,
            asset_id=f.asset_id,
            asset_target=target_uri,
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
        for f, target_uri in rows
    ]


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    """Retrieve detailed evidence, impact, and remediation for a single finding."""
    row = (
        db.query(SecurityFinding, Asset.target_uri)
        .join(Asset, SecurityFinding.asset_id == Asset.id)
        .filter(SecurityFinding.id == finding_id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Security finding not found.")
    f, target_uri = row
    return FindingResponse(
        id=f.id,
        finding_uid=f.finding_uid,
        assessment_id=f.assessment_id,
        asset_id=f.asset_id,
        asset_target=target_uri,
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


@router.patch("/{finding_id}/status", response_model=FindingResponse)
def update_finding_status(
    finding_id: int,
    payload: FindingStatusUpdateRequest,
    db: Session = Depends(get_db),
):
    """Update remediation lifecycle status (Open, Acknowledged, Resolved, False Positive)."""
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Security finding not found.")
    finding.status = payload.status.value
    db.commit()
    db.refresh(finding)
    asset = db.query(Asset).filter(Asset.id == finding.asset_id).first()
    return FindingResponse(
        id=finding.id,
        finding_uid=finding.finding_uid,
        assessment_id=finding.assessment_id,
        asset_id=finding.asset_id,
        asset_target=asset.target_uri if asset else None,
        title=finding.title,
        category=finding.category,
        module=finding.module,
        severity=finding.severity,
        confidence=finding.confidence,
        finding_classification=finding.finding_classification,
        cvss_score=finding.cvss_score,
        cvss_vector=finding.cvss_vector,
        internal_risk_score=finding.internal_risk_score,
        cve_id=finding.cve_id,
        description=finding.description,
        evidence=finding.evidence,
        impact=finding.impact,
        remediation=finding.remediation,
        references=finding.references or [],
        status=finding.status,
        discovered_at=finding.discovered_at,
    )
