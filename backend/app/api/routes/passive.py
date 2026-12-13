"""Passive Website Analysis API endpoints (public OSINT, zero active probing)."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import enforce_rate_limit
from app.database.session import get_db
from app.models.models import PassiveDomainAnalysis
from app.schemas.schemas import PassiveAnalysisResponse, PassiveAnalyzeRequest
from app.services.passive_intel_service import (
    PASSIVE_DISCLAIMER,
    analyze_public_domain_passively,
)

router = APIRouter(prefix="/api/passive", tags=["Passive Website Analysis"])


def _serialize_passive(record: PassiveDomainAnalysis) -> PassiveAnalysisResponse:
    return PassiveAnalysisResponse(
        id=record.id,
        domain=record.domain,
        provenance=record.provenance,
        disclaimer=PASSIVE_DISCLAIMER,
        dns_records=record.dns_records or {},
        certificate_summary=record.certificate_summary or {},
        observations=record.observations or [],
        vulnerability_context=record.vulnerability_context or [],
        analyzed_at=record.analyzed_at,
    )


@router.post(
    "/analyze",
    response_model=PassiveAnalysisResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit)],
)
async def analyze_passive_domain(
    payload: PassiveAnalyzeRequest,
    db: Session = Depends(get_db),
):
    """Run strictly passive public DNS, Certificate Transparency, and OSINT intelligence lookup."""
    try:
        record = await analyze_public_domain_passively(db=db, raw_domain=payload.domain)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return _serialize_passive(record)


@router.get("/history", response_model=List[PassiveAnalysisResponse])
def list_passive_analyses(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Retrieve recent passive website analyses."""
    rows = (
        db.query(PassiveDomainAnalysis)
        .order_by(PassiveDomainAnalysis.analyzed_at.desc())
        .limit(limit)
        .all()
    )
    return [_serialize_passive(row) for row in rows]
