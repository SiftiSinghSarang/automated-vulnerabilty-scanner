"""Vulnerability Intelligence (NIST NVD CVE lookup) endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.security import enforce_rate_limit
from app.database.session import get_db
from app.schemas.schemas import VulnerabilitySearchResponse
from app.services.nvd_service import search_cves

router = APIRouter(prefix="/api/vulnerabilities", tags=["Vulnerability Intelligence"])


@router.get(
    "/search",
    response_model=VulnerabilitySearchResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
async def search_vulnerabilities(
    q: str = Query(default="", max_length=120, description="CVE ID or keyword (e.g., CVE-2024-3094, openssl)"),
    force_refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Search CVE advisories across local cache, NIST NVD API v2.0, and demo fixtures."""
    return await search_cves(db=db, query=q, force_refresh=force_refresh)
