"""Vulnerability Intelligence (NIST NVD CVE lookup) endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.security import enforce_rate_limit
from app.database.session import get_db
from app.schemas.schemas import SoftwareCveMatchResponse, VulnerabilitySearchResponse
from app.services.nvd_service import match_software_version_cves, search_cves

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


@router.get(
    "/match",
    response_model=SoftwareCveMatchResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
async def match_software_vulnerabilities(
    product: str = Query(..., min_length=2, max_length=80, description="Software product name (e.g., OpenSSL, xz, OpenSSH)"),
    version: str = Query(default="", max_length=40, description="Observed banner version (e.g., 3.0.2, 5.6.0)"),
    db: Session = Depends(get_db),
):
    """Correlate a detected software product and version to potential CVE advisories with disclaimers."""
    if not product.strip():
        raise HTTPException(status_code=400, detail="Product name cannot be empty.")
    return await match_software_version_cves(db=db, product=product, version=version)
