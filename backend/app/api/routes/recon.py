"""Network Reconnaissance (Nmap) & Passive Subdomain Discovery API routes."""

from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import ScopeValidationError, enforce_rate_limit, validate_authorized_target
from app.database.session import get_db
from app.models.models import NetworkReconRun, SubdomainDiscoveryRun
from app.scanners.nmap_scanner import NmapExecutionError, run_nmap_recon
from app.schemas.schemas import (
    NmapReconRequest,
    NmapReconResponse,
    SubdomainDiscoveryRequest,
    SubdomainDiscoveryResponse,
)
from app.services.nvd_service import CVE_BANNER_DISCLAIMER, match_software_version_cves
from app.services.subdomain_discovery_service import (
    SUBDOMAIN_DISCLAIMER,
    discover_subdomains_passively,
)

router = APIRouter(prefix="/api/recon", tags=["Network Recon & Discovery"])


@router.post(
    "/nmap",
    response_model=NmapReconResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit)],
)
async def execute_nmap_recon(
    payload: NmapReconRequest,
    db: Session = Depends(get_db),
):
    """Run an authorized, injection-safe Nmap service & version scan on a lab target."""
    try:
        validated = validate_authorized_target(
            target=payload.target,
            authorization_confirmed=payload.authorization_confirmed,
        )
    except ScopeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    try:
        result = await run_nmap_recon(validated, requested_ports=payload.ports)

        # Conservatively correlate open service banners with CVE intelligence (never marked confirmed)
        cve_cache_by_banner: dict[tuple[str, str], list[dict]] = {}
        total_cve_candidates = 0
        for p_res in result["port_results"]:
            if p_res.get("state") == "open" and p_res.get("product"):
                key = (p_res["product"], p_res.get("version", ""))
                if key not in cve_cache_by_banner and len(cve_cache_by_banner) < 5:
                    match_out = await match_software_version_cves(
                        db=db,
                        product=p_res["product"],
                        version=p_res.get("version", ""),
                    )
                    cve_cache_by_banner[key] = match_out.get("matches", [])[:3]
                candidates = cve_cache_by_banner.get(key, [])
                p_res["cve_candidates"] = candidates
                total_cve_candidates += len(candidates)

        result["summary"]["cve_candidates_count"] = total_cve_candidates
        if total_cve_candidates > 0:
            result["summary"]["cve_disclaimer"] = CVE_BANNER_DISCLAIMER

        run = NetworkReconRun(
            target=validated.normalized_url,
            resolved_ip=validated.resolved_ip,
            authorization_confirmed=True,
            status="completed",
            nmap_version=result["nmap_version"],
            ports_scanned=result["ports_scanned"],
            port_results=result["port_results"],
            summary=result["summary"],
            duration_ms=result["duration_ms"],
            created_at=datetime.now(timezone.utc),
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return run
    except NmapExecutionError as exc:
        run = NetworkReconRun(
            target=validated.normalized_url,
            resolved_ip=validated.resolved_ip,
            authorization_confirmed=True,
            status="failed",
            ports_scanned=payload.ports or [],
            port_results=[],
            summary={"open_count": 0, "closed_count": 0, "filtered_count": 0, "versions_identified": 0},
            duration_ms=0,
            error_message=str(exc),
            created_at=datetime.now(timezone.utc),
        )
        db.add(run)
        db.commit()
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc


@router.get("/nmap/history", response_model=List[NmapReconResponse])
def list_nmap_recon_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """List past authorized Nmap reconnaissance runs."""
    return (
        db.query(NetworkReconRun)
        .order_by(NetworkReconRun.created_at.desc())
        .limit(limit)
        .all()
    )


@router.post(
    "/subdomains",
    response_model=SubdomainDiscoveryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit)],
)
async def run_passive_subdomain_discovery(
    payload: SubdomainDiscoveryRequest,
    db: Session = Depends(get_db),
):
    """Discover and passively verify subdomains for a public domain via crt.sh and DoH."""
    try:
        run = await discover_subdomains_passively(db=db, raw_domain=payload.domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return SubdomainDiscoveryResponse(
        id=run.id,
        root_domain=run.root_domain,
        provenance=run.provenance,
        disclaimer=SUBDOMAIN_DISCLAIMER,
        total_ct_entries=run.total_ct_entries,
        unique_subdomains=run.unique_subdomains,
        verified_count=run.verified_count,
        historical_count=run.historical_count,
        subdomains=run.subdomains or [],
        domain_tree=run.domain_tree or {"name": run.root_domain, "full_domain": run.root_domain, "status": "root", "children": []},
        created_at=run.created_at,
    )


@router.get("/subdomains/history", response_model=List[SubdomainDiscoveryResponse])
def list_subdomain_discovery_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Retrieve recent passive subdomain discovery runs."""
    rows = (
        db.query(SubdomainDiscoveryRun)
        .order_by(SubdomainDiscoveryRun.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        SubdomainDiscoveryResponse(
            id=r.id,
            root_domain=r.root_domain,
            provenance=r.provenance,
            disclaimer=SUBDOMAIN_DISCLAIMER,
            total_ct_entries=r.total_ct_entries,
            unique_subdomains=r.unique_subdomains,
            verified_count=r.verified_count,
            historical_count=r.historical_count,
            subdomains=r.subdomains or [],
            domain_tree=r.domain_tree or {"name": r.root_domain, "full_domain": r.root_domain, "status": "root", "children": []},
            created_at=r.created_at,
        )
        for r in rows
    ]
