"""Active Directory Asset Discovery & Security Audit API routes."""

import csv
import io
import json
import time
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.core.security import (
    ScopeValidationError,
    enforce_rate_limit,
    validate_authorized_ldap_target,
)
from app.database.session import get_db
from app.models.models import AdAuditRun, Assessment, SecurityFinding
from app.reports.pdf_generator import _csv_safe, generate_pdf_report
from app.risk.engine import classify_finding, summarize_findings
from app.scanners.ad_auditor import AdConnectionError, run_ad_audit
from app.schemas.schemas import AdAuditRequest, AdAuditResponse, FindingResponse
from app.services.assessment_orchestrator import get_or_create_asset

router = APIRouter(prefix="/api/ad", tags=["Active Directory Audit"])


def _serialize_finding(f: SecurityFinding, target_uri: str) -> FindingResponse:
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


def _serialize_ad_run(run: AdAuditRun, findings: List[SecurityFinding]) -> AdAuditResponse:
    target_uri = f"ldap://{run.target_host}:{run.target_port}/{run.base_dn}"
    return AdAuditResponse(
        id=run.id,
        assessment_id=run.assessment_id,
        target_host=run.target_host,
        target_port=run.target_port,
        base_dn=run.base_dn,
        provenance=run.provenance,
        authorization_confirmed=run.authorization_confirmed,
        password_policy=run.password_policy or {},
        domain_controllers=run.domain_controllers or [],
        users=run.users or [],
        computers=run.computers or [],
        groups=run.groups or [],
        organizational_units=run.organizational_units or [],
        ou_tree=run.ou_tree or {"name": run.base_dn, "dn": run.base_dn, "children": []},
        gpos=run.gpos or [],
        trusts=run.trusts or [],
        summary=run.summary or {},
        findings=[_serialize_finding(f, target_uri) for f in findings],
        duration_ms=run.duration_ms,
        created_at=run.created_at,
    )


@router.post(
    "/audit",
    response_model=AdAuditResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit)],
)
def execute_ad_audit(
    payload: AdAuditRequest,
    db: Session = Depends(get_db),
):
    """Run an authenticated read-only AD discovery and security audit in the authorized lab."""
    try:
        clean_host, resolved_ip, port = validate_authorized_ldap_target(
            host=payload.host,
            port=payload.port,
            authorization_confirmed=payload.authorization_confirmed,
        )
    except ScopeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    start_mono = time.monotonic()
    try:
        analysis, provenance = run_ad_audit(
            host=clean_host,
            resolved_ip=resolved_ip,
            port=port,
            base_dn=payload.base_dn.strip(),
            inactive_days_threshold=payload.inactive_days_threshold,
            use_demo_fixture=payload.use_demo_fixture,
        )
    except AdConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    classified = [classify_finding(rf) for rf in analysis["raw_findings"]]
    risk_summary = summarize_findings(classified)
    combined_summary = {**risk_summary, "ad_counts": analysis["counts"]}
    duration_ms = max(1, int((time.monotonic() - start_mono) * 1000))

    target_uri = f"ldap://{clean_host}:{port}/{payload.base_dn.strip()}"
    asset = get_or_create_asset(
        db=db,
        target_uri=target_uri,
        name=f"AD Lab: {payload.base_dn.strip()} ({clean_host})",
        asset_type="active_directory",
        environment="local_lab",
    )

    assessment = Assessment(
        asset_id=asset.id,
        target=target_uri,
        assessment_types=["ad"],
        status="completed",
        authorization_confirmed=True,
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        duration_ms=duration_ms,
        summary=combined_summary,
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    finding_rows: List[SecurityFinding] = []
    for item in classified:
        row = SecurityFinding(
            finding_uid=item["finding_uid"],
            assessment_id=assessment.id,
            asset_id=asset.id,
            title=item["title"],
            category=item["category"],
            module=item["module"],
            severity=item["severity"],
            confidence=item["confidence"],
            finding_classification=item["finding_classification"],
            cvss_score=item["cvss_score"],
            cvss_vector=item["cvss_vector"],
            internal_risk_score=item["internal_risk_score"],
            cve_id=item["cve_id"],
            description=item["description"],
            evidence=item["evidence"],
            impact=item["impact"],
            remediation=item["remediation"],
            references=item["references"],
            status=item["status"],
        )
        db.add(row)
        finding_rows.append(row)

    run = AdAuditRun(
        assessment_id=assessment.id,
        target_host=clean_host,
        target_port=port,
        base_dn=payload.base_dn.strip(),
        provenance=provenance,
        authorization_confirmed=True,
        password_policy=analysis["password_policy"],
        domain_controllers=analysis["domain_controllers"],
        users=analysis["users"],
        computers=analysis["computers"],
        groups=analysis["groups"],
        organizational_units=analysis["organizational_units"],
        ou_tree=analysis["ou_tree"],
        gpos=analysis["gpos"],
        trusts=analysis["trusts"],
        summary=combined_summary,
        duration_ms=duration_ms,
        created_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    for row in finding_rows:
        db.refresh(row)

    return _serialize_ad_run(run, finding_rows)


@router.get("/audits", response_model=List[AdAuditResponse])
def list_ad_audits(
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """List past Active Directory audit runs."""
    runs = db.query(AdAuditRun).order_by(AdAuditRun.created_at.desc()).limit(limit).all()
    out: List[AdAuditResponse] = []
    for run in runs:
        findings = (
            db.query(SecurityFinding)
            .filter(SecurityFinding.assessment_id == run.assessment_id)
            .all()
        )
        out.append(_serialize_ad_run(run, findings))
    return out


@router.get("/audits/{audit_id}", response_model=AdAuditResponse)
def get_ad_audit(audit_id: int, db: Session = Depends(get_db)):
    """Retrieve a single Active Directory audit run and findings."""
    run = db.query(AdAuditRun).filter(AdAuditRun.id == audit_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="AD audit run not found.")
    findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.assessment_id == run.assessment_id)
        .all()
    )
    return _serialize_ad_run(run, findings)


@router.get("/audits/{audit_id}/export")
def export_ad_audit(
    audit_id: int,
    format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
    db: Session = Depends(get_db),
):
    """Export AD asset inventory & security audit report as JSON, CSV, or PDF."""
    run = db.query(AdAuditRun).filter(AdAuditRun.id == audit_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="AD audit run not found.")

    findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.assessment_id == run.assessment_id)
        .all()
    )
    assessment = db.query(Assessment).filter(Assessment.id == run.assessment_id).first()

    if format == "pdf":
        _uid, out_path, _size = generate_pdf_report(
            findings=findings,
            assessment=assessment,
            title=f"VulnScope Active Directory Security Audit — {run.base_dn}",
        )
        pdf_bytes = out_path.read_bytes()
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="ad-audit-{run.id}.pdf"'},
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["asset_type", "name", "dn", "status_or_tier", "details"])
        for u in run.users or []:
            writer.writerow(
                [
                    "User",
                    _csv_safe(u.get("sam_account_name")),
                    _csv_safe(u.get("dn")),
                    "Enabled" if u.get("enabled") else "Disabled",
                    _csv_safe(f"priv={u.get('is_privileged')}, svc={u.get('is_service_account')}, flags={u.get('uac_flags')}"),
                ]
            )
        for c in run.computers or []:
            writer.writerow(
                [
                    "DomainController" if c.get("is_domain_controller") else "Computer",
                    _csv_safe(c.get("sam_account_name")),
                    _csv_safe(c.get("dn")),
                    _csv_safe(c.get("operating_system")),
                    _csv_safe(f"dns={c.get('dns_hostname')}, delegation={c.get('unconstrained_delegation')}"),
                ]
            )
        for g in run.groups or []:
            writer.writerow(
                [
                    "SecurityGroup",
                    _csv_safe(g.get("name")),
                    _csv_safe(g.get("dn")),
                    _csv_safe(g.get("privilege_tier")),
                    _csv_safe(f"members={g.get('member_count')}"),
                ]
            )
        for f in findings:
            writer.writerow(
                [
                    "Finding",
                    _csv_safe(f.title),
                    _csv_safe(f.finding_uid),
                    _csv_safe(f.severity),
                    _csv_safe(f.remediation),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="ad-inventory-{run.id}.csv"'},
        )

    payload = {
        "audit_id": run.id,
        "target": f"ldap://{run.target_host}:{run.target_port}/{run.base_dn}",
        "provenance": run.provenance,
        "password_policy": run.password_policy,
        "domain_controllers": run.domain_controllers,
        "users": run.users,
        "computers": run.computers,
        "groups": run.groups,
        "organizational_units": run.organizational_units,
        "gpos": run.gpos,
        "trusts": run.trusts,
        "summary": run.summary,
        "findings": [
            {
                "finding_uid": f.finding_uid,
                "title": f.title,
                "severity": f.severity,
                "evidence": f.evidence,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="ad-audit-{run.id}.json"'},
    )
