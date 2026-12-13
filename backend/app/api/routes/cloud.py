"""Cloud Security Configuration Assessment endpoints (Module E)."""

import json
from pathlib import Path
from typing import Dict, List

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.security import enforce_rate_limit, validate_json_upload
from app.database.session import get_db
from app.models.models import CloudAssessment, SecurityFinding
from app.schemas.schemas import CloudAssessmentResponse, FindingResponse
from app.services.assessment_orchestrator import execute_cloud_config_assessment

router = APIRouter(prefix="/api/cloud", tags=["Cloud Security"])

SAMPLE_FILENAMES = {
    "insecure-aws-env.json",
    "secure-aws-env.json",
}


def _find_cloud_configs_dir() -> Path | None:
    candidates = [
        Path(__file__).resolve().parents[4] / "demo" / "cloud-configs",
        Path("/app/demo/cloud-configs"),
        Path("demo/cloud-configs"),
    ]
    for path in candidates:
        if path.exists():
            return path
    return None


@router.post(
    "/assess",
    response_model=CloudAssessmentResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
async def assess_cloud_config(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Upload and analyze a synthetic AWS JSON configuration file."""
    safe_name, parsed_json = await validate_json_upload(file)
    record = execute_cloud_config_assessment(db=db, filename=safe_name, config_data=parsed_json)

    findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.assessment_id == record.assessment_id)
        .all()
    )
    return CloudAssessmentResponse(
        id=record.id,
        assessment_id=record.assessment_id,
        filename=record.filename,
        account_label=record.account_label,
        total_checks=record.total_checks,
        passed_checks=record.passed_checks,
        failed_checks=record.failed_checks,
        findings_summary=record.findings_summary or {},
        created_at=record.created_at,
        findings=[
            FindingResponse(
                id=f.id,
                finding_uid=f.finding_uid,
                assessment_id=f.assessment_id,
                asset_id=f.asset_id,
                asset_target=f"aws-synthetic://{record.account_label}/{record.filename}",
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
            for f in findings
        ],
    )


@router.get("/assessments", response_model=List[CloudAssessmentResponse])
def list_cloud_assessments(db: Session = Depends(get_db)):
    """List previously evaluated synthetic AWS configuration files."""
    records = db.query(CloudAssessment).order_by(CloudAssessment.created_at.desc()).limit(50).all()
    out: List[CloudAssessmentResponse] = []
    for rec in records:
        findings = (
            db.query(SecurityFinding)
            .filter(SecurityFinding.assessment_id == rec.assessment_id)
            .all()
        )
        out.append(
            CloudAssessmentResponse(
                id=rec.id,
                assessment_id=rec.assessment_id,
                filename=rec.filename,
                account_label=rec.account_label,
                total_checks=rec.total_checks,
                passed_checks=rec.passed_checks,
                failed_checks=rec.failed_checks,
                findings_summary=rec.findings_summary or {},
                created_at=rec.created_at,
                findings=[
                    FindingResponse(
                        id=f.id,
                        finding_uid=f.finding_uid,
                        assessment_id=f.assessment_id,
                        asset_id=f.asset_id,
                        asset_target=f"aws-synthetic://{rec.account_label}/{rec.filename}",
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
                    for f in findings
                ],
            )
        )
    return out


@router.get("/samples")
def list_sample_configs() -> List[Dict[str, str]]:
    """List downloadable synthetic AWS configuration sample templates."""
    return [
        {
            "filename": "insecure-aws-env.json",
            "label": "Insecure Synthetic AWS Environment",
            "description": "Contains public S3 bucket, wildcard IAM policy, 0.0.0.0/0 SSH/DB SG, and disabled CloudTrail.",
        },
        {
            "filename": "secure-aws-env.json",
            "label": "Hardened Synthetic AWS Environment",
            "description": "Demonstrates least-privilege IAM, private encrypted S3, scoped SG rules, and GuardDuty enabled.",
        },
    ]


@router.get("/samples/{filename}")
def download_sample_config(filename: str):
    """Serve a bundled synthetic AWS JSON configuration sample safely."""
    if filename not in SAMPLE_FILENAMES:
        raise HTTPException(status_code=404, detail="Sample configuration not found.")
    cfg_dir = _find_cloud_configs_dir()
    if not cfg_dir or not (cfg_dir / filename).exists():
        raise HTTPException(status_code=404, detail="Sample configuration file unavailable on disk.")
    data = json.loads((cfg_dir / filename).read_text(encoding="utf-8"))
    return JSONResponse(
        content=data,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
