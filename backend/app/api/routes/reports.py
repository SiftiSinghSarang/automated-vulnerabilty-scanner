"""PDF, CSV, and JSON report generation and download endpoints."""

from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import enforce_rate_limit
from app.database.session import get_db
from app.models.models import Assessment, GeneratedReport, SecurityFinding
from app.reports.pdf_generator import (
    generate_csv_export,
    generate_json_export,
    generate_pdf_report,
)
from app.schemas.schemas import GeneratedReportResponse, ReportGenerateRequest

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.post(
    "/generate",
    response_model=GeneratedReportResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
def create_report(
    payload: ReportGenerateRequest,
    format: str = Query(default="pdf", pattern="^(pdf|csv|json)$"),
    db: Session = Depends(get_db),
):
    """Generate a PDF, CSV, or JSON report for a specific assessment or all findings."""
    assessment = None
    if payload.assessment_id is not None:
        assessment = db.query(Assessment).filter(Assessment.id == payload.assessment_id).first()
        if not assessment:
            raise HTTPException(status_code=404, detail="Target assessment not found.")
        findings = (
            db.query(SecurityFinding)
            .filter(SecurityFinding.assessment_id == assessment.id)
            .all()
        )
    else:
        findings = db.query(SecurityFinding).order_by(SecurityFinding.discovered_at.desc()).all()

    if format == "pdf":
        report_uid, out_path, size = generate_pdf_report(
            findings=findings,
            assessment=assessment,
            title=payload.title,
        )
        default_title = payload.title or (
            f"PDF Assessment Report — {assessment.target}" if assessment else "Consolidated PDF Security Report"
        )
    elif format == "csv":
        report_uid, out_path, size = generate_csv_export(findings=findings)
        default_title = payload.title or "Security Findings CSV Export"
    else:
        report_uid, out_path, size = generate_json_export(findings=findings, assessment=assessment)
        default_title = payload.title or "Assessment Data JSON Export"

    record = GeneratedReport(
        report_uid=report_uid,
        assessment_id=assessment.id if assessment else None,
        title=default_title,
        format=format,
        file_path=str(out_path),
        file_size_bytes=size,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return GeneratedReportResponse(
        id=record.id,
        report_uid=record.report_uid,
        assessment_id=record.assessment_id,
        title=record.title,
        format=record.format,
        file_size_bytes=record.file_size_bytes,
        created_at=record.created_at,
        download_url=f"/api/reports/{record.report_uid}/download",
    )


@router.get("", response_model=List[GeneratedReportResponse])
def list_reports(db: Session = Depends(get_db)):
    """List previously generated reports."""
    rows = db.query(GeneratedReport).order_by(GeneratedReport.created_at.desc()).limit(50).all()
    return [
        GeneratedReportResponse(
            id=r.id,
            report_uid=r.report_uid,
            assessment_id=r.assessment_id,
            title=r.title,
            format=r.format,
            file_size_bytes=r.file_size_bytes,
            created_at=r.created_at,
            download_url=f"/api/reports/{r.report_uid}/download",
        )
        for r in rows
    ]


@router.get("/{report_uid}/download")
def download_report(report_uid: str, db: Session = Depends(get_db)):
    """Download a generated report safely, ensuring path stays inside reports directory."""
    record = db.query(GeneratedReport).filter(GeneratedReport.report_uid == report_uid).first()
    if not record:
        raise HTTPException(status_code=404, detail="Report not found.")

    settings = get_settings()
    base_dir = settings.reports_path.resolve()
    target_path = Path(record.file_path).resolve()

    if base_dir not in target_path.parents or not target_path.exists():
        raise HTTPException(status_code=404, detail="Report file missing or invalid path.")

    media_types = {
        "pdf": "application/pdf",
        "csv": "text/csv",
        "json": "application/json",
    }
    return FileResponse(
        path=str(target_path),
        media_type=media_types.get(record.format, "application/octet-stream"),
        filename=target_path.name,
    )
