"""Assessment Orchestration Service coordinating authorized modules and persistence."""

import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.core.security import ScopeValidationError, validate_authorized_target
from app.models.models import Assessment, Asset, CloudAssessment, SecurityFinding
from app.risk.engine import RawFinding, classify_finding, summarize_findings
from app.scanners.cloud_scanner import analyze_aws_config
from app.scanners.network_scanner import run_network_assessment
from app.scanners.tls_scanner import run_tls_assessment
from app.scanners.web_scanner import run_web_assessment

logger = get_logger(__name__)


def get_or_create_asset(
    db: Session,
    target_uri: str,
    name: Optional[str] = None,
    asset_type: str = "web_service",
    environment: str = "local_lab",
) -> Asset:
    """Retrieve an existing Asset by target_uri or create a new record."""
    asset = db.query(Asset).filter(Asset.target_uri == target_uri).first()
    if asset:
        if name and asset.name != name:
            asset.name = name
        asset.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(asset)
        return asset

    asset = Asset(
        name=name or target_uri,
        target_uri=target_uri,
        asset_type=asset_type,
        environment=environment,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


async def execute_target_assessment(
    db: Session,
    target: str,
    assessment_types: List[str],
    authorization_confirmed: bool,
    asset_name: Optional[str] = None,
    ports: Optional[List[int]] = None,
) -> Assessment:
    """Validate scope, execute requested defensive modules, classify findings, and persist results."""
    # Backend scope & authorization enforcement (cannot be bypassed by frontend)
    validated = validate_authorized_target(
        target=target,
        authorization_confirmed=authorization_confirmed,
    )

    asset = get_or_create_asset(
        db=db,
        target_uri=validated.normalized_url,
        name=asset_name or validated.hostname,
        asset_type="web_service" if "web" in assessment_types else "network_host",
    )

    assessment = Assessment(
        asset_id=asset.id,
        target=validated.normalized_url,
        assessment_types=assessment_types,
        status="running",
        authorization_confirmed=True,
        started_at=datetime.now(timezone.utc),
        summary={},
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    start_mono = time.monotonic()
    raw_findings: List[RawFinding] = []
    module_details: Dict[str, Dict] = {}

    try:
        if "network" in assessment_types:
            net_findings, net_meta = await run_network_assessment(validated, requested_ports=ports)
            raw_findings.extend(net_findings)
            module_details["network"] = net_meta

        if "web" in assessment_types:
            web_findings, web_meta = await run_web_assessment(validated)
            raw_findings.extend(web_findings)
            module_details["web"] = web_meta

        if "tls" in assessment_types:
            tls_findings, tls_meta = await run_tls_assessment(validated)
            raw_findings.extend(tls_findings)
            module_details["tls"] = tls_meta

        classified = [classify_finding(rf) for rf in raw_findings]
        for item in classified:
            db.add(
                SecurityFinding(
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
            )

        summary = summarize_findings(classified)
        summary["resolved_ip"] = validated.resolved_ip
        summary["module_details"] = module_details

        duration_ms = int((time.monotonic() - start_mono) * 1000)
        assessment.status = "completed"
        assessment.completed_at = datetime.now(timezone.utc)
        assessment.duration_ms = max(1, duration_ms)
        assessment.summary = summary
        db.commit()
        db.refresh(assessment)
        return assessment

    except ScopeValidationError as exc:
        duration_ms = int((time.monotonic() - start_mono) * 1000)
        assessment.status = "blocked"
        assessment.completed_at = datetime.now(timezone.utc)
        assessment.duration_ms = max(1, duration_ms)
        assessment.error_message = str(exc)
        db.commit()
        raise
    except Exception as exc:
        logger.exception("Assessment execution error")
        duration_ms = int((time.monotonic() - start_mono) * 1000)
        assessment.status = "failed"
        assessment.completed_at = datetime.now(timezone.utc)
        assessment.duration_ms = max(1, duration_ms)
        assessment.error_message = str(exc)
        db.commit()
        db.refresh(assessment)
        return assessment


def execute_cloud_config_assessment(
    db: Session,
    filename: str,
    config_data: Dict,
) -> CloudAssessment:
    """Analyze a synthetic AWS JSON configuration and persist findings + cloud summary."""
    start_mono = time.monotonic()
    raw_findings, cloud_meta = analyze_aws_config(config_data)
    classified = [classify_finding(rf) for rf in raw_findings]
    summary = summarize_findings(classified)

    target_uri = f"aws-synthetic://{cloud_meta['account_label']}/{filename}"
    asset = get_or_create_asset(
        db=db,
        target_uri=target_uri,
        name=f"AWS Config: {cloud_meta['account_label']} ({filename})",
        asset_type="cloud_config",
        environment="synthetic_cloud",
    )

    assessment = Assessment(
        asset_id=asset.id,
        target=target_uri,
        assessment_types=["cloud"],
        status="completed",
        authorization_confirmed=True,
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        duration_ms=max(1, int((time.monotonic() - start_mono) * 1000)),
        summary={**summary, "cloud_checks": cloud_meta},
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    for item in classified:
        db.add(
            SecurityFinding(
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
        )

    cloud_record = CloudAssessment(
        assessment_id=assessment.id,
        filename=filename,
        file_hash=cloud_meta["file_hash"],
        account_label=cloud_meta["account_label"],
        total_checks=cloud_meta["total_checks"],
        passed_checks=cloud_meta["passed_checks"],
        failed_checks=cloud_meta["failed_checks"],
        findings_summary=summary,
    )
    db.add(cloud_record)
    db.commit()
    db.refresh(cloud_record)
    return cloud_record
