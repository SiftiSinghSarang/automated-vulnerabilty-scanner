"""SQLAlchemy ORM models for VulnScope."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Asset(Base):
    """Represents an assessed laboratory host, web application, or cloud configuration."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    target_uri: Mapped[str] = mapped_column(String(512), unique=True, nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(64), default="web_service")
    environment: Mapped[str] = mapped_column(String(64), default="local_lab")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    assessments: Mapped[List["Assessment"]] = relationship(
        "Assessment", back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[List["SecurityFinding"]] = relationship(
        "SecurityFinding", back_populates="asset", cascade="all, delete-orphan"
    )


class Assessment(Base):
    """Represents a single authorized vulnerability or configuration assessment run."""

    __tablename__ = "assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    assessment_types: Mapped[List[str]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="assessments")
    findings: Mapped[List["SecurityFinding"]] = relationship(
        "SecurityFinding", back_populates="assessment", cascade="all, delete-orphan"
    )
    cloud_assessments: Mapped[List["CloudAssessment"]] = relationship(
        "CloudAssessment", back_populates="assessment", cascade="all, delete-orphan"
    )
    reports: Mapped[List["GeneratedReport"]] = relationship(
        "GeneratedReport", back_populates="assessment", cascade="all, delete-orphan"
    )


class SecurityFinding(Base):
    """Normalized security finding produced by any VulnScope module and classified by Risk Engine."""

    __tablename__ = "security_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    finding_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    assessment_id: Mapped[int] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(32), default="High")
    finding_classification: Mapped[str] = mapped_column(
        String(64), default="Confirmed Configuration Finding"
    )
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    internal_risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    cve_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    references: Mapped[List[str]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="Open", index=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="findings")
    asset: Mapped["Asset"] = relationship("Asset", back_populates="findings")


class VulnerabilityIntel(Base):
    """Locally cached CVE vulnerability intelligence records from NIST NVD or demo fixtures."""

    __tablename__ = "vulnerability_intel"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    published_date: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_modified_date: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), default="Informational")
    references: Mapped[List[str]] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(32), default="nvd_live")
    cached_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CloudAssessment(Base):
    """Stores synthetic AWS JSON configuration assessment metadata and summary."""

    __tablename__ = "cloud_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    assessment_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    account_label: Mapped[str] = mapped_column(String(128), default="synthetic-aws-lab")
    total_checks: Mapped[int] = mapped_column(Integer, default=0)
    passed_checks: Mapped[int] = mapped_column(Integer, default=0)
    failed_checks: Mapped[int] = mapped_column(Integer, default=0)
    findings_summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    assessment: Mapped[Optional["Assessment"]] = relationship(
        "Assessment", back_populates="cloud_assessments"
    )


class GeneratedReport(Base):
    """Tracks generated PDF, CSV, and JSON reports for auditability and download."""

    __tablename__ = "generated_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    report_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    assessment_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    assessment: Mapped[Optional["Assessment"]] = relationship(
        "Assessment", back_populates="reports"
    )


class PassiveDomainAnalysis(Base):
    """Stores strictly passive public DNS, Certificate Transparency, and OSINT summaries."""

    __tablename__ = "passive_domain_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(String(64), default="passive_live")
    dns_records: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    certificate_summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    observations: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    vulnerability_context: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AdAuditRun(Base):
    """Stores authenticated read-only Active Directory asset discovery and audit runs."""

    __tablename__ = "ad_audit_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    assessment_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True
    )
    target_host: Mapped[str] = mapped_column(String(255), nullable=False)
    target_port: Mapped[int] = mapped_column(Integer, default=3389)
    base_dn: Mapped[str] = mapped_column(String(255), nullable=False)
    provenance: Mapped[str] = mapped_column(String(64), default="ldap_live")
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    password_policy: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    domain_controllers: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    users: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    computers: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    groups: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    organizational_units: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    ou_tree: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    gpos: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    trusts: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class NetworkReconRun(Base):
    """Stores authorized Nmap reconnaissance runs against local laboratory targets."""

    __tablename__ = "network_recon_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    resolved_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed")
    nmap_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ports_scanned: Mapped[List[int]] = mapped_column(JSON, default=list)
    port_results: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SubdomainDiscoveryRun(Base):
    """Stores passive crt.sh subdomain discovery and DNS verification results."""

    __tablename__ = "subdomain_discovery_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    root_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(String(64), default="passive_live")
    total_ct_entries: Mapped[int] = mapped_column(Integer, default=0)
    unique_subdomains: Mapped[int] = mapped_column(Integer, default=0)
    verified_count: Mapped[int] = mapped_column(Integer, default=0)
    historical_count: Mapped[int] = mapped_column(Integer, default=0)
    subdomains: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    domain_tree: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
