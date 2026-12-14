"""Pydantic v2 request and response schemas for VulnScope API."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SeverityLevel(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class FindingStatus(str, Enum):
    OPEN = "Open"
    ACKNOWLEDGED = "Acknowledged"
    RESOLVED = "Resolved"
    FALSE_POSITIVE = "False Positive"


class AssessmentType(str, Enum):
    NETWORK = "network"
    WEB = "web"
    TLS = "tls"


class AssessmentCreateRequest(BaseModel):
    """Payload to trigger an authorized laboratory assessment."""

    target: str = Field(..., min_length=1, max_length=512, examples=["http://localhost:8081"])
    assessment_types: List[AssessmentType] = Field(
        ..., min_length=1, description="Selected assessment modules."
    )
    authorization_confirmed: bool = Field(
        ..., description="Explicit confirmation that target is authorized for testing."
    )
    asset_name: Optional[str] = Field(default=None, max_length=255)
    ports: Optional[List[int]] = Field(
        default=None,
        description="Optional subset of authorized TCP ports (max 25 ports).",
    )

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, v: Optional[List[int]]) -> Optional[List[int]]:
        if v is None:
            return v
        if len(v) > 25:
            raise ValueError("A maximum of 25 ports may be specified per assessment.")
        for p in v:
            if not (1 <= p <= 65535):
                raise ValueError(f"Port {p} is invalid; ports must be between 1 and 65535.")
        return v


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    finding_uid: str
    assessment_id: int
    asset_id: int
    asset_target: Optional[str] = None
    title: str
    category: str
    module: str
    severity: str
    confidence: str
    finding_classification: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    internal_risk_score: float
    cve_id: Optional[str] = None
    description: str
    evidence: str
    impact: str
    remediation: str
    references: List[str]
    status: str
    discovered_at: datetime


class FindingStatusUpdateRequest(BaseModel):
    status: FindingStatus


class AssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    target: str
    assessment_types: List[str]
    status: str
    authorization_confirmed: bool
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_ms: Optional[int] = None
    summary: Dict[str, Any]
    error_message: Optional[str] = None
    findings: List[FindingResponse] = Field(default_factory=list)


class AssessmentListItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    target: str
    assessment_types: List[str]
    status: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    duration_ms: Optional[int] = None
    summary: Dict[str, Any]
    findings_count: int = 0


class DashboardOverviewResponse(BaseModel):
    total_assets: int
    total_assessments: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    informational_findings: int
    overall_risk_score: float
    overall_risk_rating: str
    severity_distribution: List[Dict[str, Any]]
    historical_trend: List[Dict[str, Any]]
    recent_assessments: List[AssessmentListItem]
    top_issues: List[Dict[str, Any]]


class VulnerabilityIntelResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    description: str
    published_date: Optional[str] = None
    last_modified_date: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    severity: str
    references: List[str]
    source: str
    cached_at: Optional[datetime] = None


class VulnerabilitySearchResponse(BaseModel):
    query: str
    total_results: int
    source_summary: str
    notice: str
    items: List[VulnerabilityIntelResponse]


class SoftwareCveMatchItem(BaseModel):
    cve_id: str
    severity: str
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    confidence: str
    match_reason: str
    verification_status: str
    description: str
    published_date: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    source: str


class SoftwareCveMatchResponse(BaseModel):
    product: str
    version: str
    normalized_query: str
    source_summary: str
    disclaimer: str
    total_matches: int
    matches: List[SoftwareCveMatchItem]


class CloudAssessmentResponse(BaseModel):
    id: int
    assessment_id: Optional[int] = None
    filename: str
    account_label: str
    total_checks: int
    passed_checks: int
    failed_checks: int
    findings_summary: Dict[str, Any]
    created_at: datetime
    findings: List[FindingResponse] = Field(default_factory=list)


class ReportGenerateRequest(BaseModel):
    assessment_id: Optional[int] = None
    title: Optional[str] = Field(default=None, max_length=255)


class GeneratedReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_uid: str
    assessment_id: Optional[int] = None
    title: str
    format: str
    file_size_bytes: int
    created_at: datetime
    download_url: str


class AssessmentComparisonResponse(BaseModel):
    baseline: AssessmentListItem
    current: AssessmentListItem
    severity_delta: Dict[str, int]
    new_findings: List[str]
    resolved_findings: List[str]
    persisting_findings: List[str]


class PassiveAnalyzeRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255, examples=["google.com"])


class PassiveDnsRecord(BaseModel):
    record_type: str
    name: str
    value: str
    ttl: Optional[int] = None


class PassiveCertRecord(BaseModel):
    common_name: str
    issuer_name: str
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    san_count: int = 0
    is_wildcard: bool = False


class PassiveObservation(BaseModel):
    observation_id: str
    title: str
    category: str
    classification: str
    severity: str
    summary: str
    evidence: str
    recommendation: str


class PassiveAnalysisResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain: str
    provenance: str
    disclaimer: str
    dns_records: Dict[str, List[PassiveDnsRecord]]
    certificate_summary: Dict[str, Any]
    observations: List[PassiveObservation]
    vulnerability_context: List[VulnerabilityIntelResponse]
    analyzed_at: datetime


class AdAuditRequest(BaseModel):
    """Payload to execute a read-only Active Directory lab audit."""

    host: str = Field(default="ad-lab-dc", min_length=1, max_length=255)
    port: int = Field(default=3389, ge=1, le=65535)
    base_dn: str = Field(default="dc=vulnscope,dc=lab", min_length=3, max_length=255)
    authorization_confirmed: bool = Field(...)
    inactive_days_threshold: int = Field(default=90, ge=7, le=3650)
    use_demo_fixture: bool = Field(
        default=False,
        description="Fallback to synthetic LDIF fixture if running outside Docker without slapd.",
    )


class AdOuTreeNode(BaseModel):
    name: str
    dn: str
    description: str = ""
    user_count: int = 0
    computer_count: int = 0
    group_count: int = 0
    users: List[str] = Field(default_factory=list)
    computers: List[str] = Field(default_factory=list)
    groups: List[str] = Field(default_factory=list)
    children: List["AdOuTreeNode"] = Field(default_factory=list)


class AdAuditResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    assessment_id: Optional[int] = None
    target_host: str
    target_port: int
    base_dn: str
    provenance: str
    authorization_confirmed: bool
    password_policy: Dict[str, Any]
    domain_controllers: List[Dict[str, Any]]
    users: List[Dict[str, Any]]
    computers: List[Dict[str, Any]]
    groups: List[Dict[str, Any]]
    organizational_units: List[Dict[str, Any]]
    ou_tree: AdOuTreeNode
    gpos: List[Dict[str, Any]]
    trusts: List[Dict[str, Any]]
    summary: Dict[str, Any]
    findings: List[FindingResponse] = Field(default_factory=list)
    duration_ms: int
    created_at: datetime


class NmapReconRequest(BaseModel):
    """Payload to run an authorized Nmap service & version scan on a lab target."""

    target: str = Field(..., min_length=1, max_length=512, examples=["http://insecure-app:8081"])
    authorization_confirmed: bool = Field(
        ..., description="Explicit confirmation that the laboratory target is authorized."
    )
    ports: Optional[List[int]] = Field(
        default=None,
        description="Optional bounded list of TCP ports (1..65535, max 25 ports).",
    )

    @field_validator("ports")
    @classmethod
    def validate_recon_ports(cls, v: Optional[List[int]]) -> Optional[List[int]]:
        if v is None:
            return v
        if len(v) > 25:
            raise ValueError("A maximum of 25 ports may be specified per Nmap recon run.")
        for p in v:
            if not (1 <= p <= 65535):
                raise ValueError(f"Port {p} is invalid; ports must be between 1 and 65535.")
        return v


class NmapPortResult(BaseModel):
    port: int
    protocol: str = "tcp"
    state: str
    reason: str = ""
    service: str = "unknown"
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    risk_level: str = "Informational"
    security_concern: str = ""
    remediation: str = ""
    cve_candidates: List[Dict[str, Any]] = Field(default_factory=list)


class NmapReconResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target: str
    resolved_ip: str
    authorization_confirmed: bool
    status: str
    nmap_version: Optional[str] = None
    ports_scanned: List[int]
    port_results: List[NmapPortResult]
    summary: Dict[str, Any]
    duration_ms: int
    error_message: Optional[str] = None
    created_at: datetime


class SubdomainDiscoveryRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255, examples=["google.com"])


class SubdomainEntry(BaseModel):
    subdomain: str
    status: str  # verified_current | historical_or_unresolved
    is_wildcard: bool = False
    dns_a: List[str] = Field(default_factory=list)
    dns_aaaa: List[str] = Field(default_factory=list)
    dns_cname: List[str] = Field(default_factory=list)
    issuers: List[str] = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    cert_count: int = 1


class DomainTreeNode(BaseModel):
    name: str
    full_domain: str
    status: str  # root | verified_current | historical_or_unresolved | branch
    dns_summary: str = ""
    children: List["DomainTreeNode"] = Field(default_factory=list)


class SubdomainDiscoveryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    root_domain: str
    provenance: str
    disclaimer: str
    total_ct_entries: int
    unique_subdomains: int
    verified_count: int
    historical_count: int
    subdomains: List[SubdomainEntry]
    domain_tree: DomainTreeNode
    created_at: datetime

