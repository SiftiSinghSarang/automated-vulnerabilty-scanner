"""Pydantic schemas for Endpoint Security & Device Compliance (Phase 1)."""

from typing import Any, Dict, List

from pydantic import BaseModel, Field


class EndpointOsControl(BaseModel):
    name: str
    status: str
    state: str
    detail: str


class EndpointChecklistItem(BaseModel):
    control: str
    status: str
    state: str
    description: str


class EndpointRiskFactor(BaseModel):
    factor: str
    severity: str
    points: float
    detail: str


class EndpointSecurityEvent(BaseModel):
    event_id: str
    endpoint_id: str
    hostname: str
    department: str
    operating_system: str
    severity: str
    title: str
    detail: str
    timestamp: str


class EndpointDevice(BaseModel):
    endpoint_id: str
    hostname: str
    operating_system: str
    os_version: str
    device_category: str
    assigned_employee: str
    department: str
    online_status: str
    last_checkin: str
    days_inactive: int
    is_inactive: bool
    antivirus_status: str
    firewall_status: str
    disk_encryption_status: str
    patch_status: str
    screen_lock_status: str
    auto_update_status: str
    removable_media_policy: str
    gatekeeper_status: str
    admin_privilege: str
    simulated_environment: bool = True
    compliance_percentage: float
    applicable_checks: int
    passed_checks: int
    unknown_checks: int
    compliance_status: str
    protection_status: str
    risk_score: float
    risk_level: str
    os_controls: List[EndpointOsControl] = Field(default_factory=list)
    compliance_checklist: List[EndpointChecklistItem] = Field(default_factory=list)
    risk_factors: List[EndpointRiskFactor] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    recent_events: List[EndpointSecurityEvent] = Field(default_factory=list)


class EndpointListResponse(BaseModel):
    simulated_label: str
    total: int
    page: int
    page_size: int
    total_pages: int
    items: List[EndpointDevice]


class EndpointOverviewResponse(BaseModel):
    simulated_label: str
    total_endpoints: int
    compliant_devices: int
    partially_compliant_devices: int
    non_compliant_devices: int
    high_risk_endpoints: int
    antivirus_coverage_pct: float
    firewall_coverage_pct: float
    disk_encryption_coverage_pct: float
    patch_compliance_pct: float
    inactive_devices: int
    overall_security_score: float
    os_distribution: List[Dict[str, Any]]
    risk_distribution: List[Dict[str, Any]]
    compliance_trend_30d: List[Dict[str, Any]]
    department_comparison: List[Dict[str, Any]]
    recent_events: List[EndpointSecurityEvent]
    attention_devices: List[EndpointDevice]
