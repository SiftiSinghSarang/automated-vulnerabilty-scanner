"""Pydantic schemas for Endpoint Security & Device Compliance (Phases 1 & 2)."""

from typing import Any, Dict, List, Optional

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


class EndpointPolicyEvaluation(BaseModel):
    control_key: str
    label: str
    enforced: bool
    observed_status: str
    state: str
    underlying_state: str
    description: str


class EndpointRiskFactor(BaseModel):
    factor: str
    severity: str
    points: float
    detail: str


class ExplainableRiskFactorBreakdown(BaseModel):
    factor_key: str
    label: str
    configured_weight_pct: float
    effective_weight_pct: float
    status: str
    contribution_points: float
    severity: str
    evidence: str
    description: str


class EndpointRiskBreakdown(BaseModel):
    normalized_score: float
    risk_level: str
    confirmed_risk_points: float
    unknown_risk_points: float
    applicable_weight_sum: float
    unknown_penalty_ratio: float
    not_applicable_count: int
    waived_count: int
    unknown_count: int
    fail_count: int
    pass_count: int
    experimental_model_notice: str
    profile_name: str
    factors: List[ExplainableRiskFactorBreakdown] = Field(default_factory=list)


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
    policy_compliance_percentage: float = 0.0
    policy_violations: int = 0
    applicable_checks: int
    passed_checks: int
    unknown_checks: int
    compliance_status: str
    protection_status: str
    risk_score: float
    risk_level: str
    baseline_risk_score: Optional[float] = None
    baseline_compliance_percentage: Optional[float] = None
    baseline_policy_violations: Optional[int] = None
    is_simulated_remediated: bool = False
    remediated_fields: List[str] = Field(default_factory=list)
    os_controls: List[EndpointOsControl] = Field(default_factory=list)
    compliance_checklist: List[EndpointChecklistItem] = Field(default_factory=list)
    policy_evaluations: List[EndpointPolicyEvaluation] = Field(default_factory=list)
    risk_factors: List[EndpointRiskFactor] = Field(default_factory=list)
    risk_breakdown: Optional[EndpointRiskBreakdown] = None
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


class PolicyConfigUpdateRequest(BaseModel):
    controls: Optional[Dict[str, bool]] = None
    weights: Optional[Dict[str, float]] = None
    inactive_threshold_days: Optional[int] = Field(default=None, ge=1, le=90)
    compliance_pass_threshold: Optional[float] = Field(default=None, ge=50.0, le=100.0)
    treat_unknown_as_risk: Optional[bool] = None
    unknown_penalty_ratio: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class PolicyManagerResponse(BaseModel):
    simulated_label: str
    experimental_model_notice: str
    active_policy: Dict[str, Any]
    profiles: List[Dict[str, Any]]
    control_catalog: List[Dict[str, Any]]
    weight_catalog: List[Dict[str, Any]]
    fleet_impact: Dict[str, Any]


class RemediationSimulateRequest(BaseModel):
    mode: str = Field(default="individual", pattern="^(individual|bulk)$")
    actions: List[str] = Field(default_factory=lambda: ["remediate_all_applicable"], max_length=12)
    endpoint_ids: List[str] = Field(default_factory=list, max_length=200)
    os_filter: str = Field(default="", max_length=32)
    department: str = Field(default="", max_length=64)
    only_non_compliant: bool = False
    only_high_risk: bool = False


class RemediationComparisonResponse(BaseModel):
    simulated_label: str
    experimental_model_notice: str
    active_profile_name: str
    simulation_active: bool
    remediated_endpoints_count: int
    can_undo: bool
    undo_depth: int
    before: Dict[str, Any]
    after: Dict[str, Any]
    deltas: Dict[str, Any]
    modified_devices: List[Dict[str, Any]]
    history: List[Dict[str, Any]]


class EndpointComplianceDashboardResponse(BaseModel):
    simulated_label: str
    experimental_model_notice: str
    active_policy: Dict[str, Any]
    remediation_summary: RemediationComparisonResponse
    control_matrix: List[Dict[str, Any]]
    department_breakdown: List[Dict[str, Any]]
    devices: EndpointListResponse


class EdrCorrelationConfigRequest(BaseModel):
    time_window_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
    deduplicate_alerts: Optional[bool] = None


class EdrResponseActionRequest(BaseModel):
    action: str = Field(max_length=40)
    analyst: str = Field(default="", max_length=64)
    note: str = Field(default="", max_length=500)


class EdrStatusTransitionRequest(BaseModel):
    status: str = Field(max_length=32)
    note: str = Field(default="", max_length=500)
    actor: str = Field(default="SOC Analyst", max_length=64)


class EdrDemoStepRequest(BaseModel):
    scenario_id: str = Field(max_length=48)
    step_index: Optional[int] = Field(default=None, ge=1, le=20)

