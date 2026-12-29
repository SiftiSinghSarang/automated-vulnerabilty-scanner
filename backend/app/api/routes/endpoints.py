"""Endpoint Security & Device Compliance API routes (Phases 1 & 2 Simulated)."""

import csv
import io

from fastapi import APIRouter, HTTPException, Query, Response

from app.reports.pdf_generator import _csv_safe, generate_edr_incident_pdf
from app.scanners.edr_simulator import EDR_MANAGER
from app.scanners.endpoint_simulator import (
    SIMULATION_MANAGER,
    compute_endpoint_compliance_dashboard,
    compute_endpoint_overview,
    get_policy_manager_state,
    get_simulated_endpoints,
    query_endpoints,
)
from app.schemas.endpoint_schemas import (
    EdrCorrelationConfigRequest,
    EdrDemoStepRequest,
    EdrResponseActionRequest,
    EdrStatusTransitionRequest,
    EndpointComplianceDashboardResponse,
    EndpointDevice,
    EndpointListResponse,
    EndpointOverviewResponse,
    PolicyConfigUpdateRequest,
    PolicyManagerResponse,
    RemediationComparisonResponse,
    RemediationSimulateRequest,
)

router = APIRouter(prefix="/api/endpoints", tags=["Endpoint Security (Simulated)"])


@router.get("/overview", response_model=EndpointOverviewResponse)
def get_endpoint_overview():
    """Return dynamic metrics, trends, and events across all 150 simulated endpoints."""
    return compute_endpoint_overview()


@router.get("/compliance", response_model=EndpointComplianceDashboardResponse)
def get_endpoint_compliance(
    search: str = Query(default="", max_length=120),
    os_filter: str = Query(default="", alias="os", max_length=32),
    department: str = Query(default="", max_length=64),
    compliance: str = Query(default="", max_length=32),
    page: int = Query(default=1, ge=1, le=100),
    page_size: int = Query(default=15, ge=5, le=100),
):
    """Return Phase 2 Device Compliance Dashboard (8-policy matrix, simulation delta, and paginated devices)."""
    return compute_endpoint_compliance_dashboard(
        search=search,
        os_filter=os_filter,
        department=department,
        compliance=compliance,
        page=page,
        page_size=page_size,
    )


@router.get("/policies", response_model=PolicyManagerResponse)
def get_policies():
    """Return active security policy, 4 enterprise profiles, experimental weight catalog, and live impact."""
    return get_policy_manager_state()


@router.put("/policies", response_model=PolicyManagerResponse)
def update_policies(payload: PolicyConfigUpdateRequest):
    """Customize simulated security policies and experimental risk weights, returning recalculated impact."""
    SIMULATION_MANAGER.update_policy(payload.model_dump(exclude_none=True))
    return get_policy_manager_state()


@router.post("/policies/profile/{profile_id}", response_model=PolicyManagerResponse)
def apply_policy_profile(profile_id: str):
    """Switch active policy configuration to one of the 4 preset profiles."""
    try:
        SIMULATION_MANAGER.apply_profile(profile_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return get_policy_manager_state()


@router.get("/remediation/status", response_model=RemediationComparisonResponse)
def get_remediation_status():
    """Return current Before vs After simulated remediation comparison metrics and history."""
    return SIMULATION_MANAGER.get_remediation_comparison()


@router.post("/remediation/simulate", response_model=RemediationComparisonResponse)
def simulate_remediation(payload: RemediationSimulateRequest):
    """Simulate individual or bulk endpoint remediations non-destructively with undo support."""
    if payload.mode == "individual" and not payload.endpoint_ids:
        raise HTTPException(status_code=400, detail="endpoint_ids is required for individual simulation mode.")
    try:
        return SIMULATION_MANAGER.simulate_remediation(
            mode=payload.mode,
            actions=payload.actions,
            endpoint_ids=payload.endpoint_ids,
            os_filter=payload.os_filter,
            department=payload.department,
            only_non_compliant=payload.only_non_compliant,
            only_high_risk=payload.only_high_risk,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/remediation/undo", response_model=RemediationComparisonResponse)
def undo_remediation():
    """Undo the most recent individual or bulk simulated remediation action."""
    return SIMULATION_MANAGER.undo_last()


@router.post("/remediation/reset", response_model=RemediationComparisonResponse)
def reset_remediation_baseline():
    """Restore the pristine 150-endpoint deterministic baseline (clearing all simulated remediations)."""
    SIMULATION_MANAGER.reset_remediations()
    return SIMULATION_MANAGER.get_remediation_comparison()


# ---- Phase 3: Simulated EDR Security Operations & Incident Response ----


@router.get("/edr/overview")
def get_edr_overview(
    search: str = Query(default="", max_length=120),
    severity: str = Query(default="", max_length=16),
    category: str = Query(default="", max_length=64),
    department: str = Query(default="", max_length=64),
    os_filter: str = Query(default="", alias="os", max_length=32),
    status: str = Query(default="", max_length=32),
    date_range: str = Query(default="all", max_length=16),
    page: int = Query(default=1, ge=1, le=200),
    page_size: int = Query(default=12, ge=5, le=100),
):
    """Return full Simulated EDR Operations Dashboard metrics, charts, Kanban board, and incidents."""
    return EDR_MANAGER.get_dashboard_overview(
        search=search,
        severity=severity,
        category=category,
        department=department,
        os_filter=os_filter,
        status=status,
        date_range=date_range,
        page=page,
        page_size=page_size,
    )


@router.put("/edr/correlation")
def update_edr_correlation(payload: EdrCorrelationConfigRequest):
    """Configure correlation time window and duplicate alert suppression cleanly."""
    EDR_MANAGER.update_correlation(
        time_window_minutes=payload.time_window_minutes,
        deduplicate_alerts=payload.deduplicate_alerts,
    )
    return EDR_MANAGER.get_dashboard_overview()


@router.get("/edr/events")
def list_edr_events(
    search: str = Query(default="", max_length=120),
    severity: str = Query(default="", max_length=16),
    category: str = Query(default="", max_length=64),
    department: str = Query(default="", max_length=64),
    os_filter: str = Query(default="", alias="os", max_length=32),
    date_range: str = Query(default="all", max_length=16),
    page: int = Query(default=1, ge=1, le=200),
    page_size: int = Query(default=20, ge=5, le=100),
):
    """Search, filter, and paginate raw synthetic EDR events."""
    return EDR_MANAGER.query_events(
        search=search,
        severity=severity,
        category=category,
        department=department,
        os_filter=os_filter,
        date_range=date_range,
        page=page,
        page_size=page_size,
    )


@router.get("/edr/events/export.csv")
def export_edr_events_csv(
    search: str = Query(default="", max_length=120),
    severity: str = Query(default="", max_length=16),
    category: str = Query(default="", max_length=64),
    department: str = Query(default="", max_length=64),
    os_filter: str = Query(default="", alias="os", max_length=32),
    date_range: str = Query(default="all", max_length=16),
):
    """Export filtered synthetic EDR event records to a CWE-1236 formula-safe CSV file."""
    probe = EDR_MANAGER.query_events(
        search=search,
        severity=severity,
        category=category,
        department=department,
        os_filter=os_filter,
        date_range=date_range,
        page=1,
        page_size=100,
    )
    items = list(probe["items"])
    for p in range(2, probe["total_pages"] + 1):
        items.extend(
            EDR_MANAGER.query_events(
                search=search,
                severity=severity,
                category=category,
                department=department,
                os_filter=os_filter,
                date_range=date_range,
                page=p,
                page_size=100,
            )["items"]
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "event_id",
            "timestamp",
            "detected_at",
            "detect_latency_minutes",
            "endpoint_id",
            "hostname",
            "assigned_employee",
            "department",
            "operating_system",
            "category",
            "severity",
            "detection_source",
            "title",
            "artifact",
            "recommended_action",
        ]
    )

    for ev in items:
        writer.writerow(
            [
                _csv_safe(ev["event_id"]),
                _csv_safe(ev["timestamp"]),
                _csv_safe(ev["detected_at"]),
                ev["detect_latency_minutes"],
                _csv_safe(ev["endpoint_id"]),
                _csv_safe(ev["hostname"]),
                _csv_safe(ev["assigned_employee"]),
                _csv_safe(ev["department"]),
                _csv_safe(ev["operating_system"]),
                _csv_safe(ev["category"]),
                _csv_safe(ev["severity"]),
                _csv_safe(ev["detection_source"]),
                _csv_safe(ev["title"]),
                _csv_safe(ev["artifact"]),
                _csv_safe(ev["recommended_action"]),
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="vulnscope-edr-events-simulated.csv"'},
    )


@router.get("/edr/incidents/{incident_id}")
def get_edr_incident(incident_id: str):
    """Retrieve a detailed correlated incident, timeline, and underlying events."""
    try:
        return EDR_MANAGER.get_incident(incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/edr/incidents/{incident_id}/action")
def perform_edr_action(incident_id: str, payload: EdrResponseActionRequest):
    """Execute one of the 8 simulated incident response actions in application state only."""
    try:
        return EDR_MANAGER.perform_action(
            incident_id=incident_id,
            action=payload.action,
            analyst=payload.analyst,
            note=payload.note,
        )
    except ValueError as exc:
        code = 404 if "not found" in str(exc).lower() else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.post("/edr/incidents/{incident_id}/transition")
def transition_edr_incident(incident_id: str, payload: EdrStatusTransitionRequest):
    """Validate and apply a Kanban workflow status transition."""
    try:
        return EDR_MANAGER.transition_status(
            incident_id=incident_id,
            new_status=payload.status,
            note=payload.note,
            actor=payload.actor,
        )
    except ValueError as exc:
        code = 404 if "not found" in str(exc).lower() else 400
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.get("/edr/incidents/{incident_id}/report.pdf")
def download_edr_incident_pdf(incident_id: str):
    """Generate and download a simulated EDR Incident PDF report via ReportLab."""
    try:
        inc = EDR_MANAGER.get_incident(incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    overview = EDR_MANAGER.get_dashboard_overview()
    pdf_bytes = generate_edr_incident_pdf(inc, overview["kpis"])
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="VulnScope-EDR-{inc["incident_id"]}.pdf"'},
    )


@router.post("/edr/demo/step")
def step_edr_demo(payload: EdrDemoStepRequest):
    """Advance predefined simulated educational EDR incident scenario by one step."""
    try:
        result = EDR_MANAGER.step_demo_scenario(payload.scenario_id, step_index=payload.step_index)
        return {**result, "overview": EDR_MANAGER.get_dashboard_overview()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/edr/demo/reset")
def reset_edr_demo():
    """Clear only live demo-injected alerts while returning updated dashboard overview."""
    EDR_MANAGER.reset_demo()
    return EDR_MANAGER.get_dashboard_overview()


@router.post("/edr/reset")
def reset_edr_all():
    """Restore entire EDR engine (correlation settings, incidents, isolation, demo) to baseline."""
    EDR_MANAGER.reset_all()
    return EDR_MANAGER.get_dashboard_overview()


@router.get("/export.csv")
def export_endpoints_csv(
    search: str = Query(default="", max_length=120),
    os_filter: str = Query(default="", alias="os", max_length=32),
    department: str = Query(default="", max_length=64),
    category: str = Query(default="", max_length=32),
    compliance: str = Query(default="", max_length=32),
    protection: str = Query(default="", max_length=32),
    online: str = Query(default="", max_length=16),
    risk_level: str = Query(default="", max_length=16),
):
    """Export matching simulated endpoints to a CWE-1236 formula-safe CSV file."""
    result = query_endpoints(
        search=search,
        os_filter=os_filter,
        department=department,
        category=category,
        compliance=compliance,
        protection=protection,
        online=online,
        risk_level=risk_level,
        sort_by="endpoint_id",
        sort_dir="asc",
        page=1,
        page_size=500,
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "endpoint_id",
            "hostname",
            "operating_system",
            "os_version",
            "device_category",
            "assigned_employee",
            "department",
            "online_status",
            "protection_status",
            "compliance_status",
            "compliance_percentage",
            "risk_score",
            "risk_level",
            "antivirus_status",
            "firewall_status",
            "disk_encryption_status",
            "patch_status",
            "admin_privilege",
            "last_checkin",
        ]
    )
    for e in result["items"]:
        writer.writerow(
            [
                _csv_safe(e["endpoint_id"]),
                _csv_safe(e["hostname"]),
                _csv_safe(e["operating_system"]),
                _csv_safe(e["os_version"]),
                _csv_safe(e["device_category"]),
                _csv_safe(e["assigned_employee"]),
                _csv_safe(e["department"]),
                _csv_safe(e["online_status"]),
                _csv_safe(e["protection_status"]),
                _csv_safe(e["compliance_status"]),
                e["compliance_percentage"],
                e["risk_score"],
                _csv_safe(e["risk_level"]),
                _csv_safe(e["antivirus_status"]),
                _csv_safe(e["firewall_status"]),
                _csv_safe(e["disk_encryption_status"]),
                _csv_safe(e["patch_status"]),
                _csv_safe(e["admin_privilege"]),
                _csv_safe(e["last_checkin"]),
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="vulnscope-endpoints-simulated.csv"'},
    )


@router.get("", response_model=EndpointListResponse)
def list_endpoints(
    search: str = Query(default="", max_length=120),
    os_filter: str = Query(default="", alias="os", max_length=32),
    department: str = Query(default="", max_length=64),
    category: str = Query(default="", max_length=32),
    compliance: str = Query(default="", max_length=32),
    protection: str = Query(default="", max_length=32),
    online: str = Query(default="", max_length=16),
    risk_level: str = Query(default="", max_length=16),
    sort_by: str = Query(default="risk_score", max_length=32),
    sort_dir: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1, le=100),
    page_size: int = Query(default=15, ge=5, le=100),
):
    """Query, filter, sort, and paginate the 150 simulated enterprise endpoints."""
    return query_endpoints(
        search=search,
        os_filter=os_filter,
        department=department,
        category=category,
        compliance=compliance,
        protection=protection,
        online=online,
        risk_level=risk_level,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
    )


@router.get("/{endpoint_id}", response_model=EndpointDevice)
def get_endpoint_profile(endpoint_id: str):
    """Retrieve a detailed simulated device profile by endpoint ID."""
    endpoints, _ = get_simulated_endpoints()
    clean_id = endpoint_id.strip().upper()
    match = next((e for e in endpoints if e["endpoint_id"] == clean_id), None)
    if not match:
        raise HTTPException(status_code=404, detail=f"Simulated endpoint '{endpoint_id}' not found.")
    return match
