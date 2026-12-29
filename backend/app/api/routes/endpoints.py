"""Endpoint Security & Device Compliance API routes (Simulated Phase 1)."""

import csv
import io

from fastapi import APIRouter, HTTPException, Query, Response

from app.reports.pdf_generator import _csv_safe
from app.scanners.endpoint_simulator import (
    compute_endpoint_overview,
    get_simulated_endpoints,
    query_endpoints,
)
from app.schemas.endpoint_schemas import (
    EndpointDevice,
    EndpointListResponse,
    EndpointOverviewResponse,
)

router = APIRouter(prefix="/api/endpoints", tags=["Endpoint Security (Simulated)"])


@router.get("/overview", response_model=EndpointOverviewResponse)
def get_endpoint_overview():
    """Return dynamic metrics, trends, and events across all 150 simulated endpoints."""
    return compute_endpoint_overview()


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
