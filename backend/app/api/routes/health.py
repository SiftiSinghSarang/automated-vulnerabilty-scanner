"""Health check and system metadata endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db

router = APIRouter(tags=["System"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    """Verify API availability and database connectivity."""
    settings = get_settings()
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.env,
        "database": "connected" if db_ok else "error",
        "scope_policy": {
            "private_lab_networks_allowed": settings.allow_private_lab_networks,
            "allowed_lab_hosts": settings.allowed_lab_hosts,
            "default_ports_count": len(settings.default_lab_ports),
        },
    }
