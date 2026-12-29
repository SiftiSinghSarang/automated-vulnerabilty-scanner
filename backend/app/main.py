"""FastAPI application entrypoint for VulnScope."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import (
    ad,
    assessments,
    cloud,
    dashboard,
    endpoints,
    findings,
    health,
    passive,
    recon,
    reports,
    vulnerabilities,
)
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.database.session import init_db

settings = get_settings()
configure_logging(settings.log_level)
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database tables on startup."""
    init_db()
    logger.info("VulnScope backend started", extra={"extra_data": {"env": settings.env}})
    yield


app = FastAPI(
    title="VulnScope API",
    description=(
        "Automated Vulnerability Assessment and Risk Analysis Platform for authorized "
        "local laboratory environments and synthetic cloud configuration auditing."
    ),
    version=settings.app_version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.exception_handler(Exception)
async def safe_exception_handler(_request: Request, exc: Exception):
    """Return sanitized error payloads without exposing stack traces to clients."""
    logger.exception("Unhandled application error: %s", exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal error occurred while processing the request."},
    )


app.include_router(health.router)
app.include_router(dashboard.router)
app.include_router(assessments.router)
app.include_router(findings.router)
app.include_router(vulnerabilities.router)
app.include_router(cloud.router)
app.include_router(reports.router)
app.include_router(passive.router)
app.include_router(ad.router)
app.include_router(recon.router)
app.include_router(endpoints.router)
