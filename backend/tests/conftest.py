"""Pytest fixtures providing isolated temporary SQLite database and FastAPI TestClient."""

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure test environment before importing app modules
os.environ["NVD_ENABLE_LIVE_API"] = "false"
os.environ["PASSIVE_ENABLE_LIVE_APIS"] = "false"
os.environ["RATE_LIMIT_MAX_REQUESTS"] = "500"

from app.core.config import get_settings  # noqa: E402
from app.database.session import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def db_session(tmp_path: Path):
    """Create an isolated SQLite test database per test function."""
    db_file = tmp_path / "test_vulnscope.db"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    os.environ["REPORTS_DIR"] = str(reports_dir)
    get_settings.cache_clear()

    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)
        get_settings.cache_clear()


@pytest.fixture()
def client(db_session):
    """Provide FastAPI TestClient wired to the isolated test database."""
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
