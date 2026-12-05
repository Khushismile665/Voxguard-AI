"""Pytest fixtures providing isolated per-test databases and FastAPI TestClient."""

import pytest
from fastapi.testclient import TestClient

from app.database import connection as db_conn
from app.main import create_app
from app.services.policy_engine import seed_default_policies


@pytest.fixture(autouse=True)
def isolated_db(tmp_path):
    """Configure a fresh isolated SQLite database for every test."""
    db_path = tmp_path / "test_voxguard.db"
    db_conn.configure_database(f"sqlite:///{db_path}")
    db_conn.init_db()
    db = db_conn.SessionLocal()
    try:
        seed_default_policies(db)
    finally:
        db.close()
    yield
    db_conn.Base.metadata.drop_all(bind=db_conn.engine)
    db_conn.engine.dispose()


@pytest.fixture()
def db_session():
    db = db_conn.SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client():
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client
