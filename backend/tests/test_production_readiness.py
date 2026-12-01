"""Production storage failures must block traffic instead of appearing healthy."""

import asyncio
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from app.api import health
from app.config import Settings
from app.main import create_app
from app.scans.manager import ScanManager
from app.schemas.scans import Ecosystem, ScanRequest


def test_ready_checks_required_database(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(require_database=True)
    monkeypatch.setattr(health, "get_settings", lambda: settings)
    engine = create_engine("sqlite://")
    monkeypatch.setattr(health, "get_engine", lambda: engine)
    assert health.ready().status == "ok"
    monkeypatch.setattr(health, "get_engine", lambda: None)
    with pytest.raises(HTTPException) as exc_info:
        health.ready()
    assert exc_info.value.status_code == 503
    engine.dispose()


def test_scan_rejects_unpersisted_acceptance(tmp_path: Path) -> None:
    def unavailable_session() -> None:
        raise RuntimeError("database unavailable")

    manager = ScanManager(
        settings=Settings(require_database=True),
        base_work_dir=tmp_path,
        session_factory=unavailable_session,  # type: ignore[arg-type]
    )
    request = ScanRequest(ecosystem=Ecosystem.NPM, package_name="left-pad", version="1.3.0")
    with pytest.raises(RuntimeError, match="database unavailable"):
        asyncio.run(manager.create_scan(request))
    assert manager._scans == {}
    assert manager._active_tasks == {}


def test_public_write_rate_limit() -> None:
    app = create_app(Settings(public_write_requests_per_hour=2))
    client = TestClient(app)
    invalid_request = {"ecosystem": "npm", "package_name": "bad name", "version": "1.0.0"}
    assert client.post("/api/v1/scans", json=invalid_request).status_code == 422
    assert client.post("/api/v1/scans", json=invalid_request).status_code == 422
    blocked = client.post("/api/v1/scans", json=invalid_request)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0
