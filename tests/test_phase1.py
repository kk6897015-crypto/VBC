"""Phase 1 verification tests for VibeAudit."""

from pathlib import Path
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from app import db as db_module
from app.config import Settings, get_settings
from app.main import app
from app.models import Job, OwnershipConsentLog, Scan
from app.queue import SQLiteJobQueue
from app.worker import ScanWorker


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Configure an isolated SQLite DB per test with the background worker disabled."""
    db_file = tmp_path / "test_vibeaudit.db"
    test_settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        queue_backend="sqlite",
        worker_enabled=False,
    )
    session_factory = db_module.configure_db(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    monkeypatch.setattr("app.main.get_settings", lambda: test_settings)

    with TestClient(app) as client:
        yield client, session_factory

    app.dependency_overrides.clear()


def test_landing_page_and_healthcheck(isolated_env):
    client, _ = isolated_env

    home_resp = client.get("/")
    assert home_resp.status_code == 200
    assert "Required authorization gate" in home_resp.text
    assert 'name="ownership_confirmed"' in home_resp.text

    health_resp = client.get("/api/health")
    assert health_resp.status_code == 200
    assert health_resp.json() == {
        "status": "ok",
        "database": "ok",
        "queue_backend": "sqlite",
        "worker_alive": False,
    }


def test_ownership_consent_is_enforced_for_html_and_api(isolated_env):
    client, session_factory = isolated_env

    html_resp = client.post(
        "/scans",
        data={"target_url": "https://github.com/octocat/Hello-World"},
        follow_redirects=False,
    )
    assert html_resp.status_code == 422
    assert "own or have authorization" in html_resp.text

    api_resp = client.post(
        "/api/scans",
        json={
            "target_url": "https://example.com",
            "ownership_confirmed": False,
        },
    )
    assert api_resp.status_code == 422

    with session_factory() as db:
        assert db.execute(select(Scan)).scalars().all() == []
        assert db.execute(select(OwnershipConsentLog)).scalars().all() == []
        assert db.execute(select(Job)).scalars().all() == []


def test_github_repo_submission_logs_consent_and_worker_completes(
    isolated_env, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    client, session_factory = isolated_env

    def fake_ingest_github(repo_url: str, scan_id: str, settings: Settings):
        return tmp_path / scan_id / "repo", {
            "repo_url": repo_url,
            "commit_sha": "abc1234567890",
            "branch": "main",
            "file_count": 3,
            "truncated": False,
            "total_bytes": 1024,
            "top_extensions": [{"extension": ".py", "count": 3}],
            "manifests": ["requirements.txt"],
            "isolation_mode": "local_no_hooks_no_exec",
        }

    monkeypatch.setattr("app.worker.ingest_github_repo", fake_ingest_github)

    resp = client.post(
        "/scans",
        data={
            "target_url": "https://github.com/octocat/Hello-World.git",
            "ownership_confirmed": "true",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303
    location = resp.headers["location"]
    assert location.startswith("/scans/")
    scan_id = location.removeprefix("/scans/")

    with session_factory() as db:
        scan = db.get(Scan, scan_id)
        assert scan is not None
        assert scan.target_url == "https://github.com/octocat/Hello-World"
        assert scan.target_type == "github_repo"
        assert scan.status == "queued"

        consent = db.execute(
            select(OwnershipConsentLog).where(OwnershipConsentLog.scan_id == scan_id)
        ).scalar_one()
        assert consent.consent_confirmed is True
        assert consent.target_url == "https://github.com/octocat/Hello-World"

    worker = ScanWorker(queue=SQLiteJobQueue(), session_factory=session_factory)
    assert worker.run_once() is True

    detail_resp = client.get(f"/scans/{scan_id}")
    assert detail_resp.status_code == 200
    assert "completed" in detail_resp.text
    assert "Logged Ownership Consent" in detail_resp.text
    assert "Repository Ingestion (Shallow Clone)" in detail_resp.text


def test_live_url_api_submission_and_worker_execution(
    isolated_env, monkeypatch: pytest.MonkeyPatch
):
    client, session_factory = isolated_env

    def fake_ingest_live(target_url: str, settings: Settings):
        return {
            "mode": "passive_read_only",
            "requested_url": target_url,
            "final_url": target_url,
            "status_code": 200,
            "redirect_count": 0,
            "server_header": "uvicorn",
            "powered_by_header": None,
            "security_headers": {
                "Content-Security-Policy": {"present": False, "value": None},
                "Strict-Transport-Security": {"present": True, "value": "max-age=31536000"},
            },
            "cookies": [],
            "cors": {"allow_origin": None, "allow_credentials": None},
            "error_leaks": [],
            "tls": {"https": True, "valid": True, "tls_version": "TLSv1.3", "days_remaining": 85},
            "path_probes": [],
        }

    monkeypatch.setattr("app.worker.ingest_live_url", fake_ingest_live)

    resp = client.post(
        "/api/scans",
        json={
            "target_url": "https://myapp.example.com",
            "ownership_confirmed": True,
        },
    )
    assert resp.status_code == 201
    payload = resp.json()
    assert payload["target_type"] == "live_url"
    assert payload["status"] == "queued"
    assert payload["consent_log"]["consent_confirmed"] is True

    worker = ScanWorker(queue=SQLiteJobQueue(), session_factory=session_factory)
    assert worker.run_once() is True

    get_resp = client.get(f"/api/scans/{payload['id']}")
    assert get_resp.status_code == 200
    completed = get_resp.json()
    assert completed["status"] == "completed"
    assert completed["started_at"] is not None
    assert completed["completed_at"] is not None
    assert completed["ingestion_result"]["metadata_json"]["status_code"] == 200
