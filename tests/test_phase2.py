"""Phase 2 ingestion tests (GitHub shallow-clone safety + passive live URL checks)."""

from pathlib import Path
import subprocess

import httpx
import pytest

from app.config import Settings
from app.ingestion.github import ingest_github_repo, inspect_cloned_repo
from app.ingestion.live_url import ingest_live_url, validate_public_target_host


def test_github_ingestion_rejects_non_canonical_urls(tmp_path: Path):
    settings = Settings(scan_workspaces_dir=str(tmp_path / "ws"))
    with pytest.raises(ValueError, match="non-canonical"):
        ingest_github_repo("https://evil.example.com/a/b", "scan-1", settings)

    with pytest.raises(ValueError, match="non-canonical"):
        ingest_github_repo("https://github.com/owner/--upload-pack=calc", "scan-2", settings)


def test_github_ingestion_uses_hardened_shallow_clone_and_inspects_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ws_dir = tmp_path / "workspaces"
    settings = Settings(scan_workspaces_dir=str(ws_dir))
    captured_calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(cmd, env=None, capture_output=True, text=True, timeout=60, check=True):
        if cmd[:2] == ["git", "clone"]:
            captured_calls.append((cmd, env or {}))
            target_dir = Path(cmd[-1])
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / "app.py").write_text("print('hello')\n", encoding="utf-8")
            (target_dir / "requirements.txt").write_text("fastapi==0.115.6\n", encoding="utf-8")
            (target_dir / ".env.example").write_text("SECRET=changeme\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "rev-parse" in cmd and "--abbrev-ref" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
        if "rev-parse" in cmd and "HEAD" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="deadbeef123456\n", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr("app.ingestion.github.subprocess.run", fake_run)

    repo_dir, meta = ingest_github_repo("https://github.com/octocat/Hello-World", "scan-99", settings)

    assert repo_dir == (ws_dir / "scan-99" / "repo").resolve()
    assert len(captured_calls) == 1
    clone_cmd, clone_env = captured_calls[0]
    assert "--depth" in clone_cmd and "1" in clone_cmd
    assert "core.symlinks=false" in clone_cmd
    assert "submodule.recurse=false" in clone_cmd
    assert "protocol.file.allow=never" in clone_cmd
    assert any(arg.startswith("core.hooksPath=") for arg in clone_cmd)
    assert clone_env.get("GIT_TERMINAL_PROMPT") == "0"

    assert meta["commit_sha"] == "deadbeef123456"
    assert meta["branch"] == "main"
    assert meta["file_count"] == 3
    assert ".env.example" in meta["manifests"]
    assert "requirements.txt" in meta["manifests"]
    assert meta["isolation_mode"] == "local_no_hooks_no_exec"


def test_inspect_cloned_repo_skips_git_dir_and_truncates_safely(tmp_path: Path):
    repo_dir = tmp_path / "repo"
    (repo_dir / ".git").mkdir(parents=True)
    (repo_dir / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (repo_dir / "a.py").write_text("x = 1", encoding="utf-8")
    (repo_dir / "b.js").write_text("const y = 2;", encoding="utf-8")
    (repo_dir / "package.json").write_text("{}", encoding="utf-8")

    meta = inspect_cloned_repo(repo_dir, max_files=2)
    assert meta["file_count"] == 2
    assert meta["truncated"] is True


def test_live_url_ssrf_blocks_private_and_loopback_ips():
    with pytest.raises(ValueError, match="Blocked non-public IP"):
        validate_public_target_host("http://127.0.0.1:8000", allow_private=False)

    with pytest.raises(ValueError, match="Blocked non-public IP"):
        validate_public_target_host("http://169.254.169.254/latest/meta-data/", allow_private=False)

    # Explicitly permitted when allow_private=True
    validate_public_target_host("http://127.0.0.1:8000", allow_private=True)


def test_live_url_passive_scan_audits_headers_cookies_cors_and_paths():
    seen_methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_methods.append(request.method)
        path = request.url.path or "/"
        if path == "/":
            return httpx.Response(
                200,
                text="<html><body>Welcome Traceback (most recent call last):</body></html>",
                headers=[
                    ("Content-Type", "text/html"),
                    ("Server", "nginx"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Access-Control-Allow-Origin", "*"),
                    ("Set-Cookie", "session_id=supersecret; HttpOnly; SameSite=Lax"),
                ],
            )
        if path == "/.env":
            return httpx.Response(200, text="API_KEY=secret", headers={"Content-Type": "text/plain"})
        if path == "/.git/config":
            return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0", headers={"Content-Type": "text/plain"})
        return httpx.Response(404, text="Not found", headers={"Content-Type": "text/plain"})

    settings = Settings(allow_private_targets=True)
    mock_client = httpx.Client(transport=httpx.MockTransport(handler))

    result = ingest_live_url(
        "https://app.example.com",
        settings,
        http_client=mock_client,
        tls_inspector=lambda _url, _t: {
            "https": True,
            "valid": True,
            "tls_version": "TLSv1.3",
            "days_remaining": 60,
        },
    )

    assert set(seen_methods) == {"GET"}
    assert result["mode"] == "passive_read_only"
    assert result["status_code"] == 200
    assert result["security_headers"]["Strict-Transport-Security"]["present"] is True
    assert result["security_headers"]["Content-Security-Policy"]["present"] is False
    assert result["cors"]["allow_origin"] == "*"
    assert result["error_leaks"] == ["python_traceback"]
    assert result["tls"]["tls_version"] == "TLSv1.3"

    # Cookie flags audited without retaining secret cookie value
    assert len(result["cookies"]) == 1
    assert result["cookies"][0] == {
        "name": "session_id",
        "secure": False,
        "httponly": True,
        "samesite": "Lax",
    }

    probes = {p["path"]: p for p in result["path_probes"]}
    assert probes["/.env"]["potentially_exposed"] is True
    assert probes["/.git/config"]["potentially_exposed"] is True
    assert probes["/admin"]["potentially_exposed"] is False
