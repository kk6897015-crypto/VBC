"""Phase 3 static & passive analysis tests (secrets, SAST, dependency CVEs, passive normalization)."""

from pathlib import Path
from fastapi.testclient import TestClient
import httpx
import pytest

from app import db as db_module
from app.config import Settings, get_settings
from app.main import app
from app.queue import SQLiteJobQueue
from app.scanners.dependencies import collect_dependencies, scan_dependencies
from app.scanners.passive_findings import extract_passive_findings
from app.scanners.runner import analyze_repository
from app.scanners.sast import scan_sast
from app.scanners.secrets import scan_secrets
from app.worker import ScanWorker


def test_secrets_scanner_detects_and_masks_credentials_without_flagging_placeholders(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.py").write_text(
        'AWS_KEY = "AKIA1234567890ABCDEF"\n'
        'OPENAI = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"\n'
        'DB_URL = "postgresql://admin:supersecret99@db.example.com:5432/app"\n',
        encoding="utf-8",
    )
    (repo / ".env.example").write_text(
        'API_KEY="changeme_placeholder_value_1234"\n',
        encoding="utf-8",
    )

    findings = scan_secrets(repo)
    rule_ids = {f.rule_id for f in findings}
    assert "secret.aws-access-key-id" in rule_ids
    assert "secret.openai-api-key" in rule_ids
    assert "secret.database-uri-credentials" in rule_ids
    assert all(f.file != ".env.example" for f in findings)

    # Secrets must be masked in snippets
    snippets = "\n".join(f.code_snippet or "" for f in findings)
    assert "AKIA1234567890ABCDEF" not in snippets
    assert "supersecret99" not in snippets
    assert "****" in snippets


def test_sast_scanner_catches_python_ast_and_js_owasp_vulns(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import os, pickle, subprocess, requests, yaml\n"
        "DEBUG = True\n"
        "def bad(cursor, uid, cmd, raw_yaml, url):\n"
        "    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        "    eval(cmd)\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    pickle.loads(raw_yaml)\n"
        "    yaml.load(raw_yaml)\n"
        "    requests.get(url, verify=False)\n",
        encoding="utf-8",
    )
    (repo / "view.tsx").write_text(
        "export function Card({ html }: { html: string }) {\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "page.html").write_text("<div>{{ user_bio | safe }}</div>\n", encoding="utf-8")

    findings = scan_sast(repo)
    rules = {f.rule_id for f in findings}
    assert "sast.py.sql-injection" in rules
    assert "sast.py.code-eval-exec" in rules
    assert "sast.py.subprocess-shell-true" in rules
    assert "sast.py.insecure-deserialization" in rules
    assert "sast.py.yaml-unsafe-load" in rules
    assert "sast.py.tls-verify-disabled" in rules
    assert "sast.py.potential-ssrf" in rules
    assert "sast.py.debug-mode-enabled" in rules
    assert "sast.js.dangerously-set-inner-html" in rules
    assert "sast.template.jinja-safe-filter" in rules


def test_dependency_scanner_parses_manifests_and_queries_osv_api(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("django==3.2.0\nfastapi==0.115.6\n", encoding="utf-8")
    (repo / "package.json").write_text(
        '{"dependencies": {"lodash": "^4.17.20"}}', encoding="utf-8"
    )

    deps = collect_dependencies(repo)
    assert {(d.ecosystem, d.name, d.version) for d in deps} == {
        ("PyPI", "django", "3.2.0"),
        ("PyPI", "fastapi", "0.115.6"),
        ("npm", "lodash", "4.17.20"),
    }

    def osv_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            body = request.read().decode("utf-8")
            assert "django" in body and "lodash" in body
            # Match order of deps returned by collect_dependencies
            results = []
            for d in deps:
                if d.name == "django":
                    results.append({"vulns": [{"id": "PYSEC-2021-999"}]})
                else:
                    results.append({})
            return httpx.Response(200, json={"results": results})
        if request.url.path == "/v1/vulns/PYSEC-2021-999":
            return httpx.Response(
                200,
                json={
                    "id": "PYSEC-2021-999",
                    "summary": "SQL injection in Django QuerySet",
                    "database_specific": {"severity": "CRITICAL"},
                    "affected": [
                        {
                            "package": {"name": "django", "ecosystem": "PyPI"},
                            "ranges": [{"events": [{"introduced": "3.2.0"}, {"fixed": "3.2.4"}]}],
                        }
                    ],
                },
            )
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(osv_handler))
    findings = scan_dependencies(repo, http_client=client)
    assert len(findings) == 1
    assert findings[0].rule_id == "cve.PYSEC-2021-999"
    assert findings[0].severity == "critical"
    assert "3.2.4" in findings[0].fix_suggestion


def test_passive_findings_mapper_normalizes_web_config_issues():
    metadata = {
        "final_url": "https://app.example.com",
        "tls": {"https": True, "valid": True, "days_remaining": 10},
        "security_headers": {
            "Content-Security-Policy": {"present": False, "value": None},
            "Strict-Transport-Security": {"present": True, "value": "max-age=31536000"},
            "X-Frame-Options": {"present": False, "value": None},
            "X-Content-Type-Options": {"present": True, "value": "nosniff"},
            "Referrer-Policy": {"present": True, "value": "strict-origin"},
            "Permissions-Policy": {"present": True, "value": "geolocation=()"},
        },
        "cors": {"allow_origin": "*", "allow_credentials": "true"},
        "cookies": [{"name": "sid", "httponly": False, "secure": False, "samesite": None}],
        "path_probes": [
            {"path": "/.env", "status_code": 200, "potentially_exposed": True, "note": "Exposed .env"}
        ],
        "error_leaks": ["python_traceback"],
    }

    findings = extract_passive_findings(metadata)
    rules = {f.rule_id for f in findings}
    assert "passive.tls-expiring-soon" in rules
    assert "passive.missing-header.content-security-policy" in rules
    assert "passive.cors-wildcard" in rules
    assert "passive.cookie-weak-flags" in rules
    assert "passive.exposed-path.env" in rules
    assert "passive.error-leak.python_traceback" in rules


def test_end_to_end_phase3_worker_persists_findings_and_renders_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo_dir = tmp_path / "sample_repo"
    repo_dir.mkdir()
    (repo_dir / "vuln.py").write_text(
        'API_KEY = "AKIA1234567890ABCDEF"\n'
        'def run(c, x):\n'
        '    c.execute(f"SELECT * FROM t WHERE a={x}")\n',
        encoding="utf-8",
    )

    db_file = tmp_path / "phase3.db"
    test_settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        queue_backend="sqlite",
        worker_enabled=False,
    )
    session_factory = db_module.configure_db(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    monkeypatch.setattr("app.main.get_settings", lambda: test_settings)
    monkeypatch.setattr(
        "app.worker.ingest_github_repo",
        lambda url, sid, st: (
            repo_dir,
            {
                "repo_url": url,
                "commit_sha": "111122223333",
                "branch": "main",
                "file_count": 1,
                "truncated": False,
                "total_bytes": 100,
                "top_extensions": [{"extension": ".py", "count": 1}],
                "manifests": [],
                "isolation_mode": "local_no_hooks_no_exec",
            },
        ),
    )
    # Keep test offline by skipping external OSV HTTP call
    monkeypatch.setattr("app.scanners.runner.scan_dependencies", lambda _p: [])

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/scans",
                json={
                    "target_url": "https://github.com/octocat/Hello-World",
                    "ownership_confirmed": True,
                },
            )
            assert resp.status_code == 201
            scan_id = resp.json()["id"]

            worker = ScanWorker(
                queue=SQLiteJobQueue(),
                session_factory=session_factory,
                settings=test_settings,
            )
            assert worker.run_once() is True

            api_res = client.get(f"/api/scans/{scan_id}").json()
            assert api_res["status"] == "completed"
            rule_ids = {f["rule_id"] for f in api_res["findings"]}
            assert "secret.aws-access-key-id" in rule_ids
            assert "sast.py.sql-injection" in rule_ids

            html_res = client.get(f"/scans/{scan_id}")
            assert html_res.status_code == 200
            assert "Security &amp; Code-Quality Findings" in html_res.text
            assert "sast.py.sql-injection" in html_res.text
    finally:
        app.dependency_overrides.clear()
