"""Final phase tests: weighted scoring, OWASP grouping, AI solutions, and report export."""

import json
from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import select

from app import db as db_module
from app.ai.reviewer import generate_solutions_for_scan, review_repo_logic_issues
from app.config import Settings, get_settings
from app.main import app
from app.models import Finding, FindingSolution, SolutionPattern
from app.queue import SQLiteJobQueue
from app.scoring import compute_score_and_owasp_breakdown
from app.services import finalize_scan_scoring_and_ai, get_scan_by_id
from app.worker import ScanWorker


def _make_finding(
    *,
    rule_id: str,
    severity: str,
    category: str = "sast",
    owasp: str = "A03:2021 Injection",
    cvss: float | None = None,
    verdict: str | None = None,
) -> Finding:
    f = Finding(
        scan_id="s1",
        rule_id=rule_id,
        tool="builtin-sast",
        severity=severity,
        category=category,
        owasp_category=owasp,
        cvss_score=cvss,
        file="app.py",
        line=10,
        description="Test issue",
        fix_suggestion="Fix it",
    )
    if verdict is not None:
        f.ai_solution = FindingSolution(
            finding_id="f1",
            verdict=verdict,
            source="openai_compatible_llm",
            model_name="llama-3.3-70b-versatile",
            plain_explanation="Explanation",
            unique_solution="Solution",
            patch_diff=None,
        )
    return f


def test_weighted_scoring_caps_cvss_scaling_and_false_positive_exclusion():
    findings = [
        _make_finding(rule_id="r1", severity="critical"),  # -25
        _make_finding(rule_id="r2", severity="critical"),  # -25
        _make_finding(rule_id="r3", severity="critical"),  # -25 (total 75 = critical cap)
        _make_finding(rule_id="r4", severity="critical"),  # capped at 75
        _make_finding(
            rule_id="cve.1",
            severity="critical",
            category="dependency_cve",
            owasp="A06:2021 Vulnerable Components",
            cvss=9.8,
        ),  # -15
        _make_finding(
            rule_id="fp.1",
            severity="high",
            verdict="likely_false_positive",
        ),  # 0 (excluded)
    ]

    summary = compute_score_and_owasp_breakdown(findings)
    assert summary.deductions["critical"] == 75
    assert summary.deductions["dependency_cve"] == 15
    assert summary.deductions["high"] == 0
    assert summary.score == 10
    assert summary.grade == "F"
    assert summary.pillar_scores["security"] == 0
    assert len(summary.owasp_breakdown) == 2


def test_openai_compatible_client_and_logic_review_with_mock_transport(tmp_path: Path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "routes.py").write_text(
        "@app.delete('/admin/users/{uid}')\n"
        "def delete_user(uid: str):\n"
        "    return {'deleted': uid}\n",
        encoding="utf-8",
    )

    def llm_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("authorization") == "Bearer free-test-key"
        body = json.loads(request.read().decode("utf-8"))
        user_msg = body["messages"][-1]["content"]

        if "logic-level security bugs" in user_msg:
            content = json.dumps(
                {
                    "issues": [
                        {
                            "file": "routes.py",
                            "line": 1,
                            "severity": "high",
                            "owasp_category": "A01:2021 Broken Access Control",
                            "description": "Admin delete endpoint lacks authentication/role check.",
                            "fix_suggestion": "Require an authenticated admin dependency on delete_user.",
                        }
                    ]
                }
            )
        else:
            content = json.dumps(
                {
                    "verdict": "confirmed",
                    "plain_explanation": "Unauthenticated admin deletion lets any user erase records.",
                    "unique_solution": "Add Depends(require_admin) to delete_user in routes.py.",
                    "patch_diff": "--- a/routes.py\n+++ b/routes.py\n-def delete_user(uid: str):\n+def delete_user(uid: str, _=Depends(require_admin)):",
                }
            )
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": content}}]},
        )

    settings = Settings(
        llm_enabled=True,
        llm_base_url="https://api.groq.com/openai/v1",
        llm_api_key="free-test-key",
        llm_model="llama-3.3-70b-versatile",
    )
    mock_client = httpx.Client(transport=httpx.MockTransport(llm_handler))

    logic_findings = review_repo_logic_issues(repo_dir, settings, http_client=mock_client)
    assert len(logic_findings) == 1
    assert logic_findings[0].rule_id == "ai.logic-review"

    db_file = tmp_path / "ai.db"
    test_settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        llm_enabled=True,
        llm_base_url="https://api.groq.com/openai/v1",
        llm_api_key="free-test-key",
        llm_model="llama-3.3-70b-versatile",
    )
    session_factory = db_module.configure_db(test_settings)

    from app.models import IngestionResult, Scan

    with session_factory() as db:
        scan = Scan(target_url="https://github.com/octocat/Hello-World", target_type="github_repo", status="running")
        db.add(scan)
        db.flush()
        db.add(
            IngestionResult(
                scan_id=scan.id,
                target_type="github_repo",
                workspace_path=str(repo_dir),
                metadata_json={"manifests": ["requirements.txt"]},
            )
        )
        db.add(
            Finding(
                scan_id=scan.id,
                rule_id="ai.logic-review",
                tool="ai:llama-3.3-70b-versatile",
                severity="high",
                category="sast",
                owasp_category="A01:2021 Broken Access Control",
                file="routes.py",
                line=1,
                description="Admin delete endpoint lacks auth check.",
                fix_suggestion="Require admin auth.",
            )
        )
        db.commit()
        loaded = get_scan_by_id(db, scan.id)
        assert loaded is not None

        count = generate_solutions_for_scan(db, loaded, test_settings, http_client=mock_client)
        db.commit()
        assert count == 1

        refreshed = get_scan_by_id(db, scan.id)
        sol = refreshed.findings[0].ai_solution
        assert sol is not None
        assert sol.source == "openai_compatible_llm"
        assert "Depends(require_admin)" in sol.unique_solution

        pattern = db.execute(select(SolutionPattern)).scalar_one()
        assert pattern.rule_id == "ai.logic-review"
        assert pattern.times_seen == 1


def test_end_to_end_scoring_ai_fallback_and_markdown_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text(
        "def run(cur, uid):\n"
        "    cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
        encoding="utf-8",
    )

    db_file = tmp_path / "final.db"
    test_settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        queue_backend="sqlite",
        worker_enabled=False,
        llm_api_key="",  # Force VibeCoder Pattern Engine offline fallback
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
                "commit_sha": "abcdef123456",
                "branch": "main",
                "file_count": 1,
                "truncated": False,
                "total_bytes": 80,
                "top_extensions": [{"extension": ".py", "count": 1}],
                "manifests": ["requirements.txt"],
                "isolation_mode": "local_no_hooks_no_exec",
            },
        ),
    )
    monkeypatch.setattr("app.scanners.runner.scan_dependencies", lambda _p: [])

    try:
        with TestClient(app) as client:
            create_resp = client.post(
                "/api/scans",
                json={
                    "target_url": "https://github.com/octocat/Hello-World",
                    "ownership_confirmed": True,
                },
            )
            assert create_resp.status_code == 201
            scan_id = create_resp.json()["id"]

            worker = ScanWorker(
                queue=SQLiteJobQueue(),
                session_factory=session_factory,
                settings=test_settings,
            )
            assert worker.run_once() is True

            api_data = client.get(f"/api/scans/{scan_id}").json()
            assert api_data["status"] == "completed"
            assert api_data["score"] == 75
            assert api_data["report"]["grade"] == "B"
            assert len(api_data["findings"]) == 1
            sol = api_data["findings"][0]["ai_solution"]
            assert sol["source"] == "vibecoder_pattern_engine"
            assert "cursor.execute" in sol["patch_diff"]

            # Verify detail HTML shows score, diff, and export button
            html_resp = client.get(f"/scans/{scan_id}")
            assert html_resp.status_code == 200
            assert "Grade B" in html_resp.text
            assert "Suggested Patch Diff" in html_resp.text
            assert "Export Markdown" in html_resp.text

            # Verify Markdown export download
            md_resp = client.get(f"/scans/{scan_id}/export.md")
            assert md_resp.status_code == 200
            assert "75/100" in md_resp.text
            assert "```diff" in md_resp.text

            # Verify on-demand AI solve endpoint increments SolutionPattern memory
            solve_resp = client.post(f"/api/scans/{scan_id}/ai-solve")
            assert solve_resp.status_code == 200
            assert "2x" in solve_resp.json()["findings"][0]["ai_solution"]["unique_solution"]
    finally:
        app.dependency_overrides.clear()
