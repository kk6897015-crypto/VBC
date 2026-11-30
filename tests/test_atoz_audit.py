"""Tests for A-to-Z checks: Accessibility, Usability, Error Handling, Performance, and Outage caps."""

from pathlib import Path
import httpx

from app.config import Settings
from app.ingestion.html_audit import audit_html_document
from app.ingestion.live_url import ingest_live_url
from app.scanners.passive_findings import extract_passive_findings
from app.scanners.quality_a11y import scan_quality_and_a11y
from app.scanners.runner import analyze_live_url_metadata
from app.scoring import compute_score_and_owasp_breakdown
from app.models import Finding


def test_html_audit_catches_a11y_ux_mixed_content_and_client_secrets():
    html = """
    <html>
      <head></head>
      <body>
        <h3>Skipped heading</h3>
        <img src="http://cdn.example.com/logo.png">
        <form>
          <input type="password" placeholder="Password">
          <button></button>
        </form>
        <a href="/missing-page"></a>
        <script>const k = "AKIA1234567890ABCDEF"; document.write("hi");</script>
      </body>
    </html>
    """
    audit = audit_html_document(html, "https://app.example.com")
    assert audit["html_lang"] is None
    assert audit["has_title"] is False
    assert audit["has_viewport"] is False
    assert audit["images_missing_alt"] == 1
    assert audit["inputs_missing_label"] == 1
    assert audit["empty_buttons"] == 1
    assert audit["empty_links"] == 1
    assert audit["has_main_landmark"] is False
    assert audit["has_h1"] is False
    assert audit["mixed_content_urls"] == ["http://cdn.example.com/logo.png"]
    assert audit["unsafe_dom_sinks"] is True
    assert len(audit["client_leaks"]) == 1
    assert "AKIA1234567890ABCDEF" not in audit["client_leaks"][0]["snippet"]


def test_live_url_soft_404_broken_assets_and_outage_score_cap():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path or "/"
        if path == "/":
            return httpx.Response(
                200,
                text=(
                    "<html><body>"
                    "<script src='/app.js'></script>"
                    "<img src='/hero.png'>"
                    "<input type='text'>"
                    "</body></html>"
                ),
                headers={"Content-Type": "text/html"},
            )
        if path == "/__vibeaudit_nonexistent_404_check__":
            return httpx.Response(200, text="<html>SPA fallback</html>", headers={"Content-Type": "text/html"})
        if path == "/admin":
            return httpx.Response(200, text="<html>SPA fallback</html>", headers={"Content-Type": "text/html"})
        if path == "/app.js":
            return httpx.Response(404, text="Missing script")
        return httpx.Response(404, text="Not found")

    settings = Settings(allow_private_targets=True)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    meta = ingest_live_url(
        "https://broken-vibe.example.com",
        settings,
        http_client=client,
        tls_inspector=lambda _u, _t: {"https": True, "valid": True, "tls_version": "TLSv1.3", "days_remaining": 60},
    )

    # SPA /admin catch-all should NOT be falsely flagged as exposed admin panel when soft-404 is active
    probes = {p["path"]: p for p in meta["path_probes"]}
    assert probes["/admin"]["potentially_exposed"] is False

    findings_dc = analyze_live_url_metadata(meta)
    rules = {f.rule_id for f in findings_dc}
    assert "usability.soft-404-catchall" in rules
    assert "usability.broken-script" in rules
    assert "a11y.missing-html-lang" in rules
    assert "a11y.missing-page-title" in rules
    assert "usability.missing-viewport-meta" in rules
    assert "a11y.img-missing-alt" in rules
    assert "a11y.form-input-missing-label" in rules

    orm_findings = [
        Finding(
            scan_id="x",
            rule_id=f.rule_id,
            tool=f.tool,
            severity=f.severity,
            category=f.category,
            owasp_category=f.owasp_category,
            file=f.file,
            line=f.line,
            description=f.description,
            fix_suggestion=f.fix_suggestion,
        )
        for f in findings_dc
    ]
    scored = compute_score_and_owasp_breakdown(orm_findings)
    assert scored.score < 50
    assert scored.pillar_scores["accessibility"] <= 75
    assert scored.pillar_scores["usability"] < 80


def test_outage_http_502_caps_overall_score_and_reliability_pillar():
    findings_dc = extract_passive_findings(
        {
            "final_url": "https://down.example.com",
            "status_code": 502,
            "tls": {"https": True, "valid": True, "days_remaining": 50},
            "security_headers": {},
            "html_audit": {"matched_error_phrases": ["502 bad gateway"]},
        }
    )
    orm_findings = [
        Finding(
            scan_id="d",
            rule_id=f.rule_id,
            tool=f.tool,
            severity=f.severity,
            category=f.category,
            owasp_category=f.owasp_category,
            file=f.file,
            line=f.line,
            description=f.description,
            fix_suggestion=f.fix_suggestion,
        )
        for f in findings_dc
    ]
    scored = compute_score_and_owasp_breakdown(orm_findings)
    assert scored.score <= 25
    assert scored.grade == "F"
    assert scored.pillar_scores["reliability"] <= 20


def test_repo_quality_and_a11y_scanner_catches_error_handling_and_template_gaps(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "api.py").write_text(
        "def risky():\n"
        "    try:\n"
        "        return 1 / 0\n"
        "    except:\n"
        "        pass\n",
        encoding="utf-8",
    )
    (repo / "client.ts").write_text(
        "async function load() { try { await fetch('/api'); } catch (e) {} }\n",
        encoding="utf-8",
    )
    (repo / "index.html").write_text(
        "<html><head><title>Hi</title></head><body><img src='/a.png'></body></html>\n",
        encoding="utf-8",
    )

    findings = scan_quality_and_a11y(repo)
    rules = {f.rule_id for f in findings}
    assert "reliability.py.swallowed-exception" in rules
    assert "reliability.js.empty-catch" in rules
    assert "a11y.missing-html-lang" in rules
    assert "a11y.img-missing-alt" in rules
    assert "usability.missing-viewport-meta" in rules
