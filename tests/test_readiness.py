"""Tests for Web, Google Play Store, and Apple App Store distribution readiness checks."""

from pathlib import Path
import httpx

from app.config import Settings
from app.exporter import render_markdown_report
from app.ingestion.live_url import ingest_live_url
from app.models import IngestionResult, Scan, ScanReport
from app.readiness import evaluate_distribution_readiness


def test_live_url_pwa_ready_for_web_and_play_store_twa_but_not_app_store():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path or "/"
        if path == "/":
            return httpx.Response(
                200,
                text=(
                    "<html lang='en'><head>"
                    "<title>My PWA App</title>"
                    "<meta name='viewport' content='width=device-width, initial-scale=1.0'>"
                    "<link rel='manifest' href='/manifest.json'>"
                    "</head><body><main><h1>App</h1>"
                    "<a href='/privacy'>Privacy Policy</a>"
                    "</main></body></html>"
                ),
                headers={
                    "Content-Type": "text/html",
                    "Content-Security-Policy": "default-src 'self'",
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                },
            )
        if path == "/manifest.json":
            return httpx.Response(
                200,
                json={
                    "name": "My PWA",
                    "short_name": "PWA",
                    "start_url": "/",
                    "display": "standalone",
                    "icons": [
                        {"src": "/192.png", "sizes": "192x192", "type": "image/png"},
                        {"src": "/512.png", "sizes": "512x512", "type": "image/png"},
                    ],
                },
            )
        if path == "/.well-known/assetlinks.json":
            return httpx.Response(
                200,
                json=[{"relation": ["delegate_permission/common.handle_all_urls"]}],
            )
        if path == "/privacy":
            return httpx.Response(200, text="<html><body>Privacy Policy</body></html>")
        return httpx.Response(404, text="Not found")

    settings = Settings(allow_private_targets=True)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    meta = ingest_live_url(
        "https://pwa.example.com",
        settings,
        http_client=client,
        tls_inspector=lambda _u, _t: {"https": True, "valid": True, "tls_version": "TLSv1.3", "days_remaining": 80},
    )

    scan = Scan(id="scan-pwa", target_url="https://pwa.example.com", target_type="live_url", status="completed")
    scan.ingestion_result = IngestionResult(scan_id="scan-pwa", target_type="live_url", metadata_json=meta)
    scan.findings = []

    readiness = evaluate_distribution_readiness(scan)
    assert readiness["web"]["status"] == "ready"
    assert readiness["play_store"]["status"] == "ready"
    assert readiness["play_store"]["blockers"] == 0
    assert readiness["app_store"]["status"] == "not_packaged"


def test_mobile_repo_checks_play_store_and_app_store_requirements(tmp_path: Path):
    repo = tmp_path / "mobile_repo"
    (repo / "android" / "app").mkdir(parents=True)
    (repo / "ios" / "MyApp").mkdir(parents=True)

    (repo / "package.json").write_text(
        '{"name": "myapp", "scripts": {"build": "tsc"}, "dependencies": {"expo": "^52.0.0"}}',
        encoding="utf-8",
    )
    (repo / "app.json").write_text(
        '{"expo": {"name": "MyApp", "version": "1.0.0", '
        '"android": {"package": "com.acme.myapp"}, '
        '"ios": {"bundleIdentifier": "com.acme.myapp"}}}',
        encoding="utf-8",
    )
    (repo / "android" / "app" / "build.gradle").write_text(
        'android {\n  defaultConfig {\n    applicationId "com.acme.myapp"\n    targetSdkVersion 33\n    versionCode 1\n  }\n}\n',
        encoding="utf-8",
    )
    (repo / "ios" / "MyApp" / "Info.plist").write_text(
        "<plist><dict><key>CFBundleIdentifier</key><string>com.acme.myapp</string>"
        "<key>CFBundleShortVersionString</key><string>1.0</string>"
        "<key>NSAllowsArbitraryLoads</key><true/></dict></plist>",
        encoding="utf-8",
    )

    scan = Scan(id="scan-mob", target_url="https://github.com/acme/myapp", target_type="github_repo", status="completed")
    scan.ingestion_result = IngestionResult(
        scan_id="scan-mob",
        target_type="github_repo",
        workspace_path=str(repo),
        metadata_json={"manifests": ["package.json", "app.json", "android/app/build.gradle"]},
    )
    scan.findings = []

    readiness = evaluate_distribution_readiness(scan)
    assert readiness["web"]["status"] == "ready"
    # targetSdk 33 < 34 should trigger a Play Store blocker
    assert readiness["play_store"]["status"] == "needs_fixes"
    assert readiness["play_store"]["blockers"] >= 1
    # NSAllowsArbitraryLoads=true should trigger an App Store blocker
    assert readiness["app_store"]["status"] == "needs_fixes"
    assert readiness["app_store"]["blockers"] >= 1

    scan.report = ScanReport(
        scan_id="scan-mob",
        score=85,
        grade="B",
        risk_level="Moderate Risk",
        deductions_json={"total_deducted": 15},
        owasp_breakdown_json=[],
        pillar_scores_json={"security": 85},
        readiness_json=readiness,
        ai_executive_summary="Summary",
    )
    md = render_markdown_report(scan)
    assert "## Distribution & Store Readiness" in md
    assert "Google Play Store" in md
    assert "Apple App Store" in md
