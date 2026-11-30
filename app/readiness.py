"""Distribution readiness checks for Web Deployment, Google Play Store, and Apple App Store."""

import json
from pathlib import Path
import re
from typing import Any

from app.models import Finding, Scan
from app.scanners.base import iter_source_files

SENSITIVE_ANDROID_PERMISSIONS = (
    "READ_SMS",
    "SEND_SMS",
    "READ_CALL_LOG",
    "ACCESS_BACKGROUND_LOCATION",
    "REQUEST_INSTALL_PACKAGES",
    "MANAGE_EXTERNAL_STORAGE",
)


def _check(
    name: str,
    passed: bool,
    *,
    severity_on_fail: str = "blocker",
    pass_detail: str,
    fail_detail: str,
    fix: str = "",
) -> dict[str, Any]:
    return {
        "name": name,
        "passed": passed,
        "severity": "pass" if passed else severity_on_fail,
        "detail": pass_detail if passed else fail_detail,
        "fix": "" if passed else fix,
    }


def _summarize_target(
    label: str,
    checks: list[dict[str, Any]],
    *,
    packaged: bool = True,
    not_packaged_reason: str | None = None,
) -> dict[str, Any]:
    blockers = sum(1 for c in checks if not c["passed"] and c["severity"] == "blocker")
    warnings = sum(1 for c in checks if not c["passed"] and c["severity"] == "warning")
    raw_score = max(0, 100 - blockers * 25 - warnings * 10)

    if not packaged:
        status = "not_packaged"
        verdict = not_packaged_reason or f"Not currently packaged for {label}."
    elif blockers == 0 and warnings == 0:
        status = "ready"
        verdict = f"All checked requirements passed for {label}."
    elif blockers == 0 and raw_score >= 80:
        status = "ready"
        verdict = f"Ready with {warnings} minor recommendation(s) for {label}."
    else:
        status = "needs_fixes"
        verdict = f"{blockers} blocker(s) and {warnings} warning(s) must be resolved before {label} submission."

    return {
        "label": label,
        "status": status,
        "score": raw_score if packaged else min(raw_score, 40),
        "blockers": blockers,
        "warnings": warnings,
        "verdict": verdict,
        "checks": checks,
    }


def _evaluate_live_url_readiness(
    metadata: dict[str, Any],
    findings: list[Finding],
) -> dict[str, Any]:
    tls = metadata.get("tls") or {}
    html = metadata.get("html_audit") or {}
    store = metadata.get("store_signals") or {}
    manifest = store.get("web_manifest") or {}
    sec_headers = metadata.get("security_headers") or {}
    error_probe = metadata.get("error_probe") or {}
    broken_res = metadata.get("broken_resources") or []

    active_findings = [
        f for f in findings if not (f.ai_solution and f.ai_solution.verdict == "likely_false_positive")
    ]
    critical_count = sum(1 for f in active_findings if f.severity == "critical")
    secret_leaks = sum(1 for f in active_findings if f.category == "secrets")

    is_https = bool(tls.get("https")) and bool(tls.get("valid", True))
    root_ok = isinstance(metadata.get("status_code"), int) and metadata["status_code"] < 400
    not_error_page = not bool(html.get("matched_error_phrases"))
    headers_present = sum(1 for h in sec_headers.values() if h.get("present"))
    has_viewport = bool(html.get("has_viewport"))
    has_lang_and_title = bool(html.get("html_lang")) and bool(html.get("has_title"))
    no_broken_assets = len(broken_res) == 0
    clean_404 = not bool(error_probe.get("is_soft_404")) and (
        error_probe.get("status_code") is None or error_probe.get("status_code") < 500
    )
    fast_enough = (metadata.get("response_time_ms") or 0) <= 1500

    # 1. Web Deployment Readiness
    web_checks = [
        _check(
            "Live HTTP 200 & Healthy Content",
            root_ok and not_error_page,
            severity_on_fail="blocker",
            pass_detail=f"Root returned HTTP {metadata.get('status_code')} with valid content.",
            fail_detail=f"Root returned HTTP {metadata.get('status_code')} or error-page content.",
            fix="Ensure the production server starts cleanly and returns HTTP 200 on '/'.",
        ),
        _check(
            "HTTPS & Valid TLS Certificate",
            is_https,
            severity_on_fail="blocker",
            pass_detail="HTTPS enabled with a valid TLS certificate.",
            fail_detail="Site lacks HTTPS or has an invalid TLS certificate.",
            fix="Enable HTTPS with a valid TLS certificate (e.g. Let's Encrypt / platform TLS).",
        ),
        _check(
            "Zero Critical Vulnerabilities / Exposed Secrets",
            critical_count == 0 and secret_leaks == 0,
            severity_on_fail="blocker",
            pass_detail="No critical vulnerabilities or client-side secret leaks found.",
            fail_detail=f"{critical_count} critical finding(s) / {secret_leaks} exposed secret(s) detected.",
            fix="Resolve all critical findings and rotate any exposed credentials before public launch.",
        ),
        _check(
            "Broken Assets & Links",
            no_broken_assets,
            severity_on_fail="blocker",
            pass_detail="Sampled same-origin scripts, stylesheets, and links loaded cleanly.",
            fail_detail=f"{len(broken_res)} referenced script/stylesheet/link failed to load.",
            fix="Fix broken asset URLs and dead routes.",
        ),
        _check(
            "Security Headers Baseline",
            headers_present >= 4,
            severity_on_fail="warning",
            pass_detail=f"{headers_present}/6 recommended security headers present.",
            fail_detail=f"Only {headers_present}/6 security headers configured (missing CSP/HSTS/X-Frame-Options).",
            fix="Configure CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.",
        ),
        _check(
            "Accessibility & Mobile Viewport",
            has_viewport and has_lang_and_title,
            severity_on_fail="warning",
            pass_detail="Page defines <html lang>, <title>, and responsive viewport.",
            fail_detail="Missing <html lang>, <title>, or <meta name='viewport'>.",
            fix="Add lang='en', a descriptive <title>, and <meta name='viewport'>.",
        ),
        _check(
            "Error Handling (404 Semantics) & Latency",
            clean_404 and fast_enough,
            severity_on_fail="warning",
            pass_detail=f"Clean 404 handling and fast response ({metadata.get('response_time_ms')} ms).",
            fail_detail="Soft-404 catch-all, 5xx error on missing route, or slow response (>1500 ms).",
            fix="Return proper HTTP 404 on unknown routes and optimize server response below 1500 ms.",
        ),
    ]

    # 2. Google Play Store Readiness (PWA / Trusted Web Activity path for live web URLs)
    icon_sizes = set(manifest.get("icon_sizes") or [])
    has_pwa_icons = any("192" in s for s in icon_sizes) and any("512" in s for s in icon_sizes)
    has_manifest = bool(manifest.get("present")) and bool(manifest.get("has_name")) and bool(manifest.get("has_start_url"))
    has_assetlinks = bool(store.get("assetlinks_present"))
    has_privacy = bool(html.get("has_privacy_link"))

    play_checks = [
        _check(
            "HTTPS & Valid TLS (Required for TWA)",
            is_https,
            severity_on_fail="blocker",
            pass_detail="HTTPS with valid TLS verified.",
            fail_detail="Google Play Trusted Web Activity requires HTTPS with valid TLS.",
            fix="Serve the entire domain over HTTPS.",
        ),
        _check(
            "Web App Manifest (name, start_url, display)",
            has_manifest,
            severity_on_fail="blocker",
            pass_detail="Valid Web App Manifest detected.",
            fail_detail="Missing valid manifest.json / site.webmanifest with name and start_url.",
            fix="Add <link rel='manifest' href='/manifest.json'> with name, short_name, start_url, and display: standalone.",
        ),
        _check(
            "Play Store App Icons (192x192 & 512x512)",
            has_pwa_icons,
            severity_on_fail="blocker",
            pass_detail="192x192 and 512x512 icons declared in manifest.",
            fail_detail="Manifest is missing 192x192 and 512x512 PNG icons.",
            fix="Add 192x192 and 512x512 icon entries to your Web App Manifest.",
        ),
        _check(
            "Digital Asset Links (/.well-known/assetlinks.json)",
            has_assetlinks,
            severity_on_fail="blocker",
            pass_detail="/.well-known/assetlinks.json is published.",
            fail_detail="/.well-known/assetlinks.json not found (required so Play Store TWA opens without browser address bar).",
            fix="Publish /.well-known/assetlinks.json with your Android package_name and release SHA-256 fingerprint.",
        ),
        _check(
            "Privacy Policy Link",
            has_privacy,
            severity_on_fail="blocker",
            pass_detail="Privacy Policy link detected on the page.",
            fail_detail="No Privacy Policy link detected (mandatory for all Google Play Store listings).",
            fix="Host a public /privacy page and link to it from your app footer/menu and Play Console listing.",
        ),
        _check(
            "Zero Critical Issues & Mobile Viewport",
            critical_count == 0 and has_viewport,
            severity_on_fail="blocker",
            pass_detail="Mobile viewport present and zero critical security issues.",
            fail_detail="Missing responsive viewport or unresolved critical security issues.",
            fix="Ensure mobile responsiveness and resolve all critical security findings.",
        ),
    ]

    # 3. Apple App Store Readiness (Hosted web apps cannot be uploaded directly without native/hybrid wrapper)
    has_apple_meta = bool(html.get("has_apple_touch_icon")) or bool(html.get("has_apple_mobile_meta"))
    has_auth_form = any(f.get("has_password") for f in (html.get("forms") or []))

    app_store_checks = [
        _check(
            "Native / Hybrid iOS App Wrapper Required (Guideline 4.2)",
            False,
            severity_on_fail="blocker",
            pass_detail="Native iOS wrapper detected.",
            fail_detail="A live website alone cannot be uploaded to Apple App Store without a native/hybrid shell (Capacitor, React Native/Expo, Flutter, or Swift) providing native app functionality.",
            fix="Wrap the web app using Capacitor or Expo/React Native, configure Bundle ID + Info.plist, and submit the repo/IPA.",
        ),
        _check(
            "HTTPS & Valid TLS (App Transport Security)",
            is_https,
            severity_on_fail="blocker",
            pass_detail="HTTPS backend satisfies Apple ATS requirements.",
            fail_detail="Apple App Transport Security requires HTTPS endpoints.",
            fix="Serve all API and web endpoints over HTTPS (TLS 1.2+).",
        ),
        _check(
            "Privacy Policy Link (Guideline 5.1.1)",
            has_privacy,
            severity_on_fail="blocker",
            pass_detail="Privacy Policy link found.",
            fail_detail="No Privacy Policy link found (mandatory on Apple App Store).",
            fix="Publish a clear Privacy Policy URL and link it inside your app and App Store Connect.",
        ),
        _check(
            "Apple Touch Icon / Mobile Shell Readiness",
            has_apple_meta and has_viewport,
            severity_on_fail="warning",
            pass_detail="apple-touch-icon / mobile viewport present.",
            fail_detail="Missing apple-touch-icon or mobile viewport meta.",
            fix="Add <link rel='apple-touch-icon'> and responsive viewport meta.",
        ),
    ]
    if has_auth_form:
        app_store_checks.append(
            _check(
                "In-App Account Deletion (Guideline 5.1.1(v))",
                False,
                severity_on_fail="warning",
                pass_detail="Account deletion supported.",
                fail_detail="Password/login form detected: Apple requires in-app account deletion if users can create accounts.",
                fix="Provide an accessible 'Delete Account' option inside the authenticated settings screen.",
            )
        )

    return {
        "web": _summarize_target("Web Deployment", web_checks, packaged=True),
        "play_store": _summarize_target(
            "Google Play Store",
            play_checks,
            packaged=has_manifest and has_assetlinks,
            not_packaged_reason=(
                "Live URL needs Web App Manifest + /.well-known/assetlinks.json (TWA) or an Android/Capacitor/Expo build to upload to Google Play."
            ),
        ),
        "app_store": _summarize_target(
            "Apple App Store",
            app_store_checks,
            packaged=False,
            not_packaged_reason=(
                "Raw websites cannot be submitted directly to Apple App Store (Guideline 4.2); wrap in Capacitor/Expo/Swift first."
            ),
        ),
    }


def _evaluate_repo_readiness(
    repo_dir: Path | None,
    metadata: dict[str, Any],
    findings: list[Finding],
) -> dict[str, Any]:
    manifests = metadata.get("manifests") or []
    lower_manifests = [m.lower() for m in manifests]

    active_findings = [
        f for f in findings if not (f.ai_solution and f.ai_solution.verdict == "likely_false_positive")
    ]
    critical_count = sum(1 for f in active_findings if f.severity == "critical")
    secret_count = sum(1 for f in active_findings if f.category == "secrets")
    a11y_ux_count = sum(1 for f in active_findings if f.category in {"accessibility", "usability"})

    # Inspect repo files safely for mobile & web deployment artifacts
    has_dockerfile = any("dockerfile" in m for m in lower_manifests)
    has_pkg_json = any(m.endswith("package.json") for m in lower_manifests)
    has_py_manifest = any(m.endswith(("requirements.txt", "pyproject.toml")) for m in lower_manifests)
    has_env_committed = any(m == ".env" or m.endswith("/.env") for m in lower_manifests)

    pkg_has_build_or_start = False
    has_expo_or_cap = False
    expo_cfg: dict[str, Any] = {}
    android_files: list[tuple[str, str]] = []
    ios_files: list[tuple[str, str]] = []
    has_privacy_ref = False
    has_auth_code = False

    if repo_dir and repo_dir.exists():
        for rel_path, content in iter_source_files(repo_dir):
            lower = rel_path.lower()
            if lower.endswith("package.json"):
                try:
                    pj = json.loads(content)
                    scripts = pj.get("scripts") or {}
                    if "build" in scripts or "start" in scripts:
                        pkg_has_build_or_start = True
                    deps = {**(pj.get("dependencies") or {}), **(pj.get("devDependencies") or {})}
                    if any(k in deps for k in ("expo", "react-native", "@capacitor/core")):
                        has_expo_or_cap = True
                except json.JSONDecodeError:
                    pass
            elif lower.endswith("app.json"):
                try:
                    aj = json.loads(content)
                    if isinstance(aj, dict) and "expo" in aj:
                        expo_cfg = aj["expo"] if isinstance(aj["expo"], dict) else {}
                        has_expo_or_cap = True
                except json.JSONDecodeError:
                    pass
            elif lower.endswith(("eas.json", "capacitor.config.ts", "capacitor.config.json")):
                has_expo_or_cap = True

            if "androidmanifest.xml" in lower or lower.endswith(("build.gradle", "build.gradle.kts")):
                android_files.append((rel_path, content))
            if "info.plist" in lower or lower.endswith("podfile") or ".xcodeproj/" in lower:
                ios_files.append((rel_path, content))

            if "privacy" in lower or "privacy policy" in content.lower():
                has_privacy_ref = True
            if any(tok in lower for tok in ("auth", "login", "signup", "register")):
                has_auth_code = True

    # 1. Web Deployment Readiness (for repos)
    is_web_deployable = has_pkg_json or has_py_manifest or has_dockerfile or any(
        m.endswith(".html") for m in lower_manifests
    )
    web_checks = [
        _check(
            "Deployable Web Manifest / Entrypoint",
            is_web_deployable,
            severity_on_fail="blocker",
            pass_detail="Detected web project manifest or Dockerfile.",
            fail_detail="No package.json, requirements.txt, pyproject.toml, or Dockerfile detected.",
            fix="Add a dependency manifest and start command or Dockerfile.",
        ),
        _check(
            "Zero Critical Vulnerabilities",
            critical_count == 0,
            severity_on_fail="blocker",
            pass_detail="No critical SAST/secret/CVE vulnerabilities detected.",
            fail_detail=f"{critical_count} critical vulnerability finding(s) must be fixed before deploying.",
            fix="Apply the AI patch diffs for all critical findings.",
        ),
        _check(
            "No Committed Secrets or .env File",
            secret_count == 0 and not has_env_committed,
            severity_on_fail="blocker",
            pass_detail="No leaked secrets or raw .env file committed.",
            fail_detail="Hardcoded secrets or a committed .env file found in repo.",
            fix="Remove .env/secrets from git, add .env to .gitignore, and rotate exposed keys.",
        ),
        _check(
            "Production Build / Container Config",
            has_dockerfile or pkg_has_build_or_start or has_py_manifest,
            severity_on_fail="warning",
            pass_detail="Build/start script or Dockerfile present.",
            fail_detail="Missing production build/start script or Dockerfile.",
            fix="Define build/start scripts in package.json or add a production Dockerfile.",
        ),
        _check(
            "Accessibility & Error-Handling Baseline",
            a11y_ux_count == 0,
            severity_on_fail="warning",
            pass_detail="No template accessibility or empty error-handler gaps detected.",
            fail_detail=f"{a11y_ux_count} accessibility/UX issue(s) found in templates.",
            fix="Fix missing alt/lang/viewport attributes and swallowed catch blocks.",
        ),
    ]

    # 2. Google Play Store Readiness (for repos)
    has_android = len(android_files) > 0 or bool(expo_cfg.get("android")) or has_expo_or_cap
    if has_android:
        android_blob = "\n".join(c for _, c in android_files)
        has_app_id = bool(
            re.search(r"applicationId\s*[= ]\s*['\"](?!com\.example)[a-zA-Z0-9_.]+['\"]", android_blob)
            or (isinstance(expo_cfg.get("android"), dict) and expo_cfg["android"].get("package"))
        )
        sdk_match = re.search(r"targetSdk(?:Version)?\s*[= ]\s*(\d+)", android_blob)
        target_sdk_ok = (int(sdk_match.group(1)) >= 34) if sdk_match else bool(expo_cfg)
        has_version = bool(
            re.search(r"versionCode\s*[= ]\s*\d+", android_blob) or expo_cfg.get("version")
        )
        cleartext_or_debug = bool(
            re.search(r"android:(?:debuggable|usesCleartextTraffic)\s*=\s*['\"]true['\"]", android_blob)
        )
        sensitive_perms = [p for p in SENSITIVE_ANDROID_PERMISSIONS if p in android_blob]

        play_checks = [
            _check(
                "Valid Android Package / applicationId",
                has_app_id,
                severity_on_fail="blocker",
                pass_detail="Non-example Android applicationId / package configured.",
                fail_detail="Missing or placeholder (com.example.*) applicationId.",
                fix="Set a unique reverse-domain applicationId (e.g. com.yourcompany.app) in build.gradle or app.json.",
            ),
            _check(
                "Google Play Target SDK (>= API 34)",
                target_sdk_ok,
                severity_on_fail="blocker",
                pass_detail="Target Android SDK meets modern Play Store requirement.",
                fail_detail=f"targetSdk {sdk_match.group(1) if sdk_match else 'unknown'} is below API 34.",
                fix="Upgrade targetSdk / compileSdk to 34 or 35 in android/app/build.gradle.",
            ),
            _check(
                "Release Versioning (versionCode / version)",
                has_version,
                severity_on_fail="blocker",
                pass_detail="App version configured.",
                fail_detail="Missing versionCode or version string.",
                fix="Define versionCode and versionName in build.gradle or expo.version in app.json.",
            ),
            _check(
                "Debuggable / Cleartext Traffic Disabled",
                not cleartext_or_debug,
                severity_on_fail="blocker",
                pass_detail="No debuggable=true or usesCleartextTraffic=true flags detected.",
                fail_detail="Found android:debuggable='true' or usesCleartextTraffic='true' in AndroidManifest.xml.",
                fix="Remove debuggable/cleartext flags for release builds and enforce HTTPS.",
            ),
            _check(
                "Zero Critical Vulnerabilities & Hardcoded Keys",
                critical_count == 0 and secret_count == 0,
                severity_on_fail="blocker",
                pass_detail="No critical flaws or hardcoded secrets detected in app source.",
                fail_detail=f"{critical_count} critical flaw(s) / {secret_count} secret(s) detected.",
                fix="Remove embedded API keys (Google Play scans APKs/AABs for leaked keys) and fix critical bugs.",
            ),
            _check(
                "Restricted Permissions Review",
                len(sensitive_perms) == 0,
                severity_on_fail="warning",
                pass_detail="No high-risk Play Store policy permissions detected.",
                fail_detail=f"Sensitive permission(s) declared: {', '.join(sensitive_perms)}.",
                fix="Remove unused permissions or prepare a Google Play Permissions Declaration Form.",
            ),
            _check(
                "Privacy Policy Reference",
                has_privacy_ref,
                severity_on_fail="warning",
                pass_detail="Privacy policy reference found in project.",
                fail_detail="No privacy policy link/document found (required in Play Console).",
                fix="Add a hosted Privacy Policy URL before submitting to Google Play.",
            ),
        ]
        play_summary = _summarize_target("Google Play Store", play_checks, packaged=True)
    else:
        play_checks = [
            _check(
                "Android / Mobile Project Wrapper",
                False,
                severity_on_fail="blocker",
                pass_detail="Android project detected.",
                fail_detail="No AndroidManifest.xml, build.gradle, Expo (app.json), or Capacitor config found.",
                fix="Wrap with Capacitor, React Native/Expo, Flutter, or Android TWA (Bubblewrap) to generate a signed .aab for Google Play.",
            )
        ]
        play_summary = _summarize_target(
            "Google Play Store",
            play_checks,
            packaged=False,
            not_packaged_reason="Repository has no Android/Expo/Capacitor build target yet.",
        )

    # 3. Apple App Store Readiness (for repos)
    has_ios = len(ios_files) > 0 or bool(expo_cfg.get("ios")) or has_expo_or_cap
    if has_ios:
        ios_blob = "\n".join(c for _, c in ios_files)
        has_bundle_id = bool(
            ("CFBundleIdentifier" in ios_blob and "com.example" not in ios_blob)
            or "PRODUCT_BUNDLE_IDENTIFIER" in ios_blob
            or (isinstance(expo_cfg.get("ios"), dict) and expo_cfg["ios"].get("bundleIdentifier"))
        )
        has_ios_version = bool(
            "CFBundleShortVersionString" in ios_blob or expo_cfg.get("version")
        )
        ats_disabled = "NSAllowsArbitraryLoads" in ios_blob and "<true/>" in ios_blob
        has_usage_desc = "UsageDescription" in ios_blob or bool(
            isinstance(expo_cfg.get("ios"), dict) and expo_cfg["ios"].get("infoPlist")
        )

        app_store_checks = [
            _check(
                "Valid iOS Bundle Identifier",
                has_bundle_id,
                severity_on_fail="blocker",
                pass_detail="iOS Bundle Identifier configured.",
                fail_detail="Missing CFBundleIdentifier / ios.bundleIdentifier.",
                fix="Configure a unique reverse-DNS Bundle ID in Xcode or app.json (expo.ios.bundleIdentifier).",
            ),
            _check(
                "App Version & Build Number",
                has_ios_version,
                severity_on_fail="blocker",
                pass_detail="CFBundleShortVersionString / version configured.",
                fail_detail="Missing iOS version configuration.",
                fix="Set CFBundleShortVersionString and CFBundleVersion in Info.plist or app.json.",
            ),
            _check(
                "App Transport Security (ATS)",
                not ats_disabled,
                severity_on_fail="blocker",
                pass_detail="ATS is not globally bypassed.",
                fail_detail="NSAllowsArbitraryLoads=true weakens ATS and triggers Apple App Review scrutiny.",
                fix="Use HTTPS everywhere and remove NSAllowsArbitraryLoads=true.",
            ),
            _check(
                "Zero Critical Flaws & Embedded Secrets",
                critical_count == 0 and secret_count == 0,
                severity_on_fail="blocker",
                pass_detail="No critical flaws or embedded secrets found.",
                fail_detail=f"{critical_count} critical flaw(s) / {secret_count} secret(s) detected.",
                fix="Remove hardcoded keys from client code and resolve critical vulnerabilities.",
            ),
            _check(
                "Privacy Usage Descriptions (Info.plist)",
                has_usage_desc,
                severity_on_fail="warning",
                pass_detail="Privacy usage descriptions present.",
                fail_detail="No NS*UsageDescription keys found (Apple auto-rejects builds using camera/location/photos without them).",
                fix="Declare clear NS*UsageDescription strings in Info.plist for every protected iOS permission used.",
            ),
        ]
        if has_auth_code:
            app_store_checks.append(
                _check(
                    "In-App Account Deletion (Guideline 5.1.1(v))",
                    False,
                    severity_on_fail="warning",
                    pass_detail="Account deletion verified.",
                    fail_detail="Auth/signup code detected: Apple requires users to be able to delete their account in-app.",
                    fix="Ensure an in-app account deletion flow exists before App Review.",
                )
            )
        app_store_summary = _summarize_target("Apple App Store", app_store_checks, packaged=True)
    else:
        app_store_checks = [
            _check(
                "iOS / Hybrid Xcode Project",
                False,
                severity_on_fail="blocker",
                pass_detail="iOS project detected.",
                fail_detail="No ios/Info.plist, Xcode project, Expo (app.json), or Capacitor config found.",
                fix="Add an iOS native/hybrid target (Expo, Capacitor, Flutter, or Swift/Xcode) to submit an .ipa via App Store Connect.",
            )
        ]
        app_store_summary = _summarize_target(
            "Apple App Store",
            app_store_checks,
            packaged=False,
            not_packaged_reason="Repository has no iOS/Expo/Capacitor build target yet.",
        )

    return {
        "web": _summarize_target("Web Deployment", web_checks, packaged=is_web_deployable),
        "play_store": play_summary,
        "app_store": app_store_summary,
    }


def evaluate_distribution_readiness(scan: Scan) -> dict[str, Any]:
    """Evaluate Web, Google Play Store, and Apple App Store upload readiness for a scan."""
    ingestion = scan.ingestion_result
    metadata = (ingestion.metadata_json or {}) if ingestion else {}
    findings = list(scan.findings or [])

    if scan.target_type == "live_url":
        return _evaluate_live_url_readiness(metadata, findings)

    repo_dir = Path(ingestion.workspace_path) if (ingestion and ingestion.workspace_path) else None
    return _evaluate_repo_readiness(repo_dir, metadata, findings)
