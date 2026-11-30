"""Convert Phase 2 passive live-URL inspection metadata into A-to-Z normalized findings."""

from typing import Any

from app.scanners.base import NormalizedFinding

HEADER_SEVERITY = {
    "Content-Security-Policy": (
        "medium",
        "Add a Content-Security-Policy header restricting script-src and default-src to trusted origins.",
    ),
    "Strict-Transport-Security": (
        "medium",
        "Enable Strict-Transport-Security (e.g. max-age=31536000; includeSubDomains) on HTTPS responses.",
    ),
    "X-Frame-Options": (
        "medium",
        "Set X-Frame-Options: DENY (or frame-ancestors in CSP) to prevent clickjacking.",
    ),
    "X-Content-Type-Options": (
        "low",
        "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    ),
    "Referrer-Policy": (
        "low",
        "Set Referrer-Policy: strict-origin-when-cross-origin to reduce URL/token leakage.",
    ),
    "Permissions-Policy": (
        "low",
        "Define a Permissions-Policy header restricting unused browser APIs (camera, microphone, geolocation).",
    ),
}


def extract_passive_findings(metadata: dict[str, Any]) -> list[NormalizedFinding]:
    """Normalize passive security, accessibility, UX, reliability, and performance checks."""
    findings: list[NormalizedFinding] = []
    final_url = str(metadata.get("final_url") or metadata.get("requested_url") or "/")
    status_code = metadata.get("status_code")

    # 1. Availability / HTTP error status on root
    if isinstance(status_code, int) and status_code >= 400:
        findings.append(
            NormalizedFinding(
                rule_id="reliability.http-error-status",
                tool="passive-web",
                severity="critical",
                category="reliability",
                owasp_category="A05:2021 Security Misconfiguration",
                file=final_url,
                line=None,
                code_snippet=f"GET {final_url} -> HTTP {status_code}",
                description=f"Site root returned HTTP {status_code}; application appears broken, blocked, or offline.",
                fix_suggestion="Fix server routing/startup errors so the root route returns HTTP 200 and handles errors gracefully.",
            )
        )

    # 2. TLS / HTTPS posture
    tls = metadata.get("tls") or {}
    if not tls.get("https"):
        findings.append(
            NormalizedFinding(
                rule_id="passive.no-https",
                tool="passive-web",
                severity="high",
                category="web_config",
                owasp_category="A02:2021 Cryptographic Failures",
                file=final_url,
                line=None,
                description="Target is served over unencrypted HTTP without TLS.",
                fix_suggestion="Serve the application over HTTPS with automatic HTTP -> HTTPS redirects and HSTS.",
            )
        )
    elif not tls.get("valid", True):
        findings.append(
            NormalizedFinding(
                rule_id="passive.tls-invalid",
                tool="passive-web",
                severity="high",
                category="web_config",
                owasp_category="A02:2021 Cryptographic Failures",
                file=final_url,
                line=None,
                description=f"TLS certificate validation failed: {tls.get('error') or 'invalid certificate'}.",
                fix_suggestion="Install a valid, trusted TLS certificate matching the target hostname.",
            )
        )
    elif isinstance(tls.get("days_remaining"), int) and tls["days_remaining"] < 14:
        findings.append(
            NormalizedFinding(
                rule_id="passive.tls-expiring-soon",
                tool="passive-web",
                severity="medium",
                category="web_config",
                owasp_category="A02:2021 Cryptographic Failures",
                file=final_url,
                line=None,
                description=f"TLS certificate expires in {tls['days_remaining']} days.",
                fix_suggestion="Renew the TLS certificate and verify automated ACME/Let's Encrypt renewal.",
            )
        )

    # 3. Missing security headers
    security_headers = metadata.get("security_headers") or {}
    for header_name, (severity, fix) in HEADER_SEVERITY.items():
        if header_name == "Strict-Transport-Security" and not tls.get("https"):
            continue
        info = security_headers.get(header_name) or {}
        if not info.get("present"):
            findings.append(
                NormalizedFinding(
                    rule_id=f"passive.missing-header.{header_name.lower()}",
                    tool="passive-web",
                    severity=severity,
                    category="web_config",
                    owasp_category="A05:2021 Security Misconfiguration",
                    file=final_url,
                    line=None,
                    description=f"Missing recommended security header: {header_name}.",
                    fix_suggestion=fix,
                )
            )

    # 4. CORS misconfiguration
    cors = metadata.get("cors") or {}
    allow_origin = cors.get("allow_origin")
    allow_creds = str(cors.get("allow_credentials") or "").lower() == "true"
    if allow_origin == "*":
        findings.append(
            NormalizedFinding(
                rule_id="passive.cors-wildcard",
                tool="passive-web",
                severity="high" if allow_creds else "medium",
                category="web_config",
                owasp_category="A05:2021 Security Misconfiguration",
                file=final_url,
                line=None,
                code_snippet=f"Access-Control-Allow-Origin: {allow_origin}",
                description="Wildcard CORS policy (Access-Control-Allow-Origin: *) allows any origin to read responses.",
                fix_suggestion="Restrict Access-Control-Allow-Origin to explicit trusted frontend origins.",
            )
        )

    # 5. Cookie security flags
    for cookie in metadata.get("cookies") or []:
        name = str(cookie.get("name", "cookie"))
        missing_flags: list[str] = []
        if not cookie.get("httponly"):
            missing_flags.append("HttpOnly")
        if tls.get("https") and not cookie.get("secure"):
            missing_flags.append("Secure")
        if not cookie.get("samesite"):
            missing_flags.append("SameSite")

        if missing_flags:
            findings.append(
                NormalizedFinding(
                    rule_id="passive.cookie-weak-flags",
                    tool="passive-web",
                    severity="medium",
                    category="web_config",
                    owasp_category="A07:2021 Identification and Authentication Failures",
                    file=final_url,
                    line=None,
                    code_snippet=f"Cookie '{name}' missing: {', '.join(missing_flags)}",
                    description=f"Cookie '{name}' is missing protective flag(s): {', '.join(missing_flags)}.",
                    fix_suggestion="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on session/auth cookies.",
                )
            )

    # 6. Exposed sensitive/admin paths
    for probe in metadata.get("path_probes") or []:
        if not probe.get("potentially_exposed"):
            continue
        path = str(probe.get("path", "/"))
        if path in {"/.env", "/.git/config"}:
            sev = "critical"
            owasp = "A05:2021 Security Misconfiguration"
        elif path == "/admin":
            sev = "medium"
            owasp = "A01:2021 Broken Access Control"
        else:
            sev = "low"
            owasp = "A05:2021 Security Misconfiguration"

        findings.append(
            NormalizedFinding(
                rule_id=f"passive.exposed-path.{path.strip('/').replace('/', '_').replace('.', '') or 'root'}",
                tool="passive-web",
                severity=sev,
                category="web_config",
                owasp_category=owasp,
                file=path,
                line=None,
                code_snippet=f"GET {path} -> HTTP {probe.get('status_code')}",
                description=str(probe.get("note") or f"Sensitive path {path} returned HTTP {probe.get('status_code')}."),
                fix_suggestion=f"Block public web access to {path} at your web server / reverse proxy and rotate any exposed secrets.",
            )
        )

    # 7. Verbose error leaks & error-handling probe (404 vs 500 vs soft-404)
    for leak in metadata.get("error_leaks") or []:
        findings.append(
            NormalizedFinding(
                rule_id=f"passive.error-leak.{leak}",
                tool="passive-web",
                severity="medium",
                category="reliability",
                owasp_category="A05:2021 Security Misconfiguration",
                file=final_url,
                line=None,
                description=f"Verbose stack trace or error signature ({leak}) exposed in HTTP response body.",
                fix_suggestion="Disable debug mode in production and return generic error pages to clients.",
            )
        )

    error_probe = metadata.get("error_probe") or {}
    probe_status = error_probe.get("status_code")
    if isinstance(probe_status, int) and probe_status >= 500:
        findings.append(
            NormalizedFinding(
                rule_id="reliability.unhandled-5xx-on-missing-route",
                tool="passive-web",
                severity="high",
                category="reliability",
                owasp_category="A05:2021 Security Misconfiguration",
                file="/__vibeaudit_nonexistent_404_check__",
                line=None,
                code_snippet=f"GET missing route -> HTTP {probe_status}",
                description=f"Requesting a missing route triggered HTTP {probe_status} instead of a clean 404 error page.",
                fix_suggestion="Add a global 404/exception handler so unknown routes return a user-friendly HTTP 404 page instead of crashing.",
            )
        )
    elif error_probe.get("is_soft_404"):
        findings.append(
            NormalizedFinding(
                rule_id="usability.soft-404-catchall",
                tool="passive-web",
                severity="medium",
                category="usability",
                owasp_category="A05:2021 Security Misconfiguration",
                file="/__vibeaudit_nonexistent_404_check__",
                line=None,
                code_snippet="GET missing route -> HTTP 200 text/html",
                description="Missing routes return HTTP 200 instead of 404 (soft-404 catch-all), confusing users, monitoring, and search engines.",
                fix_suggestion="Render a clear 404 Not Found page and return HTTP status 404 for unknown routes.",
            )
        )

    for leak in error_probe.get("error_leaks") or []:
        findings.append(
            NormalizedFinding(
                rule_id=f"reliability.missing-route-stack-leak.{leak}",
                tool="passive-web",
                severity="high",
                category="reliability",
                owasp_category="A05:2021 Security Misconfiguration",
                file="/__vibeaudit_nonexistent_404_check__",
                line=None,
                description=f"Missing route leaked stack trace/debug output ({leak}).",
                fix_suggestion="Replace raw error responses with a clean custom 404/500 page.",
            )
        )

    if (metadata.get("probe_errors") or 0) > 0:
        findings.append(
            NormalizedFinding(
                rule_id="reliability.probe-timeouts",
                tool="passive-web",
                severity="medium",
                category="reliability",
                owasp_category="A05:2021 Security Misconfiguration",
                file=final_url,
                line=None,
                code_snippet=f"{metadata['probe_errors']} passive route probe(s) timed out or failed",
                description="Server timed out or dropped connections during standard passive GET requests.",
                fix_suggestion="Ensure the web server handles unknown paths quickly with timeouts and health checks (avoid hanging routes).",
            )
        )

    # 8. HTML / Accessibility (a11y) / Usability / Client-side Security
    html_audit = metadata.get("html_audit") or {}
    if html_audit:
        if html_audit.get("matched_error_phrases"):
            phrases = ", ".join(html_audit["matched_error_phrases"])
            findings.append(
                NormalizedFinding(
                    rule_id="reliability.broken-error-page-content",
                    tool="passive-web",
                    severity="critical",
                    category="reliability",
                    owasp_category="A05:2021 Security Misconfiguration",
                    file=final_url,
                    line=None,
                    code_snippet=f"Detected: {phrases}",
                    description=f"Page body displays error/unavailable messaging ({phrases}).",
                    fix_suggestion="Verify deployment health, server logs, and upstream dependencies so the live app renders normally.",
                )
            )

        if not html_audit.get("html_lang"):
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.missing-html-lang",
                    tool="passive-a11y",
                    severity="medium",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    description="Missing lang attribute on <html> element; screen readers cannot select the correct voice/pronunciation.",
                    fix_suggestion='Add lang="en" (or your page language) to the root <html> element.',
                )
            )

        if not html_audit.get("has_title"):
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.missing-page-title",
                    tool="passive-a11y",
                    severity="medium",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    description="Missing or empty <title> tag; browser tabs, bookmarks, and screen readers lack page context.",
                    fix_suggestion="Add a descriptive <title> inside <head>.",
                )
            )

        if not html_audit.get("has_viewport"):
            findings.append(
                NormalizedFinding(
                    rule_id="usability.missing-viewport-meta",
                    tool="passive-ux",
                    severity="medium",
                    category="usability",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    description="Missing <meta name='viewport'> tag; mobile layout and pinch-zoom ergonomics degrade.",
                    fix_suggestion='Add <meta name="viewport" content="width=device-width, initial-scale=1.0"> inside <head>.',
                )
            )

        if (html_audit.get("images_missing_alt") or 0) > 0:
            cnt = html_audit["images_missing_alt"]
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.img-missing-alt",
                    tool="passive-a11y",
                    severity="medium",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    code_snippet=f"{cnt} <img> element(s) missing alt attribute",
                    description=f"{cnt} image(s) lack an alt attribute, blocking screen-reader users.",
                    fix_suggestion='Provide descriptive alt="..." text for informative images or alt="" for decorative images.',
                )
            )

        if (html_audit.get("inputs_missing_label") or 0) > 0:
            cnt = html_audit["inputs_missing_label"]
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.form-input-missing-label",
                    tool="passive-a11y",
                    severity="medium",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    code_snippet=f"{cnt} form control(s) missing <label> or aria-label",
                    description=f"{cnt} input/select/textarea field(s) have no associated <label> or ARIA label.",
                    fix_suggestion='Associate every form field with <label for="id"> or aria-label="..." (placeholders alone are insufficient).',
                )
            )

        if (html_audit.get("empty_buttons") or 0) > 0 or (html_audit.get("empty_links") or 0) > 0:
            eb = html_audit.get("empty_buttons") or 0
            el = html_audit.get("empty_links") or 0
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.empty-interactive-controls",
                    tool="passive-a11y",
                    severity="medium",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    code_snippet=f"empty_buttons={eb}, empty_links={el}",
                    description="Icon-only buttons or links lack visible text or aria-label, making controls unreadable to assistive tech.",
                    fix_suggestion="Add visible text or an explicit aria-label to every <button> and <a> control.",
                )
            )

        if not html_audit.get("has_main_landmark") or not html_audit.get("has_h1"):
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.missing-landmarks-or-h1",
                    tool="passive-a11y",
                    severity="low",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    description="Page is missing a semantic <main> landmark and/or primary <h1> heading for keyboard/screen-reader navigation.",
                    fix_suggestion="Wrap primary page content in <main> and include one clear <h1> heading.",
                )
            )

        if (html_audit.get("heading_skips") or 0) > 0:
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.heading-level-skip",
                    tool="passive-a11y",
                    severity="low",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    description="Heading hierarchy skips levels (e.g. <h1> followed directly by <h3>).",
                    fix_suggestion="Use sequential heading levels (h1 -> h2 -> h3) for document structure.",
                )
            )

        if (html_audit.get("positive_tabindex_count") or 0) > 0:
            findings.append(
                NormalizedFinding(
                    rule_id="a11y.positive-tabindex",
                    tool="passive-a11y",
                    severity="low",
                    category="accessibility",
                    owasp_category="Accessibility & UX",
                    file=final_url,
                    line=None,
                    description="Positive tabindex (> 0) disrupts natural keyboard focus order.",
                    fix_suggestion="Use DOM order and tabindex='0' / '-1' instead of positive tabindex values.",
                )
            )

        for url in html_audit.get("mixed_content_urls") or []:
            findings.append(
                NormalizedFinding(
                    rule_id="passive.mixed-content",
                    tool="passive-web",
                    severity="high",
                    category="web_config",
                    owasp_category="A02:2021 Cryptographic Failures",
                    file=final_url,
                    line=None,
                    code_snippet=url,
                    description="HTTPS page references insecure http:// resource (mixed content).",
                    fix_suggestion="Update all script, stylesheet, image, and form URLs to https://.",
                )
            )

        if html_audit.get("unsafe_dom_sinks"):
            findings.append(
                NormalizedFinding(
                    rule_id="sast.client.unsafe-dom-sink",
                    tool="passive-web",
                    severity="medium",
                    category="sast",
                    owasp_category="A03:2021 Injection",
                    file=final_url,
                    line=None,
                    description="Inline script uses .innerHTML, document.write(), or eval(), increasing DOM XSS risk.",
                    fix_suggestion="Replace innerHTML/eval with textContent or sanitized rendering.",
                )
            )

        for form in html_audit.get("forms") or []:
            if form.get("has_password") and not tls.get("https"):
                findings.append(
                    NormalizedFinding(
                        rule_id="passive.insecure-password-form",
                        tool="passive-web",
                        severity="critical",
                        category="web_config",
                        owasp_category="A02:2021 Cryptographic Failures",
                        file=final_url,
                        line=None,
                        description="Password form is served over unencrypted HTTP.",
                        fix_suggestion="Serve all login/signup forms strictly over HTTPS.",
                    )
                )
            if not form.get("has_action"):
                findings.append(
                    NormalizedFinding(
                        rule_id="usability.form-missing-action",
                        tool="passive-ux",
                        severity="low",
                        category="usability",
                        owasp_category="Accessibility & UX",
                        file=final_url,
                        line=None,
                        description="Form is missing an explicit action attribute (non-JS fallback submission may fail).",
                        fix_suggestion="Provide an explicit action URL or clear client-side validation + error feedback.",
                    )
                )

        for leak in html_audit.get("client_leaks") or []:
            findings.append(
                NormalizedFinding(
                    rule_id=str(leak["rule_id"]),
                    tool="passive-web",
                    severity=str(leak["severity"]),
                    category="secrets",
                    owasp_category="A02:2021 Cryptographic Failures",
                    file=str(leak["source"]),
                    line=None,
                    code_snippet=str(leak["snippet"]),
                    description="Potential API key or secret token exposed in public HTML/client JavaScript bundle.",
                    fix_suggestion="Remove server/private keys from frontend code immediately, rotate the key, and proxy calls through a backend.",
                )
            )

    # 9. Broken same-origin assets or navigation links
    for res in metadata.get("broken_resources") or []:
        findings.append(
            NormalizedFinding(
                rule_id=f"usability.broken-{res.get('kind', 'resource')}",
                tool="passive-ux",
                severity="high" if res.get("kind") in {"script", "stylesheet"} else "medium",
                category="usability",
                owasp_category="Accessibility & UX",
                file=str(res.get("url") or final_url),
                line=None,
                code_snippet=f"HTTP {res.get('status_code') or res.get('error')}",
                description=f"Referenced {res.get('kind', 'resource')} failed to load ({res.get('status_code') or res.get('error')}).",
                fix_suggestion="Fix broken asset/route paths or remove dead links before shipping.",
            )
        )

    # 10. Performance & Caching checks
    rt = metadata.get("response_time_ms")
    if isinstance(rt, (int, float)):
        if rt > 4000:
            findings.append(
                NormalizedFinding(
                    rule_id="perf.slow-response-critical",
                    tool="passive-perf",
                    severity="high",
                    category="performance",
                    owasp_category="Performance & Reliability",
                    file=final_url,
                    line=None,
                    code_snippet=f"Response time: {rt} ms",
                    description=f"Slow server response ({rt} ms > 4000 ms), causing poor user experience and timeouts.",
                    fix_suggestion="Eliminate cold-start/blocking work, cache expensive queries, and optimize server response time below 1000 ms.",
                )
            )
        elif rt > 1500:
            findings.append(
                NormalizedFinding(
                    rule_id="perf.slow-response",
                    tool="passive-perf",
                    severity="medium",
                    category="performance",
                    owasp_category="Performance & Reliability",
                    file=final_url,
                    line=None,
                    code_snippet=f"Response time: {rt} ms",
                    description=f"Elevated server response latency ({rt} ms > 1500 ms).",
                    fix_suggestion="Profile slow database/API calls and enable edge/CDN caching.",
                )
            )

    if (metadata.get("content_length") or 0) > 2048 and not metadata.get("content_encoding"):
        findings.append(
            NormalizedFinding(
                rule_id="perf.missing-compression",
                tool="passive-perf",
                severity="low",
                category="performance",
                owasp_category="Performance & Reliability",
                file=final_url,
                line=None,
                description="Response is served without gzip or Brotli compression (Content-Encoding missing).",
                fix_suggestion="Enable gzip/Brotli compression in your web server or CDN.",
            )
        )

    return findings
