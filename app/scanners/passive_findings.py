"""Convert Phase 2 passive live-URL inspection metadata into normalized findings."""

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
    """Normalize Phase 2 passive web-config checks into Phase 3 Finding objects."""
    findings: list[NormalizedFinding] = []
    final_url = str(metadata.get("final_url") or metadata.get("requested_url") or "/")

    # 1. TLS / HTTPS posture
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

    # 2. Missing security headers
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

    # 3. CORS misconfiguration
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

    # 4. Cookie security flags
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

    # 5. Exposed sensitive/admin paths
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

    # 6. Verbose error leaks
    for leak in metadata.get("error_leaks") or []:
        findings.append(
            NormalizedFinding(
                rule_id=f"passive.error-leak.{leak}",
                tool="passive-web",
                severity="medium",
                category="web_config",
                owasp_category="A05:2021 Security Misconfiguration",
                file=final_url,
                line=None,
                description=f"Verbose stack trace or error signature ({leak}) exposed in HTTP response body.",
                fix_suggestion="Disable debug mode in production and return generic error pages to clients.",
            )
        )

    return findings
