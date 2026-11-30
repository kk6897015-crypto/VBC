"""Passive, read-only A-to-Z live URL ingestion (security, a11y, UX, reliability, perf)."""

from datetime import datetime, timezone
from http.cookies import SimpleCookie
import ipaddress
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import urlparse

import certifi
import httpx

from app.config import Settings
from app.ingestion.html_audit import audit_html_document, scan_client_text_for_leaks

SECURITY_HEADERS = [
    ("content-security-policy", "Content-Security-Policy"),
    ("strict-transport-security", "Strict-Transport-Security"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
]

PASSIVE_COMMON_PATHS = [
    "/.env",
    "/.git/config",
    "/.DS_Store",
    "/robots.txt",
    "/admin",
    "/swagger.json",
    "/openapi.json",
]

SOFT_404_PROBE_PATH = "/__vibeaudit_nonexistent_404_check__"

ERROR_LEAK_SIGNATURES = [
    ("python_traceback", "Traceback (most recent call last):"),
    ("sql_error", "SQLSTATE["),
    ("php_fatal", "Fatal error:"),
    ("node_unhandled", "UnhandledPromiseRejection"),
    ("django_debug", "You're seeing this error because you have <code>DEBUG = True</code>"),
    ("express_stack", "at Layer.handle [as handle_request]"),
]


def validate_public_target_host(target_url: str, allow_private: bool = False) -> None:
    """Resolve target hostname and block private/loopback/link-local IPs by default."""
    parsed = urlparse(target_url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Target URL is missing a valid hostname.")

    if allow_private:
        return

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise RuntimeError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    for info in addr_infos:
        raw_ip = info[4][0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(
                f"Blocked non-public IP address ({raw_ip}) for host '{hostname}'. "
                "Set ALLOW_PRIVATE_TARGETS=true only when intentionally scanning local/private targets."
            )


def inspect_tls_certificate(target_url: str, timeout: float = 5.0) -> dict[str, Any]:
    """Inspect TLS protocol, cipher, and certificate expiration for HTTPS targets."""
    parsed = urlparse(target_url)
    if parsed.scheme != "https":
        return {"https": False, "note": "Target uses unencrypted HTTP."}

    hostname = parsed.hostname
    if not hostname:
        return {"https": True, "error": "Missing hostname for TLS inspection."}

    port = parsed.port or 443
    context = ssl.create_default_context(cafile=certifi.where())

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                cipher = tls_sock.cipher()
                tls_version = tls_sock.version()
    except (OSError, ssl.SSLError) as exc:
        return {"https": True, "valid": False, "error": str(exc)}

    not_after_raw = cert.get("notAfter")
    days_remaining: int | None = None
    if not_after_raw:
        try:
            expires_at = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_remaining = (expires_at - datetime.now(timezone.utc)).days
        except ValueError:
            days_remaining = None

    subject = {k: v for rdn in cert.get("subject", ()) for k, v in rdn}
    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}

    return {
        "https": True,
        "valid": True,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "subject_cn": subject.get("commonName"),
        "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
    }


def _audit_cookies(raw_set_cookies: list[str]) -> list[dict[str, Any]]:
    """Parse cookie flag metadata without retaining sensitive cookie values."""
    results: list[dict[str, Any]] = []
    for header_val in raw_set_cookies:
        cookie = SimpleCookie()
        try:
            cookie.load(header_val)
        except Exception:
            continue
        for name, morsel in cookie.items():
            results.append(
                {
                    "name": name,
                    "secure": bool(morsel["secure"]),
                    "httponly": bool(morsel["httponly"]),
                    "samesite": morsel["samesite"] or None,
                }
            )
    return results


def _probe_error_handling(client: httpx.Client, origin: str) -> dict[str, Any]:
    """Passively check how the app handles a benign nonexistent route (404 vs 500 vs soft-404)."""
    probe_url = f"{origin}{SOFT_404_PROBE_PATH}"
    try:
        resp = client.get(probe_url, follow_redirects=False)
        ct = resp.headers.get("content-type", "").lower()
        body_sample = resp.text[:16384]
        leaks = [label for label, sig in ERROR_LEAK_SIGNATURES if sig in body_sample]
        is_soft_404 = resp.status_code == 200 and "text/html" in ct
        return {
            "status_code": resp.status_code,
            "is_soft_404": is_soft_404,
            "error_leaks": leaks,
            "body_length": len(resp.content),
        }
    except httpx.HTTPError as exc:
        return {
            "status_code": None,
            "is_soft_404": False,
            "error_leaks": [],
            "error": exc.__class__.__name__,
        }


def _probe_common_paths(
    client: httpx.Client,
    origin: str,
    soft_404_spa: bool,
) -> tuple[list[dict[str, Any]], int]:
    """Run strictly read-only GET probes on common passive-discovery paths."""
    probes: list[dict[str, Any]] = []
    probe_errors = 0
    for path in PASSIVE_COMMON_PATHS:
        probe_url = f"{origin}{path}"
        try:
            resp = client.get(probe_url, follow_redirects=False)
            content_type = resp.headers.get("content-type", "")
            is_html = "text/html" in content_type.lower()
            snippet = resp.text[:512] if resp.status_code == 200 else ""

            potentially_exposed = False
            note = f"HTTP {resp.status_code}"

            if path == "/.env" and resp.status_code == 200 and not is_html:
                potentially_exposed = True
                note = "Environment file appears publicly readable (contents not stored)."
            elif path == "/.git/config" and resp.status_code == 200 and "[core]" in snippet:
                potentially_exposed = True
                note = "Git config appears publicly exposed."
            elif path == "/.DS_Store" and resp.status_code == 200 and not is_html:
                potentially_exposed = True
                note = ".DS_Store metadata file appears publicly accessible."
            elif (
                path in {"/swagger.json", "/openapi.json"}
                and resp.status_code == 200
                and "json" in content_type.lower()
            ):
                potentially_exposed = True
                note = "OpenAPI/Swagger schema is publicly exposed."
            elif path == "/admin" and resp.status_code == 200 and not soft_404_spa:
                potentially_exposed = True
                note = "Admin route returned HTTP 200."
            elif resp.status_code == 200 and is_html and soft_404_spa:
                note = "HTTP 200 (SPA catch-all soft-404)"

            probes.append(
                {
                    "path": path,
                    "status_code": resp.status_code,
                    "content_type": content_type.split(";")[0].strip() or None,
                    "potentially_exposed": potentially_exposed,
                    "note": note,
                }
            )
        except httpx.HTTPError as exc:
            probe_errors += 1
            probes.append(
                {
                    "path": path,
                    "status_code": None,
                    "content_type": None,
                    "potentially_exposed": False,
                    "note": f"Request error: {exc.__class__.__name__}",
                }
            )
    return probes, probe_errors


def _check_same_origin_resources(
    client: httpx.Client,
    html_audit: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Passively check same-origin assets/links for 4xx/5xx breakage and JS secret leaks."""
    broken_resources: list[dict[str, Any]] = []
    js_leaks: list[dict[str, Any]] = []

    targets: list[tuple[str, str]] = []
    for url in html_audit.get("same_origin_scripts", [])[:3]:
        targets.append(("script", url))
    for url in html_audit.get("same_origin_stylesheets", [])[:3]:
        targets.append(("stylesheet", url))
    for url in html_audit.get("same_origin_links", [])[:4]:
        targets.append(("link", url))

    for kind, url in targets:
        try:
            resp = client.get(url, follow_redirects=True)
            if resp.status_code >= 400:
                broken_resources.append(
                    {"kind": kind, "url": url, "status_code": resp.status_code}
                )
            elif kind == "script" and resp.status_code == 200:
                js_leaks.extend(scan_client_text_for_leaks(resp.text[:200000], url))
        except httpx.HTTPError as exc:
            broken_resources.append(
                {"kind": kind, "url": url, "status_code": None, "error": exc.__class__.__name__}
            )

    return broken_resources, js_leaks


def _fetch_pwa_and_store_signals(
    client: httpx.Client,
    origin: str,
    html_audit: dict[str, Any],
) -> dict[str, Any]:
    """Passively inspect Web App Manifest and Play Store TWA assetlinks.json."""
    manifest_info: dict[str, Any] = {"present": False}
    manifest_url = html_audit.get("manifest_url") or f"{origin}/manifest.json"
    if urlparse(manifest_url).netloc.lower() == urlparse(origin).netloc.lower():
        try:
            m_resp = client.get(manifest_url, follow_redirects=True)
            if m_resp.status_code == 200 and "json" in m_resp.headers.get("content-type", "").lower():
                m_data = m_resp.json()
                if isinstance(m_data, dict):
                    icons = m_data.get("icons") if isinstance(m_data.get("icons"), list) else []
                    sizes = {str(i.get("sizes", "")) for i in icons if isinstance(i, dict)}
                    manifest_info = {
                        "present": True,
                        "url": manifest_url,
                        "has_name": bool(m_data.get("name") or m_data.get("short_name")),
                        "has_start_url": bool(m_data.get("start_url")),
                        "display": m_data.get("display"),
                        "icon_sizes": sorted(s for s in sizes if s),
                    }
        except (httpx.HTTPError, ValueError):
            pass

    assetlinks_present = False
    try:
        a_resp = client.get(f"{origin}/.well-known/assetlinks.json", follow_redirects=False)
        if a_resp.status_code == 200 and "json" in a_resp.headers.get("content-type", "").lower():
            parsed_al = a_resp.json()
            assetlinks_present = isinstance(parsed_al, list) and len(parsed_al) > 0
    except (httpx.HTTPError, ValueError):
        pass

    return {
        "web_manifest": manifest_info,
        "assetlinks_present": assetlinks_present,
    }


def ingest_live_url(
    target_url: str,
    settings: Settings,
    *,
    http_client: httpx.Client | None = None,
    tls_inspector: Callable[[str, float], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Perform passive, non-destructive A-to-Z HTTP + HTML/a11y/UX/TLS checks on a live URL."""
    validate_public_target_host(target_url, allow_private=settings.allow_private_targets)

    def _validate_request_host(request: httpx.Request) -> None:
        validate_public_target_host(
            str(request.url), allow_private=settings.allow_private_targets
        )

    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=settings.http_timeout_seconds,
        headers={"User-Agent": settings.user_agent},
        follow_redirects=True,
        max_redirects=5,
        event_hooks={"request": [_validate_request_host]},
    )

    try:
        started = time.perf_counter()
        root_resp = client.get(target_url)
        response_time_ms = round((time.perf_counter() - started) * 1000.0, 1)

        final_url = str(root_resp.url)
        validate_public_target_host(final_url, allow_private=settings.allow_private_targets)
        final_parsed = urlparse(final_url)
        origin = f"{final_parsed.scheme}://{final_parsed.netloc}"

        headers_lower = {k.lower(): v for k, v in root_resp.headers.items()}
        security_headers = {
            display_name: {
                "present": key in headers_lower,
                "value": headers_lower.get(key),
            }
            for key, display_name in SECURITY_HEADERS
        }

        raw_cookies = root_resp.headers.get_list("set-cookie")
        cookies = _audit_cookies(raw_cookies)

        cors = {
            "allow_origin": headers_lower.get("access-control-allow-origin"),
            "allow_credentials": headers_lower.get("access-control-allow-credentials"),
        }

        body_sample = root_resp.text[:65536]
        error_leaks = [
            label for label, sig in ERROR_LEAK_SIGNATURES if sig in body_sample
        ]

        content_type = headers_lower.get("content-type", "")
        is_html = "text/html" in content_type.lower() or "<html" in body_sample.lower()
        html_audit = audit_html_document(root_resp.text[:262144], final_url) if is_html else {}

        error_probe = _probe_error_handling(client, origin)
        soft_404_spa = bool(error_probe.get("is_soft_404"))
        path_probes, probe_errors = _probe_common_paths(client, origin, soft_404_spa=soft_404_spa)
        broken_resources, js_leaks = (
            _check_same_origin_resources(client, html_audit) if is_html else ([], [])
        )
        store_signals = _fetch_pwa_and_store_signals(client, origin, html_audit) if is_html else {}
    finally:
        if owns_client:
            client.close()

    tls_fn = tls_inspector or inspect_tls_certificate
    tls_info = tls_fn(final_url, settings.http_timeout_seconds)

    if html_audit and js_leaks:
        existing_leaks = html_audit.get("client_leaks") or []
        html_audit["client_leaks"] = existing_leaks + js_leaks

    return {
        "mode": "passive_read_only",
        "requested_url": target_url,
        "final_url": final_url,
        "status_code": root_resp.status_code,
        "redirect_count": len(root_resp.history),
        "response_time_ms": response_time_ms,
        "content_length": len(root_resp.content),
        "content_encoding": headers_lower.get("content-encoding"),
        "cache_control": headers_lower.get("cache-control"),
        "content_type": content_type.split(";")[0].strip() or None,
        "server_header": headers_lower.get("server"),
        "powered_by_header": headers_lower.get("x-powered-by"),
        "security_headers": security_headers,
        "cookies": cookies,
        "cors": cors,
        "error_leaks": error_leaks,
        "error_probe": error_probe,
        "probe_errors": probe_errors,
        "tls": tls_info,
        "path_probes": path_probes,
        "html_audit": html_audit,
        "broken_resources": broken_resources,
        "store_signals": store_signals,
    }
