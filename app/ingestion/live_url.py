"""Passive, read-only live URL ingestion (headers, cookies, CORS, TLS, common paths)."""

from datetime import datetime, timezone
from http.cookies import SimpleCookie
import ipaddress
import socket
import ssl
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from app.config import Settings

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

ERROR_LEAK_SIGNATURES = [
    ("python_traceback", "Traceback (most recent call last):"),
    ("sql_error", "SQLSTATE["),
    ("php_fatal", "Fatal error:"),
    ("node_unhandled", "UnhandledPromiseRejection"),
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
    context = ssl.create_default_context()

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


def _probe_common_paths(
    client: httpx.Client,
    origin: str,
) -> list[dict[str, Any]]:
    """Run strictly read-only GET probes on common passive-discovery paths."""
    probes: list[dict[str, Any]] = []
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
            elif path in {"/swagger.json", "/openapi.json"} and resp.status_code == 200 and "json" in content_type.lower():
                potentially_exposed = True
                note = "OpenAPI/Swagger schema is publicly exposed."
            elif path == "/admin" and resp.status_code == 200:
                potentially_exposed = True
                note = "Admin route returned HTTP 200."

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
            probes.append(
                {
                    "path": path,
                    "status_code": None,
                    "content_type": None,
                    "potentially_exposed": False,
                    "note": f"Request error: {exc.__class__.__name__}",
                }
            )
    return probes


def ingest_live_url(
    target_url: str,
    settings: Settings,
    *,
    http_client: httpx.Client | None = None,
    tls_inspector: Callable[[str, float], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Perform passive, non-destructive HTTP + TLS checks on a deployed URL."""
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
        root_resp = client.get(target_url)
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

        path_probes = _probe_common_paths(client, origin)
    finally:
        if owns_client:
            client.close()

    tls_fn = tls_inspector or inspect_tls_certificate
    tls_info = tls_fn(final_url, settings.http_timeout_seconds)

    return {
        "mode": "passive_read_only",
        "requested_url": target_url,
        "final_url": final_url,
        "status_code": root_resp.status_code,
        "redirect_count": len(root_resp.history),
        "server_header": headers_lower.get("server"),
        "powered_by_header": headers_lower.get("x-powered-by"),
        "security_headers": security_headers,
        "cookies": cookies,
        "cors": cors,
        "error_leaks": error_leaks,
        "tls": tls_info,
        "path_probes": path_probes,
    }
