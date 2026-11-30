"""HTML/DOM parser for Accessibility (a11y), Usability, Mixed Content, and Client Leaks."""

from html.parser import HTMLParser
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from app.scanners.base import redact_secret

CLIENT_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("client.aws-access-key", "critical", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("client.stripe-live-key", "critical", re.compile(r"\b([rs]k_live_[0-9a-zA-Z]{16,})\b")),
    ("client.anthropic-key", "critical", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b")),
    ("client.openai-key", "critical", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b")),
    ("client.github-token", "critical", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("client.google-api-key", "medium", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    (
        "client.supabase-service-role",
        "critical",
        re.compile(r"""(?i)service_role[^"'`\n]{0,30}["']([A-Za-z0-9._-]{30,})["']"""),
    ),
]

BROKEN_PAGE_PHRASES = (
    "application error",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway time-out",
    "this site can't be reached",
    "service suspended",
    "deployed app is currently unavailable",
)


def scan_client_text_for_leaks(text: str, source_label: str) -> list[dict[str, Any]]:
    """Scan HTML/JS text for accidentally exposed credentials or unsafe DOM sinks."""
    leaks: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for rule_id, severity, pattern in CLIENT_SECRET_PATTERNS:
        match = pattern.search(text)
        if match and rule_id not in seen_rules:
            seen_rules.add(rule_id)
            token = match.group(1) if match.groups() else match.group(0)
            leaks.append(
                {
                    "rule_id": rule_id,
                    "severity": severity,
                    "source": source_label,
                    "snippet": redact_secret(token),
                }
            )
    return leaks


class _DOMAuditor(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        parsed_base = urlparse(base_url)
        self.base_scheme = parsed_base.scheme.lower()
        self.base_netloc = parsed_base.netloc.lower()

        self.html_lang: str | None = None
        self.has_title = False
        self.title_text: list[str] = []
        self._in_title = False

        self.has_viewport = False
        self.has_main_landmark = False
        self.has_nav_or_header = False

        self.images_total = 0
        self.images_missing_alt = 0

        self.label_for_ids: set[str] = set()
        self._label_depth = 0
        self.inputs_total = 0
        self.inputs_missing_label = 0
        self._pending_input_checks: list[dict[str, Any]] = []

        self._button_stack: list[dict[str, Any]] = []
        self.empty_buttons = 0

        self._link_stack: list[dict[str, Any]] = []
        self.empty_links = 0

        self.headings: list[int] = []
        self.positive_tabindex_count = 0

        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None

        self.mixed_content_urls: list[str] = []
        self.same_origin_scripts: list[str] = []
        self.same_origin_stylesheets: list[str] = []
        self.same_origin_links: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._script_buf: list[str] = []

        self.visible_text_len = 0
        self._ignored_text_depth = 0

        self.manifest_url: str | None = None
        self.has_favicon = False
        self.has_apple_touch_icon = False
        self.has_meta_description = False
        self.has_apple_mobile_meta = False
        self.has_privacy_link = False
        self.has_terms_link = False

    def _attrs_dict(self, attrs: list[tuple[str, str | None]]) -> dict[str, str]:
        return {k.lower(): (v or "") for k, v in attrs}

    def _check_mixed_and_collect(self, raw_url: str, kind: str) -> None:
        if not raw_url or raw_url.startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
            return
        resolved = urljoin(self.base_url, raw_url.strip())
        parsed = urlparse(resolved)
        if self.base_scheme == "https" and parsed.scheme.lower() == "http" and kind in {"script", "stylesheet", "img", "iframe"}:
            if len(self.mixed_content_urls) < 10:
                self.mixed_content_urls.append(resolved)
        if parsed.netloc.lower() == self.base_netloc and parsed.scheme.lower() in {"http", "https"}:
            if kind == "script" and resolved not in self.same_origin_scripts and len(self.same_origin_scripts) < 6:
                self.same_origin_scripts.append(resolved)
            elif kind == "stylesheet" and resolved not in self.same_origin_stylesheets and len(self.same_origin_stylesheets) < 6:
                self.same_origin_stylesheets.append(resolved)
            elif kind == "link" and resolved not in self.same_origin_links and len(self.same_origin_links) < 6:
                self.same_origin_links.append(resolved)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr = self._attrs_dict(attrs)

        tab_raw = attr.get("tabindex", "").strip()
        if tab_raw.isdigit() and int(tab_raw) > 0:
            self.positive_tabindex_count += 1

        if t == "html":
            lang = attr.get("lang", "").strip()
            self.html_lang = lang or None
        elif t == "title":
            self._in_title = True
        elif t == "meta":
            meta_name = attr.get("name", "").lower()
            meta_content = attr.get("content", "").strip()
            if meta_name == "viewport" and meta_content:
                self.has_viewport = True
            elif meta_name == "description" and meta_content:
                self.has_meta_description = True
            elif meta_name in {"apple-mobile-web-app-capable", "mobile-web-app-capable"} and meta_content.lower() == "yes":
                self.has_apple_mobile_meta = True
        elif t == "main" or attr.get("role", "").lower() == "main":
            self.has_main_landmark = True
        elif t in {"nav", "header"}:
            self.has_nav_or_header = True
        elif t in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self.headings.append(int(t[1]))
        elif t == "img":
            self.images_total += 1
            if "alt" not in attr:
                self.images_missing_alt += 1
            self._check_mixed_and_collect(attr.get("src", ""), "img")
        elif t == "label":
            self._label_depth += 1
            for_id = attr.get("for", "").strip()
            if for_id:
                self.label_for_ids.add(for_id)
        elif t in {"input", "select", "textarea"}:
            input_type = attr.get("type", "text").lower() if t == "input" else t
            if input_type not in {"hidden", "submit", "button", "reset", "image"}:
                self.inputs_total += 1
                has_aria = bool(attr.get("aria-label", "").strip() or attr.get("aria-labelledby", "").strip())
                wrapped = self._label_depth > 0
                self._pending_input_checks.append(
                    {
                        "id": attr.get("id", "").strip(),
                        "has_aria": has_aria,
                        "wrapped": wrapped,
                    }
                )
            if self._current_form is not None and input_type == "password":
                self._current_form["has_password"] = True
        elif t == "button":
            has_aria = bool(attr.get("aria-label", "").strip() or attr.get("title", "").strip())
            self._button_stack.append({"has_aria": has_aria, "has_text": False})
        elif t == "a":
            href = attr.get("href", "")
            self._check_mixed_and_collect(href, "link")
            lower_href = href.lower()
            if "privacy" in lower_href:
                self.has_privacy_link = True
            if "terms" in lower_href or "tos" in lower_href:
                self.has_terms_link = True
            has_aria = bool(attr.get("aria-label", "").strip() or attr.get("title", "").strip())
            self._link_stack.append({"has_aria": has_aria, "has_text": False})
        elif t == "form":
            action = attr.get("action", "").strip()
            method = attr.get("method", "").strip().lower() or "get"
            self._current_form = {
                "action": action,
                "method": method,
                "has_action": bool(action),
                "has_password": False,
            }
            if action:
                self._check_mixed_and_collect(action, "form")
        elif t == "link":
            rel_tokens = set(attr.get("rel", "").lower().split())
            href = attr.get("href", "").strip()
            if "stylesheet" in rel_tokens:
                self._check_mixed_and_collect(href, "stylesheet")
            if "manifest" in rel_tokens and href:
                self.manifest_url = urljoin(self.base_url, href)
            if "icon" in rel_tokens or "shortcut" in rel_tokens:
                self.has_favicon = True
            if "apple-touch-icon" in rel_tokens:
                self.has_apple_touch_icon = True
        elif t == "iframe":
            self._check_mixed_and_collect(attr.get("src", ""), "iframe")
        elif t == "script":
            src = attr.get("src", "").strip()
            if src:
                self._check_mixed_and_collect(src, "script")
            else:
                self._in_script = True
                self._script_buf = []
            self._ignored_text_depth += 1
        elif t in {"style", "noscript"}:
            self._ignored_text_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
            self.has_title = bool("".join(self.title_text).strip())
        elif t == "label":
            self._label_depth = max(0, self._label_depth - 1)
        elif t == "button" and self._button_stack:
            btn = self._button_stack.pop()
            if not btn["has_aria"] and not btn["has_text"]:
                self.empty_buttons += 1
        elif t == "a" and self._link_stack:
            lnk = self._link_stack.pop()
            if not lnk["has_aria"] and not lnk["has_text"]:
                self.empty_links += 1
        elif t == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
        elif t == "script":
            if self._in_script:
                self._in_script = False
                if len(self.inline_scripts) < 20:
                    self.inline_scripts.append("".join(self._script_buf))
            self._ignored_text_depth = max(0, self._ignored_text_depth - 1)
        elif t in {"style", "noscript"}:
            self._ignored_text_depth = max(0, self._ignored_text_depth - 1)

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_text.append(data)
        if self._in_script:
            self._script_buf.append(data)
        stripped = data.strip()
        if stripped:
            lower_stripped = stripped.lower()
            if self._button_stack:
                self._button_stack[-1]["has_text"] = True
            if self._link_stack:
                self._link_stack[-1]["has_text"] = True
                if "privacy" in lower_stripped:
                    self.has_privacy_link = True
                if "terms" in lower_stripped:
                    self.has_terms_link = True
            if self._ignored_text_depth == 0:
                self.visible_text_len += len(stripped)

    def finalize(self) -> None:
        for item in self._pending_input_checks:
            if not item["wrapped"] and not item["has_aria"] and item["id"] not in self.label_for_ids:
                self.inputs_missing_label += 1


def audit_html_document(html_text: str, base_url: str) -> dict[str, Any]:
    """Audit HTML for accessibility, usability, mixed content, error pages, and client leaks."""
    auditor = _DOMAuditor(base_url)
    try:
        auditor.feed(html_text)
        auditor.close()
    except Exception:
        pass
    auditor.finalize()

    heading_skips = 0
    for prev, curr in zip(auditor.headings, auditor.headings[1:]):
        if curr - prev > 1:
            heading_skips += 1

    lower_html = html_text.lower()
    matched_error_phrases = [p for p in BROKEN_PAGE_PHRASES if p in lower_html]

    client_leaks = scan_client_text_for_leaks(html_text[:131072], base_url)
    seen_leaks = {(item["rule_id"], item["snippet"]) for item in client_leaks}
    for script_body in auditor.inline_scripts:
        for item in scan_client_text_for_leaks(script_body, f"{base_url} (inline script)"):
            key = (item["rule_id"], item["snippet"])
            if key not in seen_leaks:
                seen_leaks.add(key)
                client_leaks.append(item)

    unsafe_dom_sinks = any(
        sig in "\n".join(auditor.inline_scripts)
        for sig in (".innerHTML", "document.write(", "eval(")
    )

    return {
        "html_lang": auditor.html_lang,
        "has_title": auditor.has_title,
        "title": "".join(auditor.title_text).strip()[:120] or None,
        "has_viewport": auditor.has_viewport,
        "has_main_landmark": auditor.has_main_landmark,
        "has_nav_or_header": auditor.has_nav_or_header,
        "has_h1": 1 in auditor.headings,
        "heading_skips": heading_skips,
        "images_total": auditor.images_total,
        "images_missing_alt": auditor.images_missing_alt,
        "inputs_total": auditor.inputs_total,
        "inputs_missing_label": auditor.inputs_missing_label,
        "empty_buttons": auditor.empty_buttons,
        "empty_links": auditor.empty_links,
        "positive_tabindex_count": auditor.positive_tabindex_count,
        "forms": auditor.forms,
        "mixed_content_urls": auditor.mixed_content_urls,
        "unsafe_dom_sinks": unsafe_dom_sinks,
        "client_leaks": client_leaks,
        "visible_text_len": auditor.visible_text_len,
        "matched_error_phrases": matched_error_phrases,
        "same_origin_scripts": auditor.same_origin_scripts,
        "same_origin_stylesheets": auditor.same_origin_stylesheets,
        "same_origin_links": auditor.same_origin_links,
        "manifest_url": auditor.manifest_url,
        "has_favicon": auditor.has_favicon,
        "has_apple_touch_icon": auditor.has_apple_touch_icon,
        "has_meta_description": auditor.has_meta_description,
        "has_apple_mobile_meta": auditor.has_apple_mobile_meta,
        "has_privacy_link": auditor.has_privacy_link,
        "has_terms_link": auditor.has_terms_link,
        "has_service_worker_hint": "serviceWorker" in html_text,
    }
