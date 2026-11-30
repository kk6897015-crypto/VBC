"""OpenAI-compatible AI review & unique solution generator with offline fallback."""

import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.ai.knowledge import (
    build_pattern_solution,
    detect_stack_hint,
    lookup_prior_pattern,
    read_code_context,
    record_solution_pattern,
)
from app.config import Settings
from app.models import Finding, FindingSolution, Scan
from app.scanners.base import NormalizedFinding, iter_source_files

logger = logging.getLogger(__name__)


def _is_llm_available(settings: Settings) -> bool:
    if not settings.llm_enabled:
        return False
    if settings.llm_api_key.strip():
        return True
    host = (urlparse(settings.llm_base_url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
            if text.startswith("json"):
                text = text[4:].strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def _call_openai_compatible_chat(
    messages: list[dict[str, str]],
    settings: Settings,
    http_client: httpx.Client | None = None,
) -> dict[str, Any] | None:
    """Invoke any OpenAI-compatible /chat/completions endpoint and parse JSON output."""
    base_url = settings.llm_base_url.rstrip("/")
    endpoint = f"{base_url}/chat/completions"

    headers = {"Content-Type": "application/json"}
    if settings.llm_api_key.strip():
        headers["Authorization"] = f"Bearer {settings.llm_api_key.strip()}"

    payload = {
        "model": settings.llm_model,
        "temperature": 0.2,
        "messages": messages,
    }

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=settings.llm_timeout_seconds)
    try:
        resp = client.post(endpoint, headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
        content = (
            ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        )
        return _extract_json_object(content)
    except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
        logger.warning("OpenAI-compatible LLM request failed, falling back to pattern engine: %s", exc)
        return None
    finally:
        if owns_client:
            client.close()


def generate_solutions_for_scan(
    db: Session,
    scan: Scan,
    settings: Settings,
    *,
    http_client: httpx.Client | None = None,
) -> int:
    """Generate AI or pattern-matched solutions for findings on a scan. Returns count generated."""
    ingestion = scan.ingestion_result
    workspace_path = ingestion.workspace_path if ingestion else None
    manifests = (ingestion.metadata_json or {}).get("manifests", []) if ingestion else []

    use_llm = _is_llm_available(settings)
    llm_budget = max(0, settings.llm_max_findings_per_scan)
    generated = 0

    for finding in scan.findings:
        stack_hint = detect_stack_hint(manifests, finding.file)
        prior_pattern = lookup_prior_pattern(db, finding.rule_id, stack_hint)
        code_context = (
            None
            if finding.category == "secrets"
            else read_code_context(workspace_path, finding.file, finding.line)
        )

        ai_payload: dict[str, Any] | None = None
        source = "vibecoder_pattern_engine"
        model_name: str | None = None

        if use_llm and llm_budget > 0:
            llm_budget -= 1
            prior_hint = (
                f"\nPreviously effective solution pattern ({prior_pattern.times_seen}x): {prior_pattern.solution_summary}"
                if prior_pattern
                else ""
            )
            prompt = (
                "You are a senior application security engineer helping developers fix vulnerabilities in "
                "AI-generated ('vibe-coded') apps using lessons from real-world public repositories.\n"
                "Return ONLY valid JSON with keys: verdict ('confirmed'|'needs_review'|'likely_false_positive'), "
                "plain_explanation (1-2 concise sentences in plain English), unique_solution (2-3 clear plain-text steps without markdown code blocks), "
                "and patch_diff (minimal unified diff or config snippet string, or null).\n\n"
                f"Target type: {scan.target_type}\n"
                f"Stack hint: {stack_hint}\n"
                f"Rule: {finding.rule_id} ({finding.severity}, {finding.owasp_category})\n"
                f"Location: {finding.file}:{finding.line or 1}\n"
                f"Description: {finding.description}\n"
                f"Snippet: {finding.code_snippet or 'N/A'}\n"
                f"Surrounding code:\n{code_context or 'Not available'}\n"
                f"{prior_hint}"
            )
            parsed = _call_openai_compatible_chat(
                [
                    {"role": "system", "content": "Output strict JSON only. Never echo secrets."},
                    {"role": "user", "content": prompt},
                ],
                settings,
                http_client=http_client,
            )
            if parsed and parsed.get("plain_explanation") and parsed.get("unique_solution"):
                verdict = str(parsed.get("verdict") or "confirmed")
                if verdict not in {"confirmed", "needs_review", "likely_false_positive"}:
                    verdict = "confirmed"

                raw_expl = parsed["plain_explanation"]
                plain_expl = (
                    " ".join(str(x).strip() for x in raw_expl if str(x).strip())
                    if isinstance(raw_expl, list)
                    else str(raw_expl).strip()
                )

                raw_sol = parsed["unique_solution"]
                unique_sol = (
                    "\n".join(str(x).strip() for x in raw_sol if str(x).strip())
                    if isinstance(raw_sol, list)
                    else str(raw_sol).strip()
                )

                raw_diff = parsed.get("patch_diff")
                patch_diff = (
                    "\n".join(str(x) for x in raw_diff)
                    if isinstance(raw_diff, list)
                    else (str(raw_diff) if raw_diff else None)
                )

                ai_payload = {
                    "verdict": verdict,
                    "plain_explanation": plain_expl,
                    "unique_solution": unique_sol,
                    "patch_diff": patch_diff,
                }
                source = "openai_compatible_llm"
                model_name = settings.llm_model

        if ai_payload is None:
            ai_payload = build_pattern_solution(
                finding, stack_hint=stack_hint, prior_pattern=prior_pattern
            )

        if finding.ai_solution is None:
            finding.ai_solution = FindingSolution(
                finding_id=finding.id,
                verdict=ai_payload["verdict"],
                source=source,
                model_name=model_name,
                plain_explanation=ai_payload["plain_explanation"],
                unique_solution=ai_payload["unique_solution"],
                patch_diff=ai_payload["patch_diff"],
            )
        else:
            finding.ai_solution.verdict = ai_payload["verdict"]
            finding.ai_solution.source = source
            finding.ai_solution.model_name = model_name
            finding.ai_solution.plain_explanation = ai_payload["plain_explanation"]
            finding.ai_solution.unique_solution = ai_payload["unique_solution"]
            finding.ai_solution.patch_diff = ai_payload["patch_diff"]

        clean_summary = ai_payload["unique_solution"].split(" (Seen ", 1)[0]
        record_solution_pattern(
            db,
            rule_id=finding.rule_id,
            stack_hint=stack_hint,
            solution_summary=clean_summary,
            patch_example=ai_payload["patch_diff"],
        )
        generated += 1

    db.flush()
    return generated


def review_repo_logic_issues(
    repo_dir: Path,
    settings: Settings,
    *,
    http_client: httpx.Client | None = None,
) -> list[NormalizedFinding]:
    """Optional LLM pass over route/auth/config files for logic bugs static tools miss."""
    if not _is_llm_available(settings):
        return []

    interesting_chunks: list[str] = []
    total_chars = 0
    keywords = ("route", "auth", "login", "admin", "api", "middleware", "server", "app", "main")

    for rel_path, content in iter_source_files(repo_dir):
        lower = rel_path.lower()
        if not any(kw in lower for kw in keywords):
            continue
        if lower.endswith((".json", ".lock", ".md")) or ".env" in lower:
            continue
        snippet = "\n".join(content.splitlines()[:80])[:2500]
        entry = f"### {rel_path}\n{snippet}\n"
        if total_chars + len(entry) > 9000:
            break
        interesting_chunks.append(entry)
        total_chars += len(entry)

    if not interesting_chunks:
        return []

    prompt = (
        "Review these key application files for logic-level security bugs static rules often miss "
        "(missing authorization checks on admin/mutation routes, broken auth logic, insecure defaults).\n"
        "Return ONLY JSON: {\"issues\": [{\"file\": \"...\", \"line\": 1, \"severity\": \"high|medium|low\", "
        "\"owasp_category\": \"A01:2021 Broken Access Control\", \"description\": \"...\", \"fix_suggestion\": \"...\"}]}.\n"
        "If none are clearly present, return {\"issues\": []}.\n\n"
        + "\n".join(interesting_chunks)
    )

    parsed = _call_openai_compatible_chat(
        [
            {"role": "system", "content": "Output strict JSON only."},
            {"role": "user", "content": prompt},
        ],
        settings,
        http_client=http_client,
    )
    if not parsed:
        return []

    results: list[NormalizedFinding] = []
    for item in (parsed.get("issues") or [])[:5]:
        if not isinstance(item, dict) or not item.get("description"):
            continue
        sev = str(item.get("severity") or "medium").lower()
        if sev not in {"critical", "high", "medium", "low"}:
            sev = "medium"
        results.append(
            NormalizedFinding(
                rule_id="ai.logic-review",
                tool=f"ai:{settings.llm_model}",
                severity=sev,
                category="sast",
                owasp_category=str(item.get("owasp_category") or "A01:2021 Broken Access Control"),
                file=str(item.get("file") or "repository"),
                line=int(item["line"]) if isinstance(item.get("line"), int) else None,
                description=str(item["description"]),
                fix_suggestion=str(item.get("fix_suggestion") or "Enforce explicit authentication and ownership authorization checks."),
            )
        )
    return results


def build_executive_summary(scan: Scan, score: int, grade: str, risk_level: str) -> str:
    """Create a concise report summary describing score, findings, and AI remediation coverage."""
    total = len(scan.findings)
    llm_count = sum(
        1
        for f in scan.findings
        if f.ai_solution and f.ai_solution.source == "openai_compatible_llm"
    )
    pattern_count = total - llm_count

    if total == 0:
        return (
            f"Score {score}/100 (Grade {grade}, {risk_level}). "
            "No static or passive security issues were detected in this target."
        )

    source_note = (
        f"{llm_count} solutions generated by {scan.findings[0].ai_solution.model_name}"
        if llm_count and scan.findings[0].ai_solution
        else f"{pattern_count} solutions matched from VibeAudit's VibeCoder Pattern Engine"
    )
    if llm_count and pattern_count:
        source_note = f"{llm_count} LLM solutions + {pattern_count} VibeCoder pattern solutions"

    return (
        f"Score {score}/100 (Grade {grade}, {risk_level}) across {total} findings. "
        f"Remediation guidance ready ({source_note})."
    )
