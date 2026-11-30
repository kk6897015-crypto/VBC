"""Curated VibeCoder real-world pattern library and cross-scan solution memory."""

from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, SolutionPattern, utcnow

# Real-world patterns commonly seen across AI-generated ("vibe-coded") apps
VIBECODER_PATTERNS: dict[str, dict[str, str]] = {
    "sast.py.sql-injection": {
        "risk": (
            "AI assistants often generate quick f-strings inside cursor.execute() for prototype "
            "queries. Any user-controlled query param or form field can break out of the SQL literal "
            "and dump or modify the entire database."
        ),
        "solution": (
            "Bind user inputs as SQL parameters (e.g. cursor.execute('SELECT ... WHERE id = ?', (user_id,)) "
            "or SQLAlchemy bound parameters :uid) instead of string interpolation."
        ),
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,1 @@\n"
            "-cursor.execute(f\"SELECT ... WHERE id = {{user_id}}\")\n"
            "+cursor.execute(\"SELECT ... WHERE id = ?\", (user_id,))"
        ),
    },
    "sast.py.subprocess-shell-true": {
        "risk": (
            "Setting shell=True lets characters like ';', '&&', or '$()' execute arbitrary OS commands "
            "on the server whenever input reaches the command string."
        ),
        "solution": (
            "Pass the command and arguments as an explicit list with shell=False and validate inputs "
            "against an allowlist."
        ),
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,1 @@\n"
            "-subprocess.run(cmd, shell=True)\n"
            "+subprocess.run([\"tool\", arg], shell=False, check=True)"
        ),
    },
    "sast.py.code-eval-exec": {
        "risk": (
            "Calling eval() or exec() on request payloads or config strings is a classic vibe-coded "
            "shortcut that gives attackers instant Remote Code Execution (RCE)."
        ),
        "solution": (
            "Use json.loads() or ast.literal_eval() for parsing data structures, or an explicit "
            "dictionary mapping allowed operations."
        ),
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,2 @@\n"
            "-result = eval(user_expr)\n"
            "+import ast\n"
            "+result = ast.literal_eval(user_expr)"
        ),
    },
    "sast.py.insecure-deserialization": {
        "risk": (
            "pickle.loads() / marshal.loads() executes embedded __reduce__ instructions during "
            "deserialization, turning any tampered cookie, cache entry, or upload into RCE."
        ),
        "solution": (
            "Serialize state with JSON + HMAC signature verification (e.g. itsdangerous or JWT) "
            "instead of Python pickle."
        ),
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,2 @@\n"
            "-data = pickle.loads(raw_bytes)\n"
            "+import json\n"
            "+data = json.loads(raw_bytes.decode(\"utf-8\"))"
        ),
    },
    "sast.py.yaml-unsafe-load": {
        "risk": (
            "yaml.load() without SafeLoader allows YAML tags like !!python/object/apply to execute "
            "arbitrary functions when parsing uploaded or fetched YAML."
        ),
        "solution": "Switch yaml.load(...) to yaml.safe_load(...).",
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,1 @@\n"
            "-cfg = yaml.load(content)\n"
            "+cfg = yaml.safe_load(content)"
        ),
    },
    "sast.js.dangerously-set-inner-html": {
        "risk": (
            "AI UI generators frequently use dangerouslySetInnerHTML for markdown/HTML previews; "
            "unsanitized scripts inside that HTML run in every viewer's browser session (Stored/Reflected XSS)."
        ),
        "solution": (
            "Render plain text via JSX or sanitize HTML with DOMPurify.sanitize(html) before "
            "passing it to dangerouslySetInnerHTML."
        ),
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,2 @@\n"
            "-<div dangerouslySetInnerHTML={{{{ __html: html }}}} />\n"
            "+import DOMPurify from 'dompurify';\n"
            "+<div dangerouslySetInnerHTML={{{{ __html: DOMPurify.sanitize(html) }}}} />"
        ),
    },
    "passive.cors-wildcard": {
        "risk": (
            "Allowing Access-Control-Allow-Origin: * lets any malicious third-party website read API "
            "responses from a logged-in user's browser if credentials or sensitive endpoints are exposed."
        ),
        "solution": (
            "Replace '*' with an explicit allowlist of your deployed frontend origins (e.g. "
            "['https://app.yourdomain.com'])."
        ),
        "diff": (
            "--- a/app/cors_config\n"
            "+++ b/app/cors_config\n"
            "@@ -1,1 +1,1 @@\n"
            "-Access-Control-Allow-Origin: *\n"
            "+Access-Control-Allow-Origin: https://app.yourdomain.com"
        ),
    },
    "passive.exposed-path.env": {
        "risk": (
            "An exposed /.env file leaks production database passwords, JWT secrets, and third-party "
            "API keys directly to automated internet scanners within minutes of deployment."
        ),
        "solution": (
            "Block dotfile access (location ~ /\\. {{ deny all; }}) in your reverse proxy/CDN, move "
            "secrets into platform env vars, and rotate every key in that .env immediately."
        ),
        "diff": (
            "--- a/nginx.conf\n"
            "+++ b/nginx.conf\n"
            "@@ -1,0 +1,3 @@\n"
            "+location ~ /\\. {{\n"
            "+    deny all;\n"
            "+}}"
        ),
    },
    "a11y.missing-html-lang": {
        "risk": (
            "Screen readers rely on <html lang='...'> to choose the right pronunciation rules; "
            "omitting it fails WCAG 3.1.1 (Level A)."
        ),
        "solution": "Add lang='en' (or your primary page language) to the root <html> tag.",
        "diff": (
            "--- a/index.html\n"
            "+++ b/index.html\n"
            "@@ -1,1 +1,1 @@\n"
            "-<html>\n"
            "+<html lang=\"en\">"
        ),
    },
    "a11y.missing-page-title": {
        "risk": (
            "Without a descriptive <title>, assistive technology users, browser tabs, and search "
            "results cannot identify what page they are on (WCAG 2.4.2)."
        ),
        "solution": "Add a clear, unique <title> element inside <head>.",
        "diff": (
            "--- a/index.html\n"
            "+++ b/index.html\n"
            "@@ -1,0 +1,1 @@\n"
            "+<title>Your App Name — Page Title</title>"
        ),
    },
    "a11y.img-missing-alt": {
        "risk": (
            "Images without alt attributes leave blind or low-vision users hearing raw filenames "
            "or nothing at all (WCAG 1.1.1)."
        ),
        "solution": "Add concise descriptive alt text on informative images, or alt='' on decorative icons.",
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,1 @@\n"
            "-<img src=\"/hero.png\" />\n"
            "+<img src=\"/hero.png\" alt=\"Product dashboard preview\" />"
        ),
    },
    "a11y.form-input-missing-label": {
        "risk": (
            "Placeholders disappear when typing and are ignored by many screen readers; unlabeled "
            "inputs make forms unusable for keyboard and assistive-tech users (WCAG 3.3.2)."
        ),
        "solution": "Pair every input/select/textarea with a visible <label for='...'> or explicit aria-label.",
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,2 @@\n"
            "-<input id=\"email\" type=\"email\" placeholder=\"Email\" />\n"
            "+<label for=\"email\">Email address</label>\n"
            "+<input id=\"email\" type=\"email\" placeholder=\"you@example.com\" />"
        ),
    },
    "usability.missing-viewport-meta": {
        "risk": (
            "Without <meta name='viewport'>, mobile browsers render the desktop layout zoomed out, "
            "making buttons and forms tiny and frustrating to tap."
        ),
        "solution": "Add the standard responsive viewport meta tag inside <head>.",
        "diff": (
            "--- a/index.html\n"
            "+++ b/index.html\n"
            "@@ -1,0 +1,1 @@\n"
            "+<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />"
        ),
    },
    "usability.soft-404-catchall": {
        "risk": (
            "Returning HTTP 200 for unknown URLs hides broken links from uptime monitors, confuses "
            "users, and causes false-positive route findings."
        ),
        "solution": "Return HTTP status 404 with a friendly 'Page Not Found' screen for unknown routes.",
        "diff": (
            "--- a/server\n"
            "+++ b/server\n"
            "@@ -1,1 +1,1 @@\n"
            "-app.get('*', (req, res) => res.sendFile('index.html'));\n"
            "+app.use((req, res) => res.status(404).render('404'));"
        ),
    },
    "reliability.py.swallowed-exception": {
        "risk": (
            "Vibe-coded try/except: pass blocks hide real database or API crashes, leaving users "
            "staring at silent failures or stale screens."
        ),
        "solution": "Catch specific exceptions, log the failure with context, and return an explicit error response.",
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,2 +1,4 @@\n"
            "-except:\n"
            "-    pass\n"
            "+except Exception as exc:\n"
            "+    logger.exception(\"Operation failed: %s\", exc)\n"
            "+    raise HTTPException(status_code=500, detail=\"Request failed\")"
        ),
    },
    "reliability.js.empty-catch": {
        "risk": (
            "Empty catch (err) {} blocks swallow network and validation failures silently so users "
            "never know why an action failed."
        ),
        "solution": "Log the error and render an inline error state or toast notification for the user.",
        "diff": (
            "--- a/{file}\n"
            "+++ b/{file}\n"
            "@@ -1,1 +1,4 @@\n"
            "-catch (err) {}\n"
            "+catch (err) {\n"
            "+  console.error(err);\n"
            "+  setError(\"Something went wrong. Please try again.\");\n"
            "+}"
        ),
    },
    "passive.missing-header.content-security-policy": {
        "risk": (
            "Without Content-Security-Policy, any reflected/stored XSS or rogue third-party script "
            "can execute freely and exfiltrate user tokens."
        ),
        "solution": "Set a baseline Content-Security-Policy response header restricting script-src and object-src.",
        "diff": (
            "--- a/middleware/headers\n"
            "+++ b/middleware/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';"
        ),
    },
    "passive.missing-header.strict-transport-security": {
        "risk": (
            "Missing Strict-Transport-Security (HSTS) leaves first-visit HTTP connections vulnerable "
            "to SSL-stripping downgrade attacks on public Wi-Fi."
        ),
        "solution": "Return Strict-Transport-Security on all HTTPS responses.",
        "diff": (
            "--- a/middleware/headers\n"
            "+++ b/middleware/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+Strict-Transport-Security: max-age=31536000; includeSubDomains"
        ),
    },
    "passive.missing-header.x-frame-options": {
        "risk": (
            "Without X-Frame-Options (or CSP frame-ancestors), attackers can embed your app inside "
            "an invisible iframe to trick users into clicking actions (Clickjacking)."
        ),
        "solution": "Add X-Frame-Options: DENY (or SAMEORIGIN if framing is intentional).",
        "diff": (
            "--- a/middleware/headers\n"
            "+++ b/middleware/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+X-Frame-Options: DENY"
        ),
    },
    "passive.missing-header.x-content-type-options": {
        "risk": "Browsers may MIME-sniff uploaded or plain-text responses as executable HTML/JS.",
        "solution": "Send X-Content-Type-Options: nosniff on every response.",
        "diff": (
            "--- a/middleware/headers\n"
            "+++ b/middleware/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+X-Content-Type-Options: nosniff"
        ),
    },
    "passive.missing-header.referrer-policy": {
        "risk": "Full URLs (including query tokens or IDs) leak to third-party sites in the Referer header.",
        "solution": "Set Referrer-Policy: strict-origin-when-cross-origin.",
        "diff": (
            "--- a/middleware/headers\n"
            "+++ b/middleware/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+Referrer-Policy: strict-origin-when-cross-origin"
        ),
    },
    "passive.missing-header.permissions-policy": {
        "risk": "Embedded scripts/frames retain unrestricted access to sensitive browser APIs.",
        "solution": "Add a restrictive Permissions-Policy header disabling unused browser sensors.",
        "diff": (
            "--- a/middleware/headers\n"
            "+++ b/middleware/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+Permissions-Policy: camera=(), microphone=(), geolocation=()"
        ),
    },
    "reliability.probe-timeouts": {
        "risk": (
            "Requests to unknown or static paths timed out instead of failing fast, which degrades "
            "reliability and leaves users waiting on spinning tabs."
        ),
        "solution": "Configure server request timeouts and fast 404/fallback handlers so routes never hang.",
        "diff": (
            "--- a/server_config\n"
            "+++ b/server_config\n"
            "@@ -1,0 +1,2 @@\n"
            "+# Ensure non-existent routes fail fast with 404\n"
            "+app.set('requestTimeout', 5000);"
        ),
    },
    "perf.slow-response": {
        "risk": (
            "High latency (> 1.5s) makes the app feel sluggish, increases bounce rates, and triggers "
            "cold-start timeouts."
        ),
        "solution": "Enable CDN/cache headers for static assets, compress responses, and keep health/wake routes fast.",
        "diff": (
            "--- a/headers\n"
            "+++ b/headers\n"
            "@@ -1,0 +1,1 @@\n"
            "+Cache-Control: public, max-age=300, stale-while-revalidate=60"
        ),
    },
    "a11y.missing-landmarks-or-h1": {
        "risk": (
            "Screen-reader and keyboard users rely on <main> and a primary <h1> to jump straight to "
            "page content without tabbing through every header link."
        ),
        "solution": "Wrap primary content inside <main> and include one clear <h1> heading.",
        "diff": (
            "--- a/index.html\n"
            "+++ b/index.html\n"
            "@@ -1,1 +1,4 @@\n"
            "-<div class=\"content\">Welcome</div>\n"
            "+<main>\n"
            "+  <h1>Welcome</h1>\n"
            "+</main>"
        ),
    },
}


def detect_stack_hint(manifests: list[str] | None, file_path: str) -> str:
    """Infer a coarse stack label (fastapi/nextjs/python/node/web) for pattern reuse."""
    joined = " ".join(manifests or []).lower()
    lower_file = file_path.lower()
    if "package.json" in joined or lower_file.endswith((".ts", ".tsx", ".js", ".jsx")):
        return "node_js"
    if "requirements.txt" in joined or "pyproject.toml" in joined or lower_file.endswith(".py"):
        return "python"
    if lower_file.startswith(("http://", "https://", "/")):
        return "web_config"
    return "general"


def read_code_context(
    workspace_path: str | None,
    rel_file: str,
    line: int | None,
    radius: int = 6,
) -> str | None:
    """Safely read surrounding source lines around a finding without escaping workspace_path."""
    if not workspace_path or not rel_file or rel_file.startswith(("http://", "https://", "/")):
        return None

    try:
        base = Path(workspace_path).resolve()
        target = (base / rel_file).resolve()
        target.relative_to(base)  # Ensure target stays inside isolated repo workspace
        if not target.is_file():
            return None
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    except (OSError, ValueError):
        return None

    if not lines:
        return None

    center = max(1, line or 1)
    start = max(1, center - radius)
    end = min(len(lines), center + radius)
    numbered = [f"{idx:4d}: {lines[idx - 1]}" for idx in range(start, end + 1)]
    return "\n".join(numbered)


def lookup_prior_pattern(db: Session, rule_id: str, stack_hint: str) -> SolutionPattern | None:
    """Retrieve a previously observed solution pattern from the cross-scan database."""
    return db.execute(
        select(SolutionPattern)
        .where(SolutionPattern.rule_id == rule_id, SolutionPattern.stack_hint == stack_hint)
        .order_by(SolutionPattern.times_seen.desc())
        .limit(1)
    ).scalar_one_or_none()


def record_solution_pattern(
    db: Session,
    *,
    rule_id: str,
    stack_hint: str,
    solution_summary: str,
    patch_example: str | None,
) -> None:
    """Store or increment an anonymized reusable fix pattern across scans."""
    existing = lookup_prior_pattern(db, rule_id, stack_hint)
    if existing is not None:
        existing.times_seen += 1
        existing.updated_at = utcnow()
        if len(solution_summary) > len(existing.solution_summary):
            existing.solution_summary = solution_summary
        if patch_example and not existing.patch_example:
            existing.patch_example = patch_example
    else:
        db.add(
            SolutionPattern(
                rule_id=rule_id,
                stack_hint=stack_hint,
                solution_summary=solution_summary,
                patch_example=patch_example,
                times_seen=1,
            )
        )


def build_pattern_solution(
    finding: Finding,
    *,
    stack_hint: str,
    prior_pattern: SolutionPattern | None = None,
) -> dict[str, Any]:
    """Generate a tailored fallback solution from VibeCoder patterns + cross-scan history."""
    template = VIBECODER_PATTERNS.get(finding.rule_id)
    if template:
        risk = template["risk"]
        solution = template["solution"]
        diff = template["diff"].format(file=finding.file)
    elif finding.category == "secrets":
        risk = (
            "Hardcoded credentials in vibe-coded repos are frequently scraped by automated bots "
            "within seconds of pushing to GitHub, leading to unauthorized cloud spend or data theft."
        )
        solution = (
            f"1) Rotate the exposed credential in {finding.file} immediately. "
            "2) Replace the literal with an environment variable lookup (os.environ['...'] or process.env...). "
            "3) Add .env to .gitignore and keep only dummy placeholders in .env.example."
        )
        diff = (
            f"--- a/{finding.file}\n"
            f"+++ b/{finding.file}\n"
            f"@@ -{finding.line or 1},1 +{finding.line or 1},2 @@\n"
            "-# hardcoded credential removed\n"
            "+import os\n"
            "+SECRET_VALUE = os.environ[\"APP_SECRET\"]"
        )
    elif finding.category == "dependency_cve":
        risk = (
            f"A pinned dependency in {finding.file} has a publicly disclosed vulnerability "
            f"({finding.rule_id.removeprefix('cve.')}), which automated scanners actively exploit."
        )
        solution = finding.fix_suggestion
        diff = (
            f"--- a/{finding.file}\n"
            f"+++ b/{finding.file}\n"
            f"@@ -{finding.line or 1},1 +{finding.line or 1},1 @@\n"
            f"-{finding.code_snippet or 'vulnerable-package'}\n"
            f"+# {finding.fix_suggestion}"
        )
    else:
        risk = (
            f"{finding.description} This pattern is common in rapidly generated apps when security "
            "defaults or input validation are omitted."
        )
        solution = finding.fix_suggestion
        diff = None

    if prior_pattern is not None:
        solution = (
            f"{solution} (Seen {prior_pattern.times_seen + 1}x across {stack_hint} audits in VibeAudit's pattern memory.)"
        )

    return {
        "verdict": "confirmed",
        "plain_explanation": risk,
        "unique_solution": solution,
        "patch_diff": diff,
    }
