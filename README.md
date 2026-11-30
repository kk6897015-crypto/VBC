# VibeAudit (Complete: Phases 1–6)

Security and code-quality auditor for AI-generated ("vibe-coded") apps. Submit a GitHub repository URL or a live deployed URL you own, confirm ownership/authorization, run static/passive checks, score the project out of 100, and get unique AI-powered remediation guidance + copyable patch diffs.

## Architecture

- **Web & API (`app/main.py`, `app/exporter.py`)**: FastAPI + Jinja2 templates + Tailwind CSS (CDN), serving the dashboard, JSON API (`/api/*`), on-demand AI solver (`POST /scans/{id}/ai-solve`), Markdown download (`/scans/{id}/export.md`), and print-ready PDF view.
- **Database (`app/db.py`, `app/models.py`)**: SQLAlchemy models (`scans`, `ownership_consent_logs`, `ingestion_results`, `findings`, `finding_solutions`, `scan_reports`, `solution_patterns`, `jobs`) configured for SQLite (WAL mode) locally. Change `DATABASE_URL` in `.env` to swap to Postgres later.
- **Queue (`app/queue.py`)**: `JobQueue` interface with `SQLiteJobQueue` default implementation. Designed to swap in Redis/`arq` via `QUEUE_BACKEND` without changing route or service code.
- **Background Worker (`app/worker.py`)**: Daemon worker thread started via FastAPI lifespan that claims jobs from `jobs`, runs ingestion, static/passive scanners, AI review, and scoring.
- **Phase 2 Ingestion (`app/ingestion/`)**:
  - `github.py`: Hardened shallow clone (`--depth 1`, `core.symlinks=false`, empty `core.hooksPath`, `submodule.recurse=false`, `GIT_TERMINAL_PROMPT=0`) into `./workspaces/<scan_id>/repo` with pure-filesystem metadata/manifest discovery (no repo code executed).
  - `live_url.py`: Strict passive, read-only `GET` inspection of root security headers, cookie flags, CORS headers, TLS certificate expiry, and common paths (`/.env`, `/.git/config`, `/.DS_Store`, `/robots.txt`, `/admin`, `/swagger.json`, `/openapi.json`), with private/loopback IP SSRF protection enabled by default (`ALLOW_PRIVATE_TARGETS=false`).
- **Phase 3 Static & Passive Analysis (`app/scanners/`)**:
  - `secrets.py`: Uses `gitleaks` CLI if installed on `PATH`, otherwise runs built-in secret detectors (AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, PEM private keys, DB credential URIs) with automatic secret masking.
  - `sast.py`: Uses `semgrep` (`p/owasp-top-ten`) if installed on `PATH`, otherwise runs Python AST + JS/HTML OWASP rules (SQLi, command injection, `eval`/`exec`, unsafe `pickle`/`yaml.load`, XSS sinks, SSRF heuristics, `verify=False`, `DEBUG=True`).
  - `dependencies.py`: Uses `osv-scanner` if installed on `PATH`, otherwise parses `requirements.txt`, `pyproject.toml`, and `package.json` and queries the OSV.dev batch API for known CVEs.
  - `passive_findings.py`: Normalizes Phase 2 live-URL checks into the unified `findings` schema.
- **Phase 4–6 Scoring, AI Solutions & Report (`app/scoring.py`, `app/ai/`)**:
  - `scoring.py`: Weighted 0–100 score with per-category caps (`critical -25`, `high -15`, `medium -5`, `low -2`, `dependency_cve -3..-15`), letter grade (`A`–`F`), and OWASP Top 10 grouping.
  - `ai/reviewer.py` & `ai/knowledge.py`: Connects to any **free OpenAI-compatible API** (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` — Groq free tier, OpenRouter `:free`, Gemini OpenAI-compat, or local Ollama), falling back automatically to the built-in **VibeCoder Pattern Engine** + cross-scan `solution_patterns` memory when offline or unconfigured.

## Optional: Connect a Free OpenAI-Compatible API

Copy `.env.example` to `.env` and set any free-tier OpenAI-compatible provider:

- **Groq (Free tier):**
  ```env
  LLM_BASE_URL=https://api.groq.com/openai/v1
  LLM_API_KEY=gsk_...
  LLM_MODEL=llama-3.3-70b-versatile
  ```
- **OpenRouter (`:free` models):**
  ```env
  LLM_BASE_URL=https://openrouter.ai/api/v1
  LLM_API_KEY=sk-or-...
  LLM_MODEL=meta-llama/llama-3.3-70b-instruct:free
  ```
- **Local Ollama (100% free & offline, no key needed):**
  ```env
  LLM_BASE_URL=http://localhost:11434/v1
  LLM_API_KEY=
  LLM_MODEL=llama3.2
  ```

## Setup & Run (Windows PowerShell)

From the project root (`c:\Users\ASPIRE LITE\VBC`):

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Optional: copy .env.example to .env
Copy-Item .env.example .env

# 4. Start the app (API + Jinja2 UI + background worker thread)
uvicorn app.main:app --reload
```

If PowerShell blocks script execution when activating `.venv`, run:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

Or run directly without activating:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

## Verify Phase 1

1. **Automated tests:**
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
2. **Healthcheck:** Open `http://127.0.0.1:8000/api/health` and confirm `database: "ok"` and `worker_alive: true`.
3. **UI & Consent Gate:**
   - Open `http://127.0.0.1:8000`
   - Try submitting without checking the ownership box (browser/server blocks it).
   - Enter `https://github.com/octocat/Hello-World` (or your own site URL), check the consent box, and click **Start Audit**.
   - Confirm the scan page transitions from `queued` -> `completed` and displays the **Logged Ownership Consent** record.
