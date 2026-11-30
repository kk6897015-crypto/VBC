"""FastAPI entrypoint serving the VibeAudit Jinja2 UI and JSON API."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import db as db_module
from app.config import Settings, get_settings
from app.exporter import render_markdown_report
from app.queue import get_job_queue
from app.schemas import ScanCreateRequest, ScanResponse
from app.services import (
    create_scan_with_consent,
    finalize_scan_scoring_and_ai,
    get_scan_by_id,
    list_recent_scans,
)
from app.worker import ScanWorker, build_worker

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize DB schema and manage the background worker lifecycle."""
    settings = get_settings()
    db_module.init_db()

    worker: ScanWorker | None = None
    if settings.worker_enabled:
        worker = build_worker(settings)
        worker.start()

    app.state.worker = worker
    try:
        yield
    finally:
        if worker is not None:
            worker.stop()


app = FastAPI(title="VibeAudit", version="0.1.0", lifespan=lifespan)


def _client_metadata(request: Request) -> tuple[str | None, str | None]:
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    return ip_address, user_agent


@app.get("/", response_class=HTMLResponse)
def home(
    request: Request,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Render the VibeAudit landing page with target submission form and recent scans."""
    recent_scans = list_recent_scans(db, limit=10)
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "app_name": settings.app_name,
            "consent_statement": settings.consent_statement,
            "recent_scans": recent_scans,
            "error": None,
            "submitted_url": "",
            "ownership_checked": False,
        },
    )


@app.post("/scans", response_class=HTMLResponse)
def submit_scan_form(
    request: Request,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    target_url: Annotated[str, Form()] = "",
    ownership_confirmed: Annotated[str | None, Form()] = None,
):
    """Handle HTML form submission, log ownership consent, and enqueue a scan job."""
    confirmed = ownership_confirmed in {"true", "on", "1", "yes"}
    ip_address, user_agent = _client_metadata(request)
    queue = get_job_queue(settings)

    try:
        scan = create_scan_with_consent(
            db,
            queue,
            settings,
            raw_url=target_url,
            ownership_confirmed=confirmed,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except ValueError as exc:
        recent_scans = list_recent_scans(db, limit=10)
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "app_name": settings.app_name,
                "consent_statement": settings.consent_statement,
                "recent_scans": recent_scans,
                "error": str(exc),
                "submitted_url": target_url,
                "ownership_checked": confirmed,
            },
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )

    return RedirectResponse(url=f"/scans/{scan.id}", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail_page(
    request: Request,
    scan_id: str,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Render scan job status, logged ownership consent, and Phase 1 report placeholder."""
    scan = get_scan_by_id(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    return templates.TemplateResponse(
        request,
        "scan_detail.html",
        {
            "app_name": settings.app_name,
            "scan": scan,
        },
    )


@app.get("/api/health")
def healthcheck(
    request: Request,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Verify database connectivity, active queue backend, and worker status."""
    db.execute(text("SELECT 1"))
    worker: ScanWorker | None = getattr(request.app.state, "worker", None)
    return {
        "status": "ok",
        "database": "ok",
        "queue_backend": settings.queue_backend,
        "worker_alive": worker.is_alive if worker is not None else False,
    }


@app.post("/api/scans", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def api_create_scan(
    payload: ScanCreateRequest,
    request: Request,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Create a scan job via JSON API after verifying ownership consent."""
    ip_address, user_agent = _client_metadata(request)
    queue = get_job_queue(settings)
    scan = create_scan_with_consent(
        db,
        queue,
        settings,
        raw_url=payload.target_url,
        ownership_confirmed=payload.ownership_confirmed,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return get_scan_by_id(db, scan.id)


@app.get("/api/scans", response_model=list[ScanResponse])
def api_list_scans(db: Annotated[Session, Depends(db_module.get_db)]):
    """List recent scans via JSON API."""
    return list_recent_scans(db, limit=20)


@app.get("/api/scans/{scan_id}", response_model=ScanResponse)
def api_get_scan(scan_id: str, db: Annotated[Session, Depends(db_module.get_db)]):
    """Fetch a single scan's status, report, findings, and AI solutions."""
    scan = get_scan_by_id(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.post("/scans/{scan_id}/ai-solve")
def regenerate_ai_solutions_form(
    scan_id: str,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Regenerate AI/pattern solutions and recalculate score from the dashboard."""
    scan = get_scan_by_id(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    finalize_scan_scoring_and_ai(db, scan, settings)
    return RedirectResponse(url=f"/scans/{scan_id}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/api/scans/{scan_id}/ai-solve", response_model=ScanResponse)
def api_regenerate_ai_solutions(
    scan_id: str,
    db: Annotated[Session, Depends(db_module.get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Regenerate AI/pattern solutions and recalculate score via JSON API."""
    scan = get_scan_by_id(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    finalize_scan_scoring_and_ai(db, scan, settings)
    return get_scan_by_id(db, scan_id)


@app.get("/scans/{scan_id}/export.md")
def export_markdown_report(
    scan_id: str,
    db: Annotated[Session, Depends(db_module.get_db)],
):
    """Download the complete scored report and AI patches as Markdown."""
    scan = get_scan_by_id(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    markdown = render_markdown_report(scan)
    return PlainTextResponse(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="vibeaudit-{scan_id[:8]}.md"'
        },
    )
