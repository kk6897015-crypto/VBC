"""Background worker thread that drains scan jobs from the configured JobQueue."""

import logging
import threading
import time
from sqlalchemy.orm import Session, sessionmaker

from app import db as db_module
from app.ai.reviewer import review_repo_logic_issues
from app.config import Settings, get_settings
from app.ingestion.github import ingest_github_repo
from app.ingestion.live_url import ingest_live_url
from app.models import IngestionResult, Scan, utcnow
from app.queue import JobQueue, QueuedJob, get_job_queue
from app.scanners.runner import (
    analyze_live_url_metadata,
    analyze_repository,
    persist_findings,
)
from app.services import finalize_scan_scoring_and_ai

logger = logging.getLogger(__name__)


def process_scan_job(
    db: Session,
    scan_id: str,
    settings: Settings | None = None,
) -> None:
    """Execute Phase 2 ingestion, Phase 3 analysis, and Phase 4-6 scoring + AI solutions."""
    active_settings = settings or get_settings()
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found")

    scan.status = "running"
    scan.started_at = utcnow()
    scan.error_message = None
    db.commit()

    workspace_path: str | None = None
    if scan.target_type == "github_repo":
        repo_dir, metadata = ingest_github_repo(scan.target_url, scan.id, active_settings)
        workspace_path = str(repo_dir)
        findings = analyze_repository(repo_dir)
        findings.extend(review_repo_logic_issues(repo_dir, active_settings))
    elif scan.target_type == "live_url":
        metadata = ingest_live_url(scan.target_url, active_settings)
        findings = analyze_live_url_metadata(metadata)
    else:
        raise ValueError(f"Unsupported target_type: {scan.target_type}")

    existing_ingestion = scan.ingestion_result
    if existing_ingestion is None:
        db.add(
            IngestionResult(
                scan_id=scan.id,
                target_type=scan.target_type,
                workspace_path=workspace_path,
                metadata_json=metadata,
            )
        )
    else:
        existing_ingestion.workspace_path = workspace_path
        existing_ingestion.metadata_json = metadata
    db.flush()

    persist_findings(db, scan.id, findings)
    db.flush()

    finalize_scan_scoring_and_ai(db, scan, active_settings)

    scan.status = "completed"
    scan.completed_at = utcnow()
    db.commit()


class ScanWorker:
    """Daemon worker thread polling the configured queue at a fixed interval."""

    def __init__(
        self,
        queue: JobQueue,
        session_factory: sessionmaker[Session] | None = None,
        poll_interval: float = 0.5,
        settings: Settings | None = None,
    ) -> None:
        self._queue = queue
        self._session_factory = session_factory
        self._poll_interval = poll_interval
        self._settings = settings
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _get_session(self) -> Session:
        factory = self._session_factory or db_module.SessionLocal
        return factory()

    @property
    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_alive:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="vibeaudit-worker", daemon=True
        )
        self._thread.start()
        logger.info("VibeAudit background worker started.")

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
            logger.info("VibeAudit background worker stopped.")

    def run_once(self) -> bool:
        """Process at most one pending job synchronously. Returns True if a job was handled."""
        with self._get_session() as db:
            queued: QueuedJob | None = self._queue.claim_next_job(db)
            if queued is None:
                return False

            try:
                process_scan_job(db, queued.scan_id, settings=self._settings)
                self._queue.complete_job(db, queued.job_id)
            except Exception as exc:
                logger.exception("Scan job %s failed", queued.job_id)
                db.rollback()
                scan = db.get(Scan, queued.scan_id)
                if scan is not None:
                    scan.status = "failed"
                    scan.error_message = str(exc)
                    scan.completed_at = utcnow()
                    db.commit()
                self._queue.fail_job(db, queued.job_id, str(exc))
            return True

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                handled = self.run_once()
                if not handled:
                    self._stop_event.wait(self._poll_interval)
            except Exception:
                logger.exception("Unexpected error in worker loop")
                time.sleep(self._poll_interval)


def build_worker(settings: Settings | None = None) -> ScanWorker:
    """Build a ScanWorker from active configuration."""
    active_settings = settings or get_settings()
    queue = get_job_queue(active_settings)
    return ScanWorker(
        queue=queue,
        poll_interval=active_settings.job_poll_interval_seconds,
        settings=active_settings,
    )
