"""Modular job queue abstraction with a SQLite-backed default implementation."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Job, utcnow


@dataclass(frozen=True)
class QueuedJob:
    """Backend-agnostic job descriptor handed to workers."""

    job_id: str
    scan_id: str
    attempts: int
    max_attempts: int


class JobQueue(ABC):
    """Queue interface so SQLite can be swapped for Redis/arq via config later."""

    @abstractmethod
    def enqueue_scan(self, db: Session, scan_id: str) -> str:
        """Enqueue a scan job and return the created job ID."""

    @abstractmethod
    def claim_next_job(self, db: Session) -> QueuedJob | None:
        """Atomically claim the oldest pending job, or return None if queue is empty."""

    @abstractmethod
    def complete_job(self, db: Session, job_id: str) -> None:
        """Mark a claimed job as completed."""

    @abstractmethod
    def fail_job(self, db: Session, job_id: str, error_message: str) -> None:
        """Mark a job failed (or re-queue if attempts remain)."""


class SQLiteJobQueue(JobQueue):
    """SQLite-backed FIFO job queue using atomic conditional updates."""

    def enqueue_scan(self, db: Session, scan_id: str) -> str:
        job = Job(scan_id=scan_id, queue_name="scans", status="pending")
        db.add(job)
        db.flush()
        return job.id

    def claim_next_job(self, db: Session) -> QueuedJob | None:
        candidate = db.execute(
            select(Job)
            .where(Job.status == "pending")
            .order_by(Job.created_at.asc())
            .limit(1)
        ).scalar_one_or_none()

        if candidate is None:
            return None

        now = utcnow()
        result = db.execute(
            update(Job)
            .where(Job.id == candidate.id, Job.status == "pending")
            .values(
                status="processing",
                attempts=candidate.attempts + 1,
                locked_at=now,
            )
        )
        db.commit()

        if result.rowcount == 0:
            return None

        return QueuedJob(
            job_id=candidate.id,
            scan_id=candidate.scan_id,
            attempts=candidate.attempts + 1,
            max_attempts=candidate.max_attempts,
        )

    def complete_job(self, db: Session, job_id: str) -> None:
        db.execute(
            update(Job)
            .where(Job.id == job_id)
            .values(status="completed", completed_at=utcnow(), last_error=None)
        )
        db.commit()

    def fail_job(self, db: Session, job_id: str, error_message: str) -> None:
        job = db.get(Job, job_id)
        if job is None:
            return

        next_status = "pending" if job.attempts < job.max_attempts else "failed"
        job.status = next_status
        job.last_error = error_message
        if next_status == "failed":
            job.completed_at = utcnow()
        db.commit()


def get_job_queue(settings: Settings) -> JobQueue:
    """Factory returning the configured job queue implementation."""
    backend = settings.queue_backend.lower().strip()
    if backend == "sqlite":
        return SQLiteJobQueue()
    if backend == "redis":
        raise NotImplementedError(
            "Redis/arq queue backend is reserved for production deployment; "
            "set QUEUE_BACKEND=sqlite for local execution."
        )
    raise ValueError(f"Unsupported QUEUE_BACKEND: {settings.queue_backend}")
