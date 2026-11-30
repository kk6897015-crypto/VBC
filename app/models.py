"""SQLAlchemy ORM models for scans, ownership consent logs, and queued jobs."""

from datetime import datetime, timezone
import uuid
from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    """Generate a string UUID primary key."""
    return str(uuid.uuid4())


class Scan(Base):
    """Represents a user-submitted repository or live URL audit."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)  # github_repo | live_url
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    consent_log: Mapped["OwnershipConsentLog"] = relationship(
        back_populates="scan", uselist=False, cascade="all, delete-orphan"
    )
    ingestion_result: Mapped["IngestionResult | None"] = relationship(
        back_populates="scan", uselist=False, cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    report: Mapped["ScanReport | None"] = relationship(
        back_populates="scan", uselist=False, cascade="all, delete-orphan"
    )
    jobs: Mapped[list["Job"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class OwnershipConsentLog(Base):
    """Immutable audit record proving the submitter confirmed authorization before scan start."""

    __tablename__ = "ownership_consent_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    consent_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    consent_text: Mapped[str] = mapped_column(Text, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    consented_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="consent_log")


class Job(Base):
    """Database-backed job queue table mirroring Redis/arq semantics for easy swapping."""

    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    queue_name: Mapped[str] = mapped_column(String(64), nullable=False, default="scans")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="jobs")


class IngestionResult(Base):
    """Stores Phase 2 repo clone metadata or passive live-URL inspection results."""

    __tablename__ = "ingestion_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    workspace_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="ingestion_result")


class Finding(Base):
    """Normalized Phase 3 static or passive security finding."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # critical|high|medium|low
    category: Mapped[str] = mapped_column(String(64), nullable=False)  # secrets|sast|dependency_cve|web_config
    owasp_category: Mapped[str] = mapped_column(String(128), nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    file: Mapped[str] = mapped_column(String(1024), nullable=False)
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    code_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    fix_suggestion: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="findings")
    ai_solution: Mapped["FindingSolution | None"] = relationship(
        back_populates="finding", uselist=False, cascade="all, delete-orphan"
    )


class FindingSolution(Base):
    """AI-generated or pattern-matched remediation and patch diff for a finding."""

    __tablename__ = "finding_solutions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    verdict: Mapped[str] = mapped_column(String(32), nullable=False, default="confirmed")
    source: Mapped[str] = mapped_column(String(64), nullable=False)  # openai_compatible_llm | vibecoder_pattern_engine
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    plain_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    unique_solution: Mapped[str] = mapped_column(Text, nullable=False)
    patch_diff: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding: Mapped[Finding] = relationship(back_populates="ai_solution")


class ScanReport(Base):
    """Phase 4-6 scored summary, OWASP Top 10 breakdown, and AI executive review."""

    __tablename__ = "scan_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    grade: Mapped[str] = mapped_column(String(8), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    deductions_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    owasp_breakdown_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    pillar_scores_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    readiness_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    ai_executive_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan: Mapped[Scan] = relationship(back_populates="report")


class SolutionPattern(Base):
    """Cross-scan library of unique vibe-coded error fixes shared across audits."""

    __tablename__ = "solution_patterns"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    stack_hint: Mapped[str] = mapped_column(String(64), nullable=False, default="general")
    solution_summary: Mapped[str] = mapped_column(Text, nullable=False)
    patch_example: Mapped[str | None] = mapped_column(Text, nullable=True)
    times_seen: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
