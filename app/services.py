"""Shared scan creation and query services used by HTML routes and JSON API."""

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.ai.reviewer import build_executive_summary, generate_solutions_for_scan
from app.config import Settings
from app.models import Finding, OwnershipConsentLog, Scan, ScanReport
from app.queue import JobQueue
from app.readiness import evaluate_distribution_readiness
from app.schemas import classify_and_validate_target
from app.scoring import compute_score_and_owasp_breakdown


def create_scan_with_consent(
    db: Session,
    queue: JobQueue,
    settings: Settings,
    *,
    raw_url: str,
    ownership_confirmed: bool,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> Scan:
    """Validate target + ownership consent, persist Scan & consent audit log, and enqueue job."""
    if not ownership_confirmed:
        raise ValueError("You must confirm that you own or have authorization to scan this target.")

    normalized_url, target_type = classify_and_validate_target(raw_url)

    scan = Scan(
        target_url=normalized_url,
        target_type=target_type,
        status="queued",
    )
    db.add(scan)
    db.flush()

    consent_log = OwnershipConsentLog(
        scan_id=scan.id,
        target_url=normalized_url,
        consent_confirmed=True,
        consent_text=settings.consent_statement,
        ip_address=ip_address,
        user_agent=user_agent[:512] if user_agent else None,
    )
    db.add(consent_log)
    queue.enqueue_scan(db, scan.id)

    db.commit()
    db.refresh(scan)
    return scan


def get_scan_by_id(db: Session, scan_id: str) -> Scan | None:
    """Fetch a scan with consent, ingestion, findings (+ AI solutions), and report."""
    return db.execute(
        select(Scan)
        .options(
            joinedload(Scan.consent_log),
            joinedload(Scan.ingestion_result),
            joinedload(Scan.report),
            joinedload(Scan.findings).joinedload(Finding.ai_solution),
        )
        .where(Scan.id == scan_id)
    ).unique().scalar_one_or_none()


def finalize_scan_scoring_and_ai(
    db: Session,
    scan: Scan,
    settings: Settings,
    *,
    http_client: httpx.Client | None = None,
) -> ScanReport:
    """Generate AI/pattern solutions for findings, compute 0-100 score, and persist ScanReport."""
    db.refresh(scan)
    generate_solutions_for_scan(db, scan, settings, http_client=http_client)
    db.flush()
    db.refresh(scan)

    summary_obj = compute_score_and_owasp_breakdown(scan.findings)
    readiness = evaluate_distribution_readiness(scan)
    exec_summary = build_executive_summary(
        scan, summary_obj.score, summary_obj.grade, summary_obj.risk_level
    )

    if scan.report is None:
        report = ScanReport(
            scan_id=scan.id,
            score=summary_obj.score,
            grade=summary_obj.grade,
            risk_level=summary_obj.risk_level,
            deductions_json=summary_obj.deductions,
            owasp_breakdown_json=summary_obj.owasp_breakdown,
            pillar_scores_json=summary_obj.pillar_scores,
            readiness_json=readiness,
            ai_executive_summary=exec_summary,
        )
        db.add(report)
    else:
        report = scan.report
        report.score = summary_obj.score
        report.grade = summary_obj.grade
        report.risk_level = summary_obj.risk_level
        report.deductions_json = summary_obj.deductions
        report.owasp_breakdown_json = summary_obj.owasp_breakdown
        report.pillar_scores_json = summary_obj.pillar_scores
        report.readiness_json = readiness
        report.ai_executive_summary = exec_summary

    scan.score = summary_obj.score
    scan.summary = exec_summary
    db.commit()
    db.refresh(report)
    return report


def list_recent_scans(db: Session, limit: int = 10) -> list[Scan]:
    """Return most recent scans ordered newest-first."""
    return list(
        db.execute(
            select(Scan)
            .options(joinedload(Scan.consent_log))
            .order_by(Scan.created_at.desc())
            .limit(limit)
        ).scalars()
    )
