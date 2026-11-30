"""Phase 3 static & passive analysis orchestrator."""

from collections import Counter
from pathlib import Path
from typing import Any

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.models import Finding
from app.scanners.base import NormalizedFinding
from app.scanners.dependencies import scan_dependencies
from app.scanners.passive_findings import extract_passive_findings
from app.scanners.quality_a11y import scan_quality_and_a11y
from app.scanners.sast import scan_sast
from app.scanners.secrets import scan_secrets

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _deduplicate_and_sort(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    seen: set[tuple[str, str, int | None, str | None]] = set()
    unique: list[NormalizedFinding] = []
    for item in findings:
        key = (item.rule_id, item.file, item.line, item.code_snippet)
        if key not in seen:
            seen.add(key)
            unique.append(item)

    unique.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file, f.line or 0))
    return unique


def analyze_repository(repo_dir: Path) -> list[NormalizedFinding]:
    """Run secrets, SAST, dependency CVE, and quality/a11y scanners on a repo directory."""
    raw: list[NormalizedFinding] = []
    raw.extend(scan_secrets(repo_dir))
    raw.extend(scan_sast(repo_dir))
    raw.extend(scan_dependencies(repo_dir))
    raw.extend(scan_quality_and_a11y(repo_dir))
    return _deduplicate_and_sort(raw)


def analyze_live_url_metadata(metadata: dict[str, Any]) -> list[NormalizedFinding]:
    """Normalize Phase 2 passive HTTP/TLS checks into Phase 3 findings."""
    return _deduplicate_and_sort(extract_passive_findings(metadata))


def persist_findings(db: Session, scan_id: str, findings: list[NormalizedFinding]) -> dict[str, int]:
    """Replace any prior findings for scan_id and return severity counts."""
    db.execute(delete(Finding).where(Finding.scan_id == scan_id))

    counts: Counter[str] = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0})
    for item in findings:
        counts[item.severity] += 1
        db.add(
            Finding(
                scan_id=scan_id,
                rule_id=item.rule_id,
                tool=item.tool,
                severity=item.severity,
                category=item.category,
                owasp_category=item.owasp_category,
                cvss_score=item.cvss_score,
                file=item.file,
                line=item.line,
                code_snippet=item.code_snippet,
                description=item.description,
                fix_suggestion=item.fix_suggestion,
            )
        )

    db.flush()
    return dict(counts)
