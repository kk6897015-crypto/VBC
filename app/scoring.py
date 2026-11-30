"""Weighted 0-100 security scoring engine and OWASP Top 10 grouping."""

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from app.models import Finding

SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 5,
    "low": 2,
}

CATEGORY_DEDUCTION_CAPS = {
    "critical": 60,
    "high": 45,
    "medium": 25,
    "low": 10,
    "dependency_cve": 40,
}


@dataclass(frozen=True)
class ScoreSummary:
    """Computed 0-100 score, letter grade, deductions, and OWASP grouping."""

    score: int
    grade: str
    risk_level: str
    deductions: dict[str, int]
    owasp_breakdown: list[dict]


def _cve_deduction(finding: Finding) -> int:
    cvss = finding.cvss_score
    if cvss is not None:
        if cvss >= 9.0:
            return 15
        if cvss >= 7.0:
            return 10
        if cvss >= 4.0:
            return 6
        return 3

    return {
        "critical": 15,
        "high": 10,
        "medium": 6,
        "low": 3,
    }.get(finding.severity, 6)


def _grade_and_risk(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "Low Risk"
    if score >= 75:
        return "B", "Moderate Risk"
    if score >= 60:
        return "C", "Elevated Risk"
    if score >= 40:
        return "D", "High Risk"
    return "F", "Critical Risk"


def compute_score_and_owasp_breakdown(findings: Iterable[Finding]) -> ScoreSummary:
    """Calculate capped weighted score (0-100) and group findings by OWASP Top 10."""
    raw_deductions: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "dependency_cve": 0,
    }
    owasp_groups: dict[str, dict[str, int]] = defaultdict(
        lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
    )

    for finding in findings:
        verdict = finding.ai_solution.verdict if finding.ai_solution else "confirmed"
        if verdict == "likely_false_positive":
            continue

        group = owasp_groups[finding.owasp_category]
        sev = finding.severity if finding.severity in SEVERITY_WEIGHTS else "low"
        group[sev] += 1
        group["total"] += 1

        if finding.category == "dependency_cve":
            raw_deductions["dependency_cve"] += _cve_deduction(finding)
        else:
            raw_deductions[sev] += SEVERITY_WEIGHTS[sev]

    capped_deductions = {
        bucket: min(amount, CATEGORY_DEDUCTION_CAPS[bucket])
        for bucket, amount in raw_deductions.items()
    }
    total_deduction = sum(capped_deductions.values())
    final_score = max(0, 100 - total_deduction)
    grade, risk_level = _grade_and_risk(final_score)

    owasp_breakdown = [
        {"owasp_category": category, **counts}
        for category, counts in sorted(
            owasp_groups.items(),
            key=lambda item: (-item[1]["critical"], -item[1]["high"], -item[1]["total"], item[0]),
        )
    ]

    return ScoreSummary(
        score=final_score,
        grade=grade,
        risk_level=risk_level,
        deductions={**capped_deductions, "total_deducted": total_deduction},
        owasp_breakdown=owasp_breakdown,
    )
