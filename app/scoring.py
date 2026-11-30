"""Weighted 0-100 A-to-Z scoring engine, 5-pillar sub-scores, and OWASP grouping."""

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from app.models import Finding

SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 6,
    "low": 3,
}

CATEGORY_DEDUCTION_CAPS = {
    "critical": 75,
    "high": 60,
    "medium": 45,
    "low": 20,
    "dependency_cve": 45,
}

PILLAR_MAP = {
    "secrets": "security",
    "sast": "security",
    "dependency_cve": "security",
    "web_config": "security",
    "accessibility": "accessibility",
    "usability": "usability",
    "reliability": "reliability",
    "performance": "performance",
}

ALL_PILLARS = ("security", "accessibility", "usability", "reliability", "performance")

OUTAGE_RULE_IDS = {
    "reliability.http-error-status",
    "reliability.broken-error-page-content",
}


@dataclass(frozen=True)
class ScoreSummary:
    """Computed 0-100 score, letter grade, pillar sub-scores, deductions, and OWASP grouping."""

    score: int
    grade: str
    risk_level: str
    deductions: dict[str, int]
    pillar_scores: dict[str, int]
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
    """Calculate capped weighted score (0-100), 5-pillar sub-scores, and category breakdown."""
    raw_deductions: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "dependency_cve": 0,
    }
    pillar_deductions: dict[str, int] = {pillar: 0 for pillar in ALL_PILLARS}
    owasp_groups: dict[str, dict[str, int]] = defaultdict(
        lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
    )
    has_outage = False

    for finding in findings:
        verdict = finding.ai_solution.verdict if finding.ai_solution else "confirmed"
        if verdict == "likely_false_positive":
            continue

        if finding.rule_id in OUTAGE_RULE_IDS:
            has_outage = True

        group = owasp_groups[finding.owasp_category]
        sev = finding.severity if finding.severity in SEVERITY_WEIGHTS else "low"
        group[sev] += 1
        group["total"] += 1

        if finding.category == "dependency_cve":
            pts = _cve_deduction(finding)
            raw_deductions["dependency_cve"] += pts
        else:
            pts = SEVERITY_WEIGHTS[sev]
            raw_deductions[sev] += pts

        pillar = PILLAR_MAP.get(finding.category, "security")
        pillar_deductions[pillar] += pts

    capped_deductions = {
        bucket: min(amount, CATEGORY_DEDUCTION_CAPS[bucket])
        for bucket, amount in raw_deductions.items()
    }
    total_deduction = sum(capped_deductions.values())
    final_score = max(0, 100 - total_deduction)
    if has_outage:
        final_score = min(final_score, 25)

    pillar_scores = {
        pillar: max(0, 100 - pillar_deductions[pillar]) for pillar in ALL_PILLARS
    }
    if has_outage:
        pillar_scores["reliability"] = min(pillar_scores["reliability"], 20)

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
        pillar_scores=pillar_scores,
        owasp_breakdown=owasp_breakdown,
    )
