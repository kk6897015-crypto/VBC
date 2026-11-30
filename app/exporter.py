"""Markdown report renderer for VibeAudit scan exports."""

from app.models import Scan


def render_markdown_report(scan: Scan) -> str:
    """Render a full audit report (score, OWASP breakdown, findings, AI diffs) as Markdown."""
    lines: list[str] = [
        f"# VibeAudit Security & Code-Quality Report",
        "",
        f"- **Scan ID:** `{scan.id}`",
        f"- **Target:** {scan.target_url}",
        f"- **Target Type:** `{scan.target_type}`",
        f"- **Status:** `{scan.status}`",
    ]

    if scan.report is not None:
        lines.extend(
            [
                f"- **Security Score:** **{scan.report.score}/100** (Grade **{scan.report.grade}** — {scan.report.risk_level})",
                "",
                "## Executive Summary",
                scan.report.ai_executive_summary or scan.summary or "",
                "",
                "## A-to-Z Pillar Scores",
            ]
        )
        for pillar, p_score in (scan.report.pillar_scores_json or {}).items():
            lines.append(f"- **{pillar.title()}:** {p_score}/100")

        if scan.report.readiness_json:
            lines.extend(["", "## Distribution & Store Readiness"])
            for target_key in ("web", "play_store", "app_store"):
                target_data = scan.report.readiness_json.get(target_key)
                if not target_data:
                    continue
                lines.append(
                    f"### {target_data['label']} — `{target_data['status']}` ({target_data['score']}/100)"
                )
                lines.append(target_data["verdict"])
                for chk in target_data.get("checks", []):
                    mark = "PASS" if chk["passed"] else chk["severity"].upper()
                    lines.append(f"- **[{mark}] {chk['name']}:** {chk['detail']}")
                    if chk.get("fix"):
                        lines.append(f"  - Fix: {chk['fix']}")

        lines.extend(["", "## Score Deductions"])
        for key, val in scan.report.deductions_json.items():
            lines.append(f"- `{key}`: -{val}" if key != "total_deducted" else f"- **Total deducted:** -{val}")

        if scan.report.owasp_breakdown_json:
            lines.extend(
                [
                    "",
                    "## OWASP Top 10 Breakdown",
                    "| Category | Critical | High | Medium | Low | Total |",
                    "|---|---:|---:|---:|---:|---:|",
                ]
            )
            for row in scan.report.owasp_breakdown_json:
                lines.append(
                    f"| {row['owasp_category']} | {row['critical']} | {row['high']} | "
                    f"{row['medium']} | {row['low']} | {row['total']} |"
                )

    lines.extend(["", f"## Findings ({len(scan.findings)})"])
    if not scan.findings:
        lines.append("_No security or code-quality issues detected._")
    else:
        for idx, f in enumerate(scan.findings, start=1):
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.extend(
                [
                    "",
                    f"### {idx}. [{f.severity.upper()}] `{f.rule_id}` — `{loc}`",
                    f"- **OWASP:** {f.owasp_category}",
                    f"- **Tool:** `{f.tool}`",
                    f"- **Description:** {f.description}",
                ]
            )
            if f.code_snippet:
                lines.extend(["", "```text", f.code_snippet, "```"])

            if f.ai_solution:
                sol = f.ai_solution
                lines.extend(
                    [
                        f"- **AI Verdict:** `{sol.verdict}` (`{sol.source}`)",
                        f"- **Why It Matters:** {sol.plain_explanation}",
                        f"- **Unique Solution:** {sol.unique_solution}",
                    ]
                )
                if sol.patch_diff:
                    lines.extend(["", "```diff", sol.patch_diff, "```"])
            else:
                lines.append(f"- **Suggested Fix:** {f.fix_suggestion}")

    if scan.consent_log:
        c = scan.consent_log
        lines.extend(
            [
                "",
                "## Authorization & Consent Audit",
                f"- **Confirmed:** {c.consent_confirmed}",
                f"- **Timestamp:** {c.consented_at.isoformat()}",
                f"- **Statement:** {c.consent_text}",
            ]
        )

    lines.append("")
    return "\n".join(lines)
