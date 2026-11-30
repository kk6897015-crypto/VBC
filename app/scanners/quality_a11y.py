"""Static A-to-Z checks for cloned repos: error handling, accessibility, and UX."""

import ast
from pathlib import Path
import re

from app.scanners.base import NormalizedFinding, iter_source_files

IMG_NO_ALT_RE = re.compile(r"<img\b(?![^>]*\balt\s*=)[^>]*>", re.IGNORECASE)
HTML_NO_LANG_RE = re.compile(r"<html\b(?![^>]*\blang\s*=)[^>]*>", re.IGNORECASE)
EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}")
POSITIVE_TABINDEX_RE = re.compile(r"""tab[Ii]ndex\s*=\s*(?:["']([1-9]\d*)["']|\{\s*([1-9]\d*)\s*\})""")


def _scan_python_reliability(rel_path: str, content: str) -> list[NormalizedFinding]:
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return []

    lines = content.splitlines()
    findings: list[NormalizedFinding] = []

    def snippet_at(lineno: int) -> str:
        return lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else ""

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            is_bare = node.type is None
            swallowed = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
            if is_bare or swallowed:
                findings.append(
                    NormalizedFinding(
                        rule_id="reliability.py.swallowed-exception",
                        tool="builtin-quality",
                        severity="medium",
                        category="reliability",
                        owasp_category="Performance & Reliability",
                        file=rel_path,
                        line=node.lineno,
                        code_snippet=snippet_at(node.lineno),
                        description="Bare except or silent 'pass' swallows errors and hides failures from users and logs.",
                        fix_suggestion="Catch specific exception types, log the error with context, and return a clear user-facing error response.",
                    )
                )
    return findings


def scan_quality_and_a11y(repo_dir: Path) -> list[NormalizedFinding]:
    """Scan cloned repository files for error-handling gaps and HTML/JSX a11y/UX issues."""
    findings: list[NormalizedFinding] = []

    for rel_path, content in iter_source_files(repo_dir):
        suffix = Path(rel_path).suffix.lower()
        lines = content.splitlines()

        if suffix == ".py":
            findings.extend(_scan_python_reliability(rel_path, content))

        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            for match in EMPTY_CATCH_RE.finditer(content):
                line_no = content[: match.start()].count("\n") + 1
                findings.append(
                    NormalizedFinding(
                        rule_id="reliability.js.empty-catch",
                        tool="builtin-quality",
                        severity="medium",
                        category="reliability",
                        owasp_category="Performance & Reliability",
                        file=rel_path,
                        line=line_no,
                        code_snippet=lines[line_no - 1].strip()[:240],
                        description="Empty catch block silently drops errors instead of surfacing feedback or logging.",
                        fix_suggestion="Log the caught error and display a helpful fallback/error state to the user.",
                    )
                )

        if suffix in {".html", ".htm", ".jinja", ".jinja2", ".jsx", ".tsx"}:
            for line_no, line in enumerate(lines, start=1):
                if IMG_NO_ALT_RE.search(line):
                    findings.append(
                        NormalizedFinding(
                            rule_id="a11y.img-missing-alt",
                            tool="builtin-a11y",
                            severity="medium",
                            category="accessibility",
                            owasp_category="Accessibility & UX",
                            file=rel_path,
                            line=line_no,
                            code_snippet=line.strip()[:240],
                            description="<img> element is missing an alt attribute for screen-reader accessibility.",
                            fix_suggestion='Add descriptive alt="..." text (or alt="" for purely decorative images).',
                        )
                    )
                if HTML_NO_LANG_RE.search(line):
                    findings.append(
                        NormalizedFinding(
                            rule_id="a11y.missing-html-lang",
                            tool="builtin-a11y",
                            severity="medium",
                            category="accessibility",
                            owasp_category="Accessibility & UX",
                            file=rel_path,
                            line=line_no,
                            code_snippet=line.strip()[:240],
                            description="<html> element is missing a lang attribute.",
                            fix_suggestion='Add lang="en" (or appropriate BCP-47 language code) to <html>.',
                        )
                    )
                if POSITIVE_TABINDEX_RE.search(line):
                    findings.append(
                        NormalizedFinding(
                            rule_id="a11y.positive-tabindex",
                            tool="builtin-a11y",
                            severity="low",
                            category="accessibility",
                            owasp_category="Accessibility & UX",
                            file=rel_path,
                            line=line_no,
                            code_snippet=line.strip()[:240],
                            description="Positive tabIndex disrupts natural keyboard navigation order.",
                            fix_suggestion="Remove positive tabIndex and rely on semantic DOM order.",
                        )
                    )

            if suffix in {".html", ".htm"} and "<head" in content.lower() and "viewport" not in content.lower():
                findings.append(
                    NormalizedFinding(
                        rule_id="usability.missing-viewport-meta",
                        tool="builtin-a11y",
                        severity="medium",
                        category="usability",
                        owasp_category="Accessibility & UX",
                        file=rel_path,
                        line=1,
                        description="HTML document <head> is missing <meta name='viewport'> for mobile usability.",
                        fix_suggestion='Add <meta name="viewport" content="width=device-width, initial-scale=1.0">.',
                    )
                )

    return findings
