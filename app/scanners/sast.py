"""OWASP SAST scanner (uses semgrep CLI if available, otherwise Python AST + pattern rules)."""

import ast
from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import subprocess

from app.scanners.base import NormalizedFinding, iter_source_files


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        return True
    return False


def _is_constant_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_constant_false(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _scan_python_ast(rel_path: str, content: str) -> list[NormalizedFinding]:
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return []

    lines = content.splitlines()
    findings: list[NormalizedFinding] = []

    def snippet_at(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:240]
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "DEBUG" and _is_constant_true(node.value):
                    findings.append(
                        NormalizedFinding(
                            rule_id="sast.py.debug-mode-enabled",
                            tool="builtin-sast",
                            severity="medium",
                            category="sast",
                            owasp_category="A05:2021 Security Misconfiguration",
                            file=rel_path,
                            line=node.lineno,
                            code_snippet=snippet_at(node.lineno),
                            description="DEBUG = True enables verbose error pages or reloader exposure if deployed to production.",
                            fix_suggestion="Read debug mode from an environment variable defaulting to False.",
                        )
                    )
            continue

        if not isinstance(node, ast.Call):
            continue

        call_name = _dotted_name(node.func)
        short_name = call_name.split(".")[-1] if call_name else ""

        # 1. SQL Injection via dynamic query construction
        if short_name in {"execute", "executemany", "raw"} and node.args:
            if _is_dynamic_sql_arg(node.args[0]):
                findings.append(
                    NormalizedFinding(
                        rule_id="sast.py.sql-injection",
                        tool="builtin-sast",
                        severity="critical",
                        category="sast",
                        owasp_category="A03:2021 Injection",
                        file=rel_path,
                        line=node.lineno,
                        code_snippet=snippet_at(node.lineno),
                        description=f"Dynamic SQL string passed to {short_name}(), risking SQL injection.",
                        fix_suggestion="Use parameterized queries (placeholders like ? or :param) instead of f-strings, %, .format(), or string concatenation.",
                    )
                )

        # 2. Eval / Exec dynamic code execution
        if call_name in {"eval", "exec"}:
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.code-eval-exec",
                    tool="builtin-sast",
                    severity="high",
                    category="sast",
                    owasp_category="A03:2021 Injection",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description=f"Use of {call_name}() can execute arbitrary code if input is attacker-controlled.",
                    fix_suggestion="Replace eval()/exec() with ast.literal_eval() for literals or an explicit safe dispatch map.",
                )
            )

        # 3. Command injection (os.system / os.popen / subprocess(..., shell=True))
        if call_name in {"os.system", "os.popen"}:
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.command-injection",
                    tool="builtin-sast",
                    severity="critical",
                    category="sast",
                    owasp_category="A03:2021 Injection",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description=f"{call_name}() invokes a system shell and is vulnerable to command injection.",
                    fix_suggestion="Use subprocess.run([...], shell=False) with a list of explicit arguments.",
                )
            )

        if call_name.startswith("subprocess.") and any(
            kw.arg == "shell" and _is_constant_true(kw.value) for kw in node.keywords
        ):
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.subprocess-shell-true",
                    tool="builtin-sast",
                    severity="critical",
                    category="sast",
                    owasp_category="A03:2021 Injection",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description="subprocess invoked with shell=True, enabling shell metacharacter injection.",
                    fix_suggestion="Pass command arguments as a list and set shell=False (default).",
                )
            )

        # 4. Insecure deserialization
        if call_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.insecure-deserialization",
                    tool="builtin-sast",
                    severity="critical",
                    category="sast",
                    owasp_category="A08:2021 Software and Data Integrity Failures",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description=f"{call_name}() deserializes untrusted binary objects and can lead to remote code execution.",
                    fix_suggestion="Use a data-only format such as JSON instead of pickle/marshal for untrusted inputs.",
                )
            )

        if call_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in _dotted_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    NormalizedFinding(
                        rule_id="sast.py.yaml-unsafe-load",
                        tool="builtin-sast",
                        severity="high",
                        category="sast",
                        owasp_category="A08:2021 Software and Data Integrity Failures",
                        file=rel_path,
                        line=node.lineno,
                        code_snippet=snippet_at(node.lineno),
                        description="yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                        fix_suggestion="Replace yaml.load(...) with yaml.safe_load(...).",
                    )
                )

        # 5. Disabled TLS certificate verification
        if any(kw.arg == "verify" and _is_constant_false(kw.value) for kw in node.keywords):
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.tls-verify-disabled",
                    tool="builtin-sast",
                    severity="high",
                    category="sast",
                    owasp_category="A02:2021 Cryptographic Failures",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description="Outbound HTTP client disables TLS certificate verification (verify=False).",
                    fix_suggestion="Remove verify=False so TLS certificates and hostnames are validated.",
                )
            )

        # 6. Weak password/token hashing
        if call_name in {"hashlib.md5", "hashlib.sha1"}:
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.weak-hash",
                    tool="builtin-sast",
                    severity="medium",
                    category="sast",
                    owasp_category="A02:2021 Cryptographic Failures",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description=f"{call_name}() uses a cryptographically broken hash algorithm.",
                    fix_suggestion="Use SHA-256+ for integrity checks or Argon2/bcrypt for password hashing.",
                )
            )

        # 7. Jinja2 / Markup XSS bypass
        if short_name == "Markup" and node.args and not isinstance(node.args[0], ast.Constant):
            findings.append(
                NormalizedFinding(
                    rule_id="sast.py.jinja-markup-xss",
                    tool="builtin-sast",
                    severity="high",
                    category="sast",
                    owasp_category="A03:2021 Injection",
                    file=rel_path,
                    line=node.lineno,
                    code_snippet=snippet_at(node.lineno),
                    description="Dynamic string wrapped in Markup() bypasses HTML auto-escaping (XSS risk).",
                    fix_suggestion="Let Jinja2 auto-escape variables or sanitize HTML with bleach/nh3 before wrapping in Markup.",
                )
            )

        # 8. SSRF heuristic: HTTP client called with non-constant URL
        if call_name in {
            "requests.get",
            "requests.post",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "urllib.request.urlopen",
        } and node.args:
            if not isinstance(node.args[0], ast.Constant):
                findings.append(
                    NormalizedFinding(
                        rule_id="sast.py.potential-ssrf",
                        tool="builtin-sast",
                        severity="medium",
                        category="sast",
                        owasp_category="A10:2021 Server-Side Request Forgery",
                        file=rel_path,
                        line=node.lineno,
                        code_snippet=snippet_at(node.lineno),
                        description=f"Dynamic URL passed to {call_name}(); validate host allowlists to prevent SSRF.",
                        fix_suggestion="Validate URL scheme, resolve DNS, and reject private/loopback/link-local IP ranges before requesting.",
                    )
                )

    return findings


@dataclass(frozen=True)
class RegexSastRule:
    rule_id: str
    severity: str
    owasp_category: str
    extensions: tuple[str, ...]
    pattern: re.Pattern[str]
    description: str
    fix_suggestion: str


REGEX_SAST_RULES: list[RegexSastRule] = [
    RegexSastRule(
        rule_id="sast.js.dangerously-set-inner-html",
        severity="high",
        owasp_category="A03:2021 Injection",
        extensions=(".js", ".jsx", ".ts", ".tsx"),
        pattern=re.compile(r"\bdangerouslySetInnerHTML\b"),
        description="dangerouslySetInnerHTML injects raw HTML and can introduce Cross-Site Scripting (XSS).",
        fix_suggestion="Render React JSX expressions normally or sanitize HTML with DOMPurify before rendering.",
    ),
    RegexSastRule(
        rule_id="sast.js.innerhtml-sink",
        severity="high",
        owasp_category="A03:2021 Injection",
        extensions=(".js", ".jsx", ".ts", ".tsx", ".html"),
        pattern=re.compile(r"\.innerHTML\s*=|\bdocument\.write\s*\("),
        description="Direct DOM HTML sink (.innerHTML / document.write) risks XSS if fed untrusted data.",
        fix_suggestion="Use .textContent or framework auto-escaped templates instead of raw HTML sinks.",
    ),
    RegexSastRule(
        rule_id="sast.js.eval-function",
        severity="high",
        owasp_category="A03:2021 Injection",
        extensions=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        pattern=re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("),
        description="Dynamic JS code evaluation (eval / new Function) can lead to code injection.",
        fix_suggestion="Replace eval/new Function with JSON.parse() or structured lookup tables.",
    ),
    RegexSastRule(
        rule_id="sast.js.child-process-exec",
        severity="critical",
        owasp_category="A03:2021 Injection",
        extensions=(".js", ".ts", ".mjs", ".cjs"),
        pattern=re.compile(r"\bchild_process\b.*\bexec\s*\(|\bexecSync\s*\("),
        description="Shell execution via exec()/execSync() risks OS command injection.",
        fix_suggestion="Use execFile() or spawn(..., { shell: false }) with an explicit argument array.",
    ),
    RegexSastRule(
        rule_id="sast.js.sql-template-injection",
        severity="critical",
        owasp_category="A03:2021 Injection",
        extensions=(".js", ".ts", ".mjs", ".cjs"),
        pattern=re.compile(r"""(?i)\b(?:query|execute)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b"""),
        description="Interpolated template literal in SQL query() risks SQL injection.",
        fix_suggestion="Use parameterized query placeholders ($1, ?) instead of string interpolation.",
    ),
    RegexSastRule(
        rule_id="sast.template.jinja-safe-filter",
        severity="high",
        owasp_category="A03:2021 Injection",
        extensions=(".html", ".htm", ".jinja", ".jinja2"),
        pattern=re.compile(r"\{\{[^}]*\|\s*safe\b"),
        description="Jinja2 '|safe' filter disables HTML auto-escaping and can cause XSS.",
        fix_suggestion="Remove '|safe' so template variables remain auto-escaped.",
    ),
    RegexSastRule(
        rule_id="sast.web.tls-reject-unauthorized-false",
        severity="high",
        owasp_category="A02:2021 Cryptographic Failures",
        extensions=(".js", ".ts", ".mjs", ".cjs"),
        pattern=re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]"),
        description="TLS certificate verification disabled in Node.js client/environment.",
        fix_suggestion="Keep TLS certificate verification enabled in production.",
    ),
]


def _map_semgrep_severity(raw: str) -> str:
    upper = (raw or "").upper()
    if upper in {"ERROR", "CRITICAL"}:
        return "high"
    if upper == "WARNING":
        return "medium"
    return "low"


def _run_semgrep_cli(repo_dir: Path) -> list[NormalizedFinding] | None:
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return None

    try:
        proc = subprocess.run(
            [semgrep_bin, "--config", "p/owasp-top-ten", "--json", "--quiet", str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if proc.returncode not in (0, 1):
            return None
        payload = json.loads(proc.stdout or "{}")
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return None

    findings: list[NormalizedFinding] = []
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        owasp_list = meta.get("owasp") or ["A03:2021 Injection"]
        owasp = owasp_list[0] if isinstance(owasp_list, list) else str(owasp_list)
        path_str = str(item.get("path", "unknown"))
        try:
            rel_path = Path(path_str).resolve().relative_to(repo_dir.resolve()).as_posix()
        except ValueError:
            rel_path = path_str

        findings.append(
            NormalizedFinding(
                rule_id=f"semgrep.{item.get('check_id', 'rule')}",
                tool="semgrep",
                severity=_map_semgrep_severity(str(extra.get("severity", "WARNING"))),
                category="sast",
                owasp_category=owasp,
                file=rel_path,
                line=(item.get("start") or {}).get("line"),
                code_snippet=str(extra.get("lines", ""))[:240] or None,
                description=str(extra.get("message", "Semgrep security finding")),
                fix_suggestion=str(extra.get("fix") or "Review flagged code path and apply OWASP-recommended validation/escaping."),
            )
        )
    return findings


def scan_sast(repo_dir: Path) -> list[NormalizedFinding]:
    """Run Semgrep OWASP ruleset if installed, else built-in Python AST + regex SAST rules."""
    cli_findings = _run_semgrep_cli(repo_dir)
    if cli_findings is not None:
        return cli_findings

    findings: list[NormalizedFinding] = []
    for rel_path, content in iter_source_files(repo_dir):
        suffix = Path(rel_path).suffix.lower()
        if suffix == ".py":
            findings.extend(_scan_python_ast(rel_path, content))

        lines = content.splitlines()
        for rule in REGEX_SAST_RULES:
            if suffix not in rule.extensions:
                continue
            for line_no, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "#")):
                    continue
                if rule.pattern.search(line):
                    findings.append(
                        NormalizedFinding(
                            rule_id=rule.rule_id,
                            tool="builtin-sast",
                            severity=rule.severity,
                            category="sast",
                            owasp_category=rule.owasp_category,
                            file=rel_path,
                            line=line_no,
                            code_snippet=stripped[:240],
                            description=rule.description,
                            fix_suggestion=rule.fix_suggestion,
                        )
                    )
    return findings
