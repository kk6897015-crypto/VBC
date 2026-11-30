"""Secrets scanner (uses gitleaks CLI if available, otherwise built-in secret patterns)."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from app.scanners.base import NormalizedFinding, iter_source_files, redact_secret

PLACEHOLDER_MARKERS = (
    "changeme",
    "your_",
    "your-",
    "example",
    "placeholder",
    "dummy",
    "replace_me",
    "xxxx",
    "test_secret",
    "<secret>",
    "<api_key>",
)


@dataclass(frozen=True)
class SecretPattern:
    rule_id: str
    severity: str
    description: str
    pattern: re.Pattern[str]
    fix_suggestion: str
    allow_in_example_files: bool = False


SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        rule_id="secret.aws-access-key-id",
        severity="high",
        description="Hardcoded AWS Access Key ID detected in repository.",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        fix_suggestion="Remove the AWS key from source control, rotate it in AWS IAM immediately, and load credentials from environment variables or IAM roles.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.github-token",
        severity="high",
        description="Hardcoded GitHub personal access or OAuth token detected.",
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        fix_suggestion="Revoke the token in GitHub Developer Settings and store it in an environment secret instead of code.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.anthropic-api-key",
        severity="high",
        description="Hardcoded Anthropic API key detected.",
        pattern=re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
        fix_suggestion="Rotate the Anthropic API key and inject it at runtime via ANTHROPIC_API_KEY.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.openai-api-key",
        severity="high",
        description="Hardcoded OpenAI API key detected.",
        pattern=re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{24,})\b"),
        fix_suggestion="Revoke the OpenAI key and configure OPENAI_API_KEY via environment variables or a secrets manager.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.stripe-live-key",
        severity="critical",
        description="Hardcoded Stripe live secret/restricted key detected.",
        pattern=re.compile(r"\b([rs]k_live_[0-9a-zA-Z]{16,})\b"),
        fix_suggestion="Roll the Stripe live key immediately in the Stripe dashboard and store it only in server-side environment secrets.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.slack-token",
        severity="high",
        description="Hardcoded Slack API token detected.",
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{12,})\b"),
        fix_suggestion="Revoke the Slack token and move it to environment configuration.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.google-api-key",
        severity="high",
        description="Hardcoded Google API key detected.",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        fix_suggestion="Restrict and rotate the Google API key and inject it via runtime environment variables.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.private-key-pem",
        severity="critical",
        description="Private cryptographic key material committed to repository.",
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"),
        fix_suggestion="Remove the private key from git history, revoke/rotate any certificates or SSH keys tied to it, and mount keys at deploy time.",
        allow_in_example_files=True,
    ),
    SecretPattern(
        rule_id="secret.database-uri-credentials",
        severity="high",
        description="Database connection string with embedded password detected.",
        pattern=re.compile(
            r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/\"']+:([^@\s\"']{4,})@[^\s\"']+"
        ),
        fix_suggestion="Move the database URL to a runtime DATABASE_URL environment variable and rotate the exposed database password.",
        allow_in_example_files=False,
    ),
    SecretPattern(
        rule_id="secret.hardcoded-secret-assignment",
        severity="high",
        description="Hardcoded secret, JWT signing key, or API credential assignment detected.",
        pattern=re.compile(
            r"""(?i)\b(?:api_key|secret_key|jwt_secret|auth_secret|private_key|client_secret|access_token)\b\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{16,})["']"""
        ),
        fix_suggestion="Read secrets from os.environ / process.env at runtime instead of hardcoding credential literals.",
        allow_in_example_files=False,
    ),
]


def _is_example_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    return lower.endswith((".example", ".sample", ".template")) or "/test" in lower or lower.startswith("tests/")


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    return any(marker in lower for marker in PLACEHOLDER_MARKERS)


def _run_gitleaks_cli(repo_dir: Path) -> list[NormalizedFinding] | None:
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        return None

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_path = Path(tmp.name)

    try:
        subprocess.run(
            [
                gitleaks_bin,
                "detect",
                "--source",
                str(repo_dir),
                "--no-git",
                "--exit-code",
                "0",
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        raw = report_path.read_text(encoding="utf-8").strip()
        items = json.loads(raw) if raw else []
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return None
    finally:
        report_path.unlink(missing_ok=True)

    findings: list[NormalizedFinding] = []
    for item in items:
        secret_val = str(item.get("Secret") or item.get("Match") or "")
        findings.append(
            NormalizedFinding(
                rule_id=f"secret.{item.get('RuleID', 'gitleaks')}",
                tool="gitleaks",
                severity="high",
                category="secrets",
                owasp_category="A02:2021 Cryptographic Failures",
                file=str(item.get("File", "unknown")),
                line=item.get("StartLine"),
                code_snippet=redact_secret(secret_val) if secret_val else None,
                description=f"Gitleaks detected {item.get('Description', 'hardcoded secret')}.",
                fix_suggestion="Remove the secret from the repository, rotate it immediately, and load it from environment variables.",
            )
        )
    return findings


def scan_secrets(repo_dir: Path) -> list[NormalizedFinding]:
    """Scan cloned repo for hardcoded secrets using gitleaks if installed, else built-in patterns."""
    cli_findings = _run_gitleaks_cli(repo_dir)
    if cli_findings is not None:
        return cli_findings

    findings: list[NormalizedFinding] = []
    for rel_path, content in iter_source_files(repo_dir):
        is_example = _is_example_file(rel_path)
        for line_no, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            for rule in SECRET_PATTERNS:
                if is_example and not rule.allow_in_example_files:
                    continue
                match = rule.pattern.search(line)
                if not match:
                    continue
                secret_token = match.group(1) if match.groups() else match.group(0)
                if _is_placeholder(secret_token):
                    continue

                masked_line = line.replace(secret_token, redact_secret(secret_token)).strip()
                findings.append(
                    NormalizedFinding(
                        rule_id=rule.rule_id,
                        tool="builtin-secrets",
                        severity=rule.severity,
                        category="secrets",
                        owasp_category="A02:2021 Cryptographic Failures",
                        file=rel_path,
                        line=line_no,
                        code_snippet=masked_line[:240],
                        description=rule.description,
                        fix_suggestion=rule.fix_suggestion,
                    )
                )
    return findings
