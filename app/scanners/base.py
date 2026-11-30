"""Shared normalized finding schema and safe filesystem traversal helpers."""

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator
import os

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "dist",
    "build",
    ".pytest_cache",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".env",
    ".ini",
    ".cfg",
    ".conf",
    ".sh",
    ".sql",
    ".html",
    ".htm",
    ".jinja",
    ".jinja2",
    ".rb",
    ".go",
    ".java",
    ".php",
    ".gradle",
    ".kts",
    ".xml",
    ".plist",
    ".properties",
    ".swift",
    ".kt",
}

MAX_SCAN_FILE_BYTES = 512 * 1024  # 512 KB cap per source file


@dataclass(frozen=True)
class NormalizedFinding:
    """Unified finding schema emitted by all Phase 3 static & passive scanners."""

    rule_id: str
    tool: str
    severity: str  # critical | high | medium | low
    category: str  # secrets | sast | dependency_cve | web_config
    owasp_category: str
    file: str
    line: int | None
    description: str
    fix_suggestion: str
    code_snippet: str | None = None
    cvss_score: float | None = None


def redact_secret(raw: str) -> str:
    """Mask secret tokens so reports never leak raw credentials."""
    cleaned = raw.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}{'*' * min(12, len(cleaned) - 8)}{cleaned[-4:]}"


def iter_source_files(repo_dir: Path, max_bytes: int = MAX_SCAN_FILE_BYTES) -> Iterator[tuple[str, str]]:
    """Safely yield (relative_posix_path, text_content) pairs without executing files or following symlinks."""
    for root, dirs, files in os.walk(repo_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            path = Path(root) / filename
            if path.is_symlink():
                continue

            suffix = path.suffix.lower()
            is_env_file = filename == ".env" or filename.startswith(".env.")
            if suffix not in TEXT_EXTENSIONS and not is_env_file:
                continue

            try:
                if path.stat().st_size > max_bytes:
                    continue
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            rel_path = path.relative_to(repo_dir).as_posix()
            yield rel_path, content
