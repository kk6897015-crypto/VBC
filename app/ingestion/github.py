"""Safe, shallow-clone GitHub repository ingestion (no code execution, no hooks)."""

from collections import Counter
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

from app.config import Settings

GITHUB_REPO_PATTERN = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

MANIFEST_FILENAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "Pipfile",
    "poetry.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    ".env",
    ".env.example",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
}


def _git_output(repo_dir: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        return proc.stdout.strip() or None
    except (subprocess.SubprocessError, OSError):
        return None


def inspect_cloned_repo(repo_dir: Path, max_files: int = 10000) -> dict[str, Any]:
    """Walk the cloned repository safely without following symlinks or executing files."""
    file_count = 0
    total_bytes = 0
    truncated = False
    ext_counts: Counter[str] = Counter()
    manifests: list[str] = []

    for root, dirs, files in os.walk(repo_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".git"]
        for filename in files:
            file_path = Path(root) / filename
            if file_path.is_symlink():
                continue

            file_count += 1
            if file_count > max_files:
                truncated = True
                break

            try:
                total_bytes += file_path.stat().st_size
            except OSError:
                pass

            rel_path = file_path.relative_to(repo_dir).as_posix()
            if filename in MANIFEST_FILENAMES or filename.startswith(".env."):
                manifests.append(rel_path)

            suffix = file_path.suffix.lower() or "(no ext)"
            ext_counts[suffix] += 1

        if truncated:
            break

    top_extensions = [
        {"extension": ext, "count": count} for ext, count in ext_counts.most_common(10)
    ]

    return {
        "commit_sha": _git_output(repo_dir, "rev-parse", "HEAD"),
        "branch": _git_output(repo_dir, "rev-parse", "--abbrev-ref", "HEAD"),
        "file_count": min(file_count, max_files),
        "truncated": truncated,
        "total_bytes": total_bytes,
        "top_extensions": top_extensions,
        "manifests": sorted(manifests)[:50],
        "isolation_mode": "local_no_hooks_no_exec",
    }


def ingest_github_repo(
    repo_url: str,
    scan_id: str,
    settings: Settings,
) -> tuple[Path, dict[str, Any]]:
    """Shallow-clone a normalized GitHub repository URL into an isolated workspace."""
    if not GITHUB_REPO_PATTERN.match(repo_url):
        raise ValueError(f"Refusing non-canonical GitHub URL: {repo_url}")

    scan_root = Path(settings.scan_workspaces_dir).resolve() / scan_id
    repo_dir = scan_root / "repo"
    empty_hooks_dir = scan_root / "empty-hooks"

    if scan_root.exists():
        shutil.rmtree(scan_root, ignore_errors=True)
    scan_root.mkdir(parents=True, exist_ok=True)
    empty_hooks_dir.mkdir(parents=True, exist_ok=True)

    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "echo",
    }

    cmd = [
        "git",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "-c",
        f"core.hooksPath={empty_hooks_dir}",
        "-c",
        "core.symlinks=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "protocol.file.allow=never",
        repo_url,
        str(repo_dir),
    ]

    try:
        subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=settings.git_clone_timeout_seconds,
            check=True,
        )
    except subprocess.TimeoutExpired as exc:
        shutil.rmtree(scan_root, ignore_errors=True)
        raise RuntimeError(
            f"Git shallow clone timed out after {settings.git_clone_timeout_seconds}s"
        ) from exc
    except subprocess.CalledProcessError as exc:
        shutil.rmtree(scan_root, ignore_errors=True)
        stderr = (exc.stderr or exc.stdout or "git clone failed").strip()
        raise RuntimeError(f"Git shallow clone failed: {stderr}") from exc

    metadata = inspect_cloned_repo(repo_dir, max_files=settings.max_repo_files)
    metadata["repo_url"] = repo_url
    return repo_dir, metadata
