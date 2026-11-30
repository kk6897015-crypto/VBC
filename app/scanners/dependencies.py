"""Dependency CVE scanner (uses osv-scanner CLI if available, else OSV.dev batch API)."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any

import httpx

from app.scanners.base import NormalizedFinding

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)")
PEP508_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)")
NPM_VERSION_RE = re.compile(r"^[~^=v]*(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)")


@dataclass(frozen=True)
class DependencyRef:
    ecosystem: str  # PyPI | npm
    name: str
    version: str
    manifest_file: str
    line: int | None


def _parse_requirements_txt(rel_path: str, text: str) -> list[DependencyRef]:
    deps: list[DependencyRef] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = REQ_LINE_RE.match(line)
        if match:
            deps.append(
                DependencyRef(
                    ecosystem="PyPI",
                    name=match.group(1).lower(),
                    version=match.group(2),
                    manifest_file=rel_path,
                    line=line_no,
                )
            )
    return deps


def _parse_pyproject_toml(rel_path: str, text: str) -> list[DependencyRef]:
    deps: list[DependencyRef] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps

    raw_deps = (data.get("project") or {}).get("dependencies") or []
    for item in raw_deps:
        if not isinstance(item, str):
            continue
        match = PEP508_PIN_RE.match(item.strip())
        if match:
            deps.append(
                DependencyRef(
                    ecosystem="PyPI",
                    name=match.group(1).lower(),
                    version=match.group(2),
                    manifest_file=rel_path,
                    line=None,
                )
            )
    return deps


def _parse_package_json(rel_path: str, text: str) -> list[DependencyRef]:
    deps: list[DependencyRef] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps

    for section in ("dependencies", "devDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, raw_ver in block.items():
            if not isinstance(raw_ver, str):
                continue
            match = NPM_VERSION_RE.match(raw_ver.strip())
            if match:
                deps.append(
                    DependencyRef(
                        ecosystem="npm",
                        name=str(pkg_name),
                        version=match.group(1),
                        manifest_file=rel_path,
                        line=None,
                    )
                )
    return deps


def collect_dependencies(repo_dir: Path) -> list[DependencyRef]:
    """Extract pinned PyPI and npm dependencies from repo manifests."""
    collected: list[DependencyRef] = []
    for path in repo_dir.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        parts = set(path.parts)
        if parts & {".git", "node_modules", ".venv", "venv"}:
            continue

        rel_path = path.relative_to(repo_dir).as_posix()
        name = path.name.lower()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
            collected.extend(_parse_requirements_txt(rel_path, text))
        elif name == "pyproject.toml":
            collected.extend(_parse_pyproject_toml(rel_path, text))
        elif name == "package.json":
            collected.extend(_parse_package_json(rel_path, text))

    # Deduplicate (ecosystem, name, version, manifest_file)
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[DependencyRef] = []
    for dep in collected:
        key = (dep.ecosystem, dep.name, dep.version, dep.manifest_file)
        if key not in seen:
            seen.add(key)
            unique.append(dep)
    return unique


def _cvss_to_severity(cvss: float | None, fallback_label: str = "") -> str:
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        return "low"
    lower = fallback_label.lower()
    if lower in {"critical", "high", "medium", "low"}:
        return lower
    return "medium"


def _extract_cvss_and_fix(vuln_payload: dict[str, Any], pkg_name: str) -> tuple[float | None, str | None]:
    cvss_score: float | None = None
    for sev in vuln_payload.get("severity") or []:
        score_raw = str(sev.get("score") or "")
        # Some records include numeric string directly; vector strings don't parse as float
        try:
            cvss_score = float(score_raw)
            break
        except ValueError:
            pass

    if cvss_score is None:
        db_spec = vuln_payload.get("database_specific") or {}
        raw_sev = str(db_spec.get("severity") or "").lower()
        cvss_score = {"critical": 9.5, "high": 7.5, "moderate": 5.5, "medium": 5.5, "low": 3.0}.get(raw_sev)

    fixed_version: str | None = None
    for affected in vuln_payload.get("affected") or []:
        if (affected.get("package") or {}).get("name", "").lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed_version = str(event["fixed"])
                    break
            if fixed_version:
                break
        if fixed_version:
            break

    return cvss_score, fixed_version


def _run_osv_scanner_cli(repo_dir: Path) -> list[NormalizedFinding] | None:
    osv_bin = shutil.which("osv-scanner")
    if not osv_bin:
        return None

    try:
        proc = subprocess.run(
            [osv_bin, "--format", "json", "-r", str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if proc.returncode not in (0, 1):
            return None
        payload = json.loads(proc.stdout or "{}")
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return None

    findings: list[NormalizedFinding] = []
    for result in payload.get("results", []):
        source_path = (result.get("source") or {}).get("path", "unknown")
        try:
            rel_file = Path(source_path).resolve().relative_to(repo_dir.resolve()).as_posix()
        except ValueError:
            rel_file = source_path

        for pkg_entry in result.get("packages", []):
            pkg = pkg_entry.get("package") or {}
            pkg_name = str(pkg.get("name", "package"))
            pkg_ver = str(pkg.get("version", ""))
            for vuln in pkg_entry.get("vulnerabilities", []):
                vuln_id = str(vuln.get("id", "OSV-UNKNOWN"))
                cvss_score, fixed = _extract_cvss_and_fix(vuln, pkg_name)
                fix_text = (
                    f"Upgrade {pkg_name} from {pkg_ver} to >= {fixed}."
                    if fixed
                    else f"Upgrade {pkg_name} ({pkg_ver}) to a patched release."
                )
                findings.append(
                    NormalizedFinding(
                        rule_id=f"cve.{vuln_id}",
                        tool="osv-scanner",
                        severity=_cvss_to_severity(cvss_score),
                        category="dependency_cve",
                        owasp_category="A06:2021 Vulnerable and Outdated Components",
                        cvss_score=cvss_score,
                        file=rel_file,
                        line=None,
                        code_snippet=f"{pkg_name}=={pkg_ver}",
                        description=f"{pkg_name} {pkg_ver} is affected by {vuln_id}: {vuln.get('summary') or 'known vulnerability'}.",
                        fix_suggestion=fix_text,
                    )
                )
    return findings


def scan_dependencies(
    repo_dir: Path,
    *,
    http_client: httpx.Client | None = None,
) -> list[NormalizedFinding]:
    """Scan repo dependencies via osv-scanner CLI if present, else OSV.dev batch API."""
    if http_client is None:
        cli_findings = _run_osv_scanner_cli(repo_dir)
        if cli_findings is not None:
            return cli_findings

    deps = collect_dependencies(repo_dir)
    if not deps:
        return []

    queries = [
        {"package": {"ecosystem": d.ecosystem, "name": d.name}, "version": d.version}
        for d in deps[:200]
    ]

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=10.0)
    findings: list[NormalizedFinding] = []
    vuln_cache: dict[str, dict[str, Any]] = {}

    try:
        batch_resp = client.post(OSV_QUERYBATCH_URL, json={"queries": queries})
        batch_resp.raise_for_status()
        batch_results = (batch_resp.json() or {}).get("results") or []

        for dep, res in zip(deps, batch_results):
            for entry in res.get("vulns") or []:
                vuln_id = str(entry.get("id") or "")
                if not vuln_id:
                    continue

                if vuln_id not in vuln_cache:
                    try:
                        v_resp = client.get(OSV_VULN_URL.format(vuln_id=vuln_id))
                        vuln_cache[vuln_id] = v_resp.json() if v_resp.status_code == 200 else entry
                    except httpx.HTTPError:
                        vuln_cache[vuln_id] = entry

                vuln_data = vuln_cache[vuln_id]
                cvss_score, fixed = _extract_cvss_and_fix(vuln_data, dep.name)
                summary = vuln_data.get("summary") or vuln_data.get("details") or "Known dependency vulnerability"
                if len(summary) > 180:
                    summary = summary[:177] + "..."

                fix_text = (
                    f"Upgrade {dep.name} from {dep.version} to >= {fixed}."
                    if fixed
                    else f"Upgrade {dep.name} ({dep.version}) to a patched release."
                )

                findings.append(
                    NormalizedFinding(
                        rule_id=f"cve.{vuln_id}",
                        tool="osv-api",
                        severity=_cvss_to_severity(cvss_score),
                        category="dependency_cve",
                        owasp_category="A06:2021 Vulnerable and Outdated Components",
                        cvss_score=cvss_score,
                        file=dep.manifest_file,
                        line=dep.line,
                        code_snippet=f"{dep.name}=={dep.version}",
                        description=f"{dep.name} ({dep.version}) affected by {vuln_id}: {summary}",
                        fix_suggestion=fix_text,
                    )
                )
    except (httpx.HTTPError, ValueError):
        # Fail gracefully if offline or OSV API is unreachable
        return []
    finally:
        if owns_client:
            client.close()

    return findings
