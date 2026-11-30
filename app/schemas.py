"""Pydantic schemas and target URL validation helpers."""

from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator


TargetType = Literal["github_repo", "live_url"]


def classify_and_validate_target(raw_url: str) -> tuple[str, TargetType]:
    """Validate an incoming URL and classify it as a GitHub repo or live HTTP(S) target."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("Please enter a GitHub repository URL or live site URL.")

    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must start with http:// or https:// and include a valid host.")

    host = (parsed.hostname or "").lower()
    if host in {"github.com", "www.github.com"}:
        path_parts = [part for part in parsed.path.strip("/").split("/") if part]
        if len(path_parts) < 2:
            raise ValueError(
                "GitHub repository URL must include owner and repository (e.g. https://github.com/owner/repo)."
            )
        owner = path_parts[0]
        repo = path_parts[1].removesuffix(".git")
        normalized = f"https://github.com/{owner}/{repo}"
        return normalized, "github_repo"

    return cleaned, "live_url"


class ScanCreateRequest(BaseModel):
    """JSON payload for creating a scan job."""

    target_url: str = Field(..., max_length=2048)
    ownership_confirmed: bool

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        normalized, _ = classify_and_validate_target(value)
        return normalized

    @field_validator("ownership_confirmed")
    @classmethod
    def require_ownership_confirmation(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "You must confirm that you own or have authorization to scan this target."
            )
        return value


class ConsentLogResponse(BaseModel):
    """Serialized ownership consent audit entry."""

    id: str
    target_url: str
    consent_confirmed: bool
    consent_text: str
    ip_address: str | None
    consented_at: datetime

    model_config = {"from_attributes": True}


class IngestionResultResponse(BaseModel):
    """Serialized Phase 2 ingestion output."""

    id: str
    target_type: str
    workspace_path: str | None
    metadata_json: dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingSolutionResponse(BaseModel):
    """Serialized AI explanation and patch diff for a finding."""

    id: str
    verdict: str
    source: str
    model_name: str | None
    plain_explanation: str
    unique_solution: str
    patch_diff: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingResponse(BaseModel):
    """Serialized normalized security finding with AI solution."""

    id: str
    rule_id: str
    tool: str
    severity: str
    category: str
    owasp_category: str
    cvss_score: float | None
    file: str
    line: int | None
    code_snippet: str | None
    description: str
    fix_suggestion: str
    created_at: datetime
    ai_solution: FindingSolutionResponse | None = None

    model_config = {"from_attributes": True}


class ScanReportResponse(BaseModel):
    """Serialized Phase 4-6 score breakdown, pillar scores, and OWASP Top 10 summary."""

    id: str
    score: int
    grade: str
    risk_level: str
    deductions_json: dict[str, Any]
    owasp_breakdown_json: list[dict[str, Any]]
    pillar_scores_json: dict[str, Any] = {}
    readiness_json: dict[str, Any] = {}
    ai_executive_summary: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanResponse(BaseModel):
    """Serialized scan status and Phase 1-6 report metadata."""

    id: str
    target_url: str
    target_type: str
    status: str
    score: int | None
    summary: str | None
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    consent_log: ConsentLogResponse | None = None
    ingestion_result: IngestionResultResponse | None = None
    findings: list[FindingResponse] = []
    report: ScanReportResponse | None = None

    model_config = {"from_attributes": True}
