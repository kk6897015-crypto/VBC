"""Application configuration loaded from environment variables or .env."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings designed so DB and queue backends can swap via config."""

    app_name: str = "VibeAudit"
    app_env: str = "development"

    database_url: str = "sqlite:///./vibeaudit.db"
    queue_backend: str = "sqlite"
    redis_url: str = "redis://localhost:6379/0"

    worker_enabled: bool = True
    job_poll_interval_seconds: float = 0.5

    # Phase 2 ingestion controls
    scan_workspaces_dir: str = "./workspaces"
    git_clone_timeout_seconds: int = 60
    max_repo_files: int = 10000
    http_timeout_seconds: float = 10.0
    allow_private_targets: bool = False
    user_agent: str = "VibeAudit-PassiveScanner/0.2"

    # Phase 4-6: Free OpenAI-compatible AI solution & review layer
    llm_enabled: bool = True
    llm_base_url: str = "https://api.groq.com/openai/v1"
    llm_api_key: str = ""
    llm_model: str = "llama-3.3-70b-versatile"
    llm_timeout_seconds: float = 20.0
    llm_max_findings_per_scan: int = 12

    consent_statement: str = (
        "I own this repository or live site, or have explicit authorization to audit it."
    )

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
