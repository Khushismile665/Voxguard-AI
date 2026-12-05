"""Application configuration for VoxGuard AI."""

from functools import lru_cache
from typing import Literal
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Strongly-typed application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VoxGuard AI"
    app_env: str = "development"
    log_level: str = "INFO"

    # Persistence
    database_url: str = Field(default="sqlite:///./voxguard.db")
    db_pool_size: int = 20
    db_max_overflow: int = 40

    # Queue / Workers
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/0"
    celery_result_backend: str = "redis://localhost:6379/1"
    use_celery: bool = False

    # Security
    api_key: str = ""
    cors_origins: list[str] = ["*"]

    # AI Evaluator
    llm_provider: Literal["local", "openai", "gemini"] = "local"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    gemini_api_key: str = ""
    ai_escalation_confidence: float = 0.72

    # Policy & Invariant Defaults
    active_policy_version: str = "v2.4.0"
    high_risk_threshold: float = 60.0
    critical_risk_threshold: float = 80.0
    max_batch_size: int = 1000


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
