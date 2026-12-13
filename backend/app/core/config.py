import re
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DEFAULT_POLICY_PATH = str(Path(__file__).resolve().parent.parent / "security" / "policies.yaml")


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "PromptShield AI Security Gateway"
    APP_VERSION: str = "0.2.0"
    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"

    DATABASE_URL: str = (
        "postgresql+asyncpg://promptshield:promptshield_secret@postgres:5432/promptshield_db"
    )
    REDIS_URL: str = "redis://redis:6379/0"

    UPSTREAM_LLM_URL: str = "https://api.openai.com/v1"
    UPSTREAM_API_KEY: str | None = None
    UPSTREAM_TIMEOUT_SECONDS: float = 30.0
    MOCK_UPSTREAM: bool = True

    ENABLE_ML_SCANNER: bool = False
    ML_SCANNER_MODEL: str = "protectai/deberta-v3-base-prompt-injection-v2"
    POLICY_FILE_PATH: str = _DEFAULT_POLICY_PATH

    AUDIT_GENESIS_HASH: str = "0" * 64

    CORS_ORIGINS: list[str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20

    @field_validator("AUDIT_GENESIS_HASH")
    @classmethod
    def validate_genesis_hash(cls, value: str) -> str:
        """Ensure AUDIT_GENESIS_HASH is a valid 64-character SHA-256 hex digest."""
        cleaned = value.strip().lower()
        if not _SHA256_HEX_RE.match(cleaned):
            raise ValueError(
                "AUDIT_GENESIS_HASH must be a 64-character hexadecimal SHA-256 string."
            )
        return cleaned


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


settings = get_settings()
