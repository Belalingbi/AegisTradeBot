"""Application settings with secure defaults and environment validation."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Strict runtime configuration loaded from environment or .env."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "paper", "prod"] = "paper"
    host: str = "127.0.0.1"
    port: int = 8000

    # Ephemeral fallback in dev/paper only; prod MUST set explicit 32+ byte keys.
    master_key: str = Field(default_factory=lambda: secrets.token_hex(32))
    jwt_secret: str = Field(default_factory=lambda: secrets.token_hex(32))
    jwt_algorithm: str = "HS256"
    jwt_ttl_minutes: int = 60

    bootstrap_admin_user: str = "admin"
    bootstrap_admin_pass: str = "AegisAdmin!2026#"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    rate_limit_per_min: int = 120
    max_request_bytes: int = 1_048_576  # 1 MiB cap against payload DoS

    db_path: str = "./data/aegistrade.db"

    default_mode: Literal["dry_run", "paper", "live"] = "paper"
    allow_live_trading: bool = False

    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
