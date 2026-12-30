"""Application settings with secure defaults and environment validation."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_PLACEHOLDER_PREFIXES = ("CHANGE_ME", "CHANGEME")
_DEFAULT_ADMIN_PASSWORDS = {"AegisAdmin!2026#", "ChangeMe!StrongPassword2026#"}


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
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_ttl_minutes: int = 60

    bootstrap_admin_user: str = "admin"
    bootstrap_admin_pass: str = "AegisAdmin!2026#"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    rate_limit_per_min: int = 120
    max_request_bytes: int = 1_048_576  # 1 MiB cap against payload DoS

    db_path: str = "./data/aegistrade.db"

    default_mode: Literal["dry_run", "paper", "live"] = "paper"
    allow_live_trading: bool = False

    @model_validator(mode="after")
    def _validate_production_security(self) -> "Settings":
        if self.env == "prod" or self.allow_live_trading or self.default_mode == "live":
            for field_name in ("master_key", "jwt_secret"):
                val = getattr(self, field_name)
                if field_name not in self.model_fields_set:
                    raise ValueError(
                        f"AEGIS_{field_name.upper()} must be explicitly configured for prod/live trading"
                    )
                if len(val) < 32 or val.upper().startswith(_PLACEHOLDER_PREFIXES):
                    raise ValueError(
                        f"AEGIS_{field_name.upper()} must be a strong non-placeholder secret (>= 32 chars) for prod/live trading"
                    )
            if self.bootstrap_admin_pass in _DEFAULT_ADMIN_PASSWORDS or self.bootstrap_admin_pass.upper().startswith(
                _PLACEHOLDER_PREFIXES
            ):
                raise ValueError(
                    "AEGIS_BOOTSTRAP_ADMIN_PASS must be changed from default/placeholder values for prod/live trading"
                )
        return self

    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
