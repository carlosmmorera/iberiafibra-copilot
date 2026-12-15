"""Centralized, fail-fast configuration for the IberiaFibra FastMCP server."""

from functools import lru_cache
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _discover_env_file() -> Path | None:
    """Locate the nearest .env file walking up from CWD and this module's monorepo tree."""
    search_roots = [Path.cwd().resolve(), *Path(__file__).resolve().parents]
    seen: set[Path] = set()
    for directory in search_roots:
        if directory in seen:
            continue
        seen.add(directory)
        candidate = directory / ".env"
        if candidate.is_file():
            return candidate
    return None


_ENV_FILE = _discover_env_file()
if _ENV_FILE is not None:
    load_dotenv(_ENV_FILE, override=False)


class Settings(BaseSettings):
    """Validated runtime settings for ``iberiafibra-mcp-suite``."""

    model_config = SettingsConfigDict(
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        str_strip_whitespace=True,
    )

    # Server network binding
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8001, ge=1, le=65535)

    # Zero-trust operator authentication
    operator_jwt_public_key: str = Field(..., min_length=64)

    # GCP / Three-tier PII sanitizer
    google_cloud_project: str = Field(default="local-mvp")
    kms_fpe_key: str = Field(default="")
    dlp_wrapped_key_b64: str = Field(default="")
    enable_remote_dlp: bool = Field(default=False)

    # Downstream ML & CRM integrations
    churn_ml_url: str = Field(default="")
    sf_my_domain: str = Field(default="")
    sf_agent_id: str = Field(default="")
    sf_client_id: str = Field(default="")
    sf_client_secret: str = Field(default="")

    @field_validator("operator_jwt_public_key", mode="before")
    @classmethod
    def _normalize_and_validate_pem(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("OPERATOR_JWT_PUBLIC_KEY must be a PEM-encoded string.")
        cleaned = value.strip().strip('"').strip("'").replace("\\n", "\n").strip()
        if not cleaned:
            raise ValueError("OPERATOR_JWT_PUBLIC_KEY cannot be empty.")
        if "..." in cleaned or not cleaned.startswith("-----BEGIN PUBLIC KEY-----"):
            raise ValueError(
                "OPERATOR_JWT_PUBLIC_KEY contains a placeholder ('...') or lacks a valid PEM header"
            )
        return cleaned

    @field_validator("churn_ml_url", mode="after")
    @classmethod
    def _normalize_url(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("sf_my_domain", mode="after")
    @classmethod
    def _normalize_sf_domain(cls, value: str) -> str:
        cleaned = value.removeprefix("https://").removeprefix("http://").split("/")[0].rstrip("/")
        if cleaned.endswith(".lightning.force.com"):
            cleaned = cleaned.replace(".lightning.force.com", ".my.salesforce.com")
        return cleaned

    @property
    def salesforce_configured(self) -> bool:
        return all([self.sf_my_domain, self.sf_client_id, self.sf_client_secret])


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached, validated Settings instance."""
    return Settings()
