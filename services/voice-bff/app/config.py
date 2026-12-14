"""Centralized, fail-fast configuration for the IberiaFibra Voice BFF service."""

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
    # Populate os.environ for third-party SDKs (Grafana OpenTelemetry, Google Auth)
    # without overriding real environment variables injected by Cloud Run.
    load_dotenv(_ENV_FILE, override=False)

_PRIVATE_PEM_HEADERS: tuple[str, ...] = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
)
_PUBLIC_PEM_HEADERS: tuple[str, ...] = (
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN RSA PUBLIC KEY-----",
)

def _validate_pem_block(
        value: Any, 
        *, 
        allowed_headers: str | tuple[str, ...], 
        var_name: str
) -> str:
    """Normalize escaped newlines and verify that a PEM key is not a placeholder."""
    if not isinstance(value, str):
        raise ValueError(f"{var_name} must be a PEM-encoded string.")
    cleaned = value.strip().strip('"').strip("'").replace("\\n", "\n").strip()
    if not cleaned:
        raise ValueError(f"{var_name} cannot be empty.")
    if "..." in cleaned or not cleaned.startswith(allowed_headers):
        raise ValueError(
            f"{var_name} contains a placeholder ('...') or lacks header '{allowed_headers}'."
        )
    return cleaned


class Settings(BaseSettings):
    """Validated runtime settings for ``iberiafibra-voice-bff``."""

    model_config = SettingsConfigDict(
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        str_strip_whitespace=True,
    )

    # Zero-trust RS256 operator JWT keys (BFF mints & validates assertions)
    operator_jwt_private_key: str = Field(..., min_length=64)
    operator_jwt_public_key: str = Field(..., min_length=64)

    # GCP, Model Armor & Three-Tier PII Sanitizer
    google_cloud_project: str = Field(default="local-mvp")
    model_armor_location: str = Field(default="europe-west4")
    model_armor_template: str = Field(default="iberiafibra-guardrail")
    enable_model_armor: bool = Field(default=False)

    kms_fpe_key: str = Field(default="")
    dlp_wrapped_key_b64: str = Field(default="")
    enable_remote_dlp: bool = Field(default=False)

    # Downstream ADK orchestrator & Zero-ACW Pub/Sub
    adk_orchestrator_url: str = Field(default="http://localhost:8003")
    use_gcp_iam_tokens: bool = Field(default=False)
    enable_pubsub: bool = Field(default=False)

    # Gemini Live API (Tactical Delegation)
    gemini_api_key: str = Field(default="")
    gemini_live_model: str = Field(default="gemini-3.8-live")
    enable_live_voice: bool = Field(default=True)

    @field_validator("operator_jwt_private_key", mode="before")
    @classmethod
    def _validate_private_pem(cls, value: Any) -> str:
        return _validate_pem_block(
            value,
            allowed_headers=_PRIVATE_PEM_HEADERS,
            var_name="OPERATOR_JWT_PRIVATE_KEY",
        )

    @field_validator("operator_jwt_public_key", mode="before")
    @classmethod
    def _validate_public_pem(cls, value: Any) -> str:
        return _validate_pem_block(
            value,
            allowed_headers=_PUBLIC_PEM_HEADERS,
            var_name="OPERATOR_JWT_PUBLIC_KEY",
        )

    @field_validator("adk_orchestrator_url", mode="after")
    @classmethod
    def _normalize_adk_url(cls, value: str) -> str:
        return value.rstrip("/")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached, validated Settings instance."""
    return Settings()