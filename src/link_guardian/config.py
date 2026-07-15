"""Application configuration loaded from environment variables."""

import json
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from link_guardian import __version__
from link_guardian.observability.logging import LogFormat, LogLevel


def _default_scoring_weights() -> dict[str, int]:
    return {
        "at_sign_present": 5,
        "brand_lookalike": 20,
        "encoded_delimiters": 10,
        "https": -5,
        "https_downgrade": 20,
        "ip_literal": 25,
        "known_url_shortener": 15,
        "long_url": 10,
        "many_query_params": 10,
        "many_subdomains": 10,
        "mixed_scripts": 20,
        "nested_url_parameter": 20,
        "network_unavailable": 0,
        "non_standard_port": 10,
        "plain_http": 15,
        "punycode": 20,
        "redirects": 3,
        "reputation_flagged": 60,
        "ssrf_blocked": 35,
        "suspicious_terms": 10,
    }


def _default_scoring_caps() -> dict[str, int]:
    return {
        "redirects": 15,
        "suspicious_terms": 20,
    }


class Settings(BaseSettings):
    """Validated runtime settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="LINK_GUARDIAN_",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "Link Guardian"
    log_level: LogLevel = "INFO"
    log_format: LogFormat = "json"
    database_url: str = Field(
        default="sqlite+aiosqlite:///./link_guardian.db",
        validation_alias=AliasChoices("DATABASE_URL", "LINK_GUARDIAN_DATABASE_URL"),
    )
    reputation_provider: Literal["mock", "urlhaus", "disabled"] = "mock"
    urlhaus_auth_key: SecretStr | None = None
    urlhaus_api_url: str = "https://urlhaus-api.abuse.ch/v1/url/"
    urlhaus_timeout_seconds: float = Field(default=3.0, gt=0, le=10)
    request_timeout_seconds: float = Field(default=3.0, gt=0, le=10)
    dns_lifetime_seconds: float = Field(default=2.0, gt=0, le=10)
    max_redirects: int = Field(default=5, ge=0, le=10)
    max_url_length: int = Field(default=2048, ge=256, le=8192)
    lexical_long_url_threshold: int = Field(default=150, ge=64, le=8192)
    lexical_many_subdomains_threshold: int = Field(default=3, ge=1, le=20)
    lexical_many_query_params_threshold: int = Field(default=6, ge=1, le=100)
    lexical_shorteners: tuple[str, ...] = (
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
    )
    lexical_keywords: tuple[str, ...] = (
        "account",
        "login",
        "secure",
        "update",
        "verify",
        "wallet",
    )
    lexical_brands: tuple[str, ...] = ("apple", "google", "microsoft", "paypal")
    scoring_weights: dict[str, int] = Field(default_factory=_default_scoring_weights)
    scoring_caps: dict[str, int] = Field(default_factory=_default_scoring_caps)
    scoring_default_finding_cap: int = Field(default=40, ge=0, le=100)
    scoring_caution_threshold: int = Field(default=15, ge=0, le=100)
    scoring_suspicious_threshold: int = Field(default=35, ge=0, le=100)
    scoring_high_risk_threshold: int = Field(default=70, ge=0, le=100)
    scoring_confirmed_malicious_score: int = Field(default=100, ge=0, le=100)
    scoring_trusted_reputation_providers: Annotated[tuple[str, ...], NoDecode] = ("mock",)
    user_agent: str = f"link-guardian/{__version__}"

    @field_validator("scoring_trusted_reputation_providers", mode="before")
    @classmethod
    def _parse_trusted_reputation_providers(cls, value: object) -> object:
        """Accept one provider, CSV, or the legacy JSON list syntax."""

        if not isinstance(value, str):
            return value
        stripped = value.strip()
        if stripped.startswith("["):
            return json.loads(stripped)
        return tuple(item.strip() for item in stripped.split(",") if item.strip())

    @field_validator("urlhaus_auth_key", mode="before")
    @classmethod
    def _empty_urlhaus_key_is_missing(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("urlhaus_api_url")
    @classmethod
    def _require_official_urlhaus_endpoint(cls, value: str) -> str:
        official_endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        if value != official_endpoint:
            raise ValueError("URLhaus API URL must be the official URL lookup endpoint.")
        return value

    @model_validator(mode="after")
    def _require_urlhaus_key(self) -> "Settings":
        if self.reputation_provider == "urlhaus" and self.urlhaus_auth_key is None:
            raise ValueError(
                "URLhaus mode requires LINK_GUARDIAN_URLHAUS_AUTH_KEY; "
                "set it in .env or select mock/disabled mode."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide immutable settings instance."""

    return Settings()


def get_database_url() -> str:
    """Load the canonical database URL for application and migration processes."""

    return Settings().database_url
