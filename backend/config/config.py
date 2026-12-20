"""Centralized configuration management using Pydantic v2 Settings."""

from __future__ import annotations

import json
import re
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Any, ClassVar
from urllib.parse import quote_plus

from pydantic import Field, computed_field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_SCHEMA_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_WEAK_PASSWORDS = frozenset({"", "changeme", "password", "admin", "postgres", "guest", "secret"})


class Environment(StrEnum):
    """Supported deployment environments."""

    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


def _parse_csv_or_json_list(value: Any) -> list[str]:
    """Parse comma-separated strings or JSON arrays into a list of stripped strings."""
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("Expected a JSON array.")
            return [str(item).strip() for item in parsed if str(item).strip()]
        return [item.strip() for item in raw.split(",") if item.strip()]
    raise ValueError("Value must be a list or comma-separated string.")


class BaseServiceSettings(BaseSettings):
    """Base configuration shared across all UHMS microservices."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application identity
    APP_NAME: str = "UHMS Platform"
    APP_ENV: Environment = Environment.DEVELOPMENT
    SERVICE_NAME: str = Field(default="base", min_length=1, max_length=63)
    SERVICE_VERSION: str = Field(default="0.1.0", min_length=1)
    API_V1_PREFIX: str = "/api/v1"
    DEBUG: bool = False
    HOST: str = "0.0.0.0"
    PORT: int = Field(default=8000, ge=1, le=65535)

    # CORS
    CORS_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://localhost:5173"]
    )
    CORS_ALLOW_CREDENTIALS: bool = True
    CORS_ALLOW_METHODS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    )
    CORS_ALLOW_HEADERS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["Authorization", "Content-Type", "X-Correlation-ID"]
    )

    # PostgreSQL (shared cluster, schema-per-service)
    POSTGRES_HOST: str = Field(default="localhost", min_length=1)
    POSTGRES_PORT: int = Field(default=5432, ge=1, le=65535)
    POSTGRES_USER: str = Field(default=..., min_length=1)
    POSTGRES_PASSWORD: str = Field(default=..., min_length=1)
    POSTGRES_DB: str = Field(default=..., min_length=1)
    POSTGRES_SCHEMA: str = Field(default="base", min_length=1)
    DATABASE_URL: str | None = None
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, le=100)
    DB_POOL_TIMEOUT: int = Field(default=30, ge=1, le=300)
    DB_POOL_RECYCLE: int = Field(default=1800, ge=60)
    DB_ECHO: bool = False

    # Redis
    REDIS_ENABLED: bool = True
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = Field(default=6379, ge=1, le=65535)
    REDIS_DB: int = Field(default=0, ge=0, le=15)
    REDIS_PASSWORD: str | None = None
    REDIS_URL: str | None = None
    REDIS_CONNECT_TIMEOUT: float = Field(default=3.0, gt=0)
    REDIS_SOCKET_TIMEOUT: float = Field(default=3.0, gt=0)

    # RabbitMQ
    RABBITMQ_ENABLED: bool = True
    RABBITMQ_HOST: str = "localhost"
    RABBITMQ_PORT: int = Field(default=5672, ge=1, le=65535)
    RABBITMQ_USER: str = "guest"
    RABBITMQ_PASSWORD: str = "guest"
    RABBITMQ_VHOST: str = "/"
    RABBITMQ_URL: str | None = None
    RABBITMQ_EXCHANGE: str = Field(default="uhms.events", min_length=1)
    RABBITMQ_DLX_EXCHANGE: str = Field(default="uhms.events.dlx", min_length=1)
    RABBITMQ_CONNECT_TIMEOUT: float = Field(default=5.0, gt=0)
    RABBITMQ_MAX_DLQ_REPLAYS: int = Field(default=3, ge=1, le=20)

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    _FIXED_ENV: ClassVar[Environment | None] = None
    _FIXED_SERVICE_NAME: ClassVar[str | None] = None
    _FIXED_POSTGRES_SCHEMA: ClassVar[str | None] = None

    @model_validator(mode="before")
    @classmethod
    def _apply_fixed_environment(cls, data: Any) -> Any:
        """Keep explicit environment/service subclasses bound to their identity."""
        if isinstance(data, dict):
            if cls._FIXED_ENV is not None:
                data["APP_ENV"] = cls._FIXED_ENV
            if cls._FIXED_SERVICE_NAME is not None:
                data["SERVICE_NAME"] = cls._FIXED_SERVICE_NAME
            if cls._FIXED_POSTGRES_SCHEMA is not None:
                data["POSTGRES_SCHEMA"] = cls._FIXED_POSTGRES_SCHEMA
        return data

    @field_validator("CORS_ORIGINS", "CORS_ALLOW_METHODS", "CORS_ALLOW_HEADERS", mode="before")
    @classmethod
    def _validate_list_field(cls, value: Any) -> list[str]:
        return _parse_csv_or_json_list(value)

    @field_validator("API_V1_PREFIX")
    @classmethod
    def _validate_api_prefix(cls, value: str) -> str:
        cleaned = "/" + value.strip("/")
        if cleaned == "/":
            raise ValueError("API_V1_PREFIX must not be root '/'.")
        return cleaned

    @field_validator("POSTGRES_SCHEMA")
    @classmethod
    def _validate_schema_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SCHEMA_NAME_RE.match(cleaned):
            raise ValueError(
                "POSTGRES_SCHEMA must be a valid lowercase PostgreSQL identifier "
                "(letters, digits, underscores, starting with a letter)."
            )
        return cleaned

    @field_validator("LOG_LEVEL")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"Unsupported LOG_LEVEL: {value}")
        return level

    @field_validator("LOG_FORMAT")
    @classmethod
    def _validate_log_format(cls, value: str) -> str:
        fmt = value.strip().lower()
        if fmt not in {"json", "console"}:
            raise ValueError("LOG_FORMAT must be 'json' or 'console'.")
        return fmt

    @model_validator(mode="after")
    def _validate_environment_policies(self) -> BaseServiceSettings:
        """Enforce environment-specific security and configuration invariants."""
        if self.APP_ENV == Environment.PRODUCTION:
            if self.DEBUG:
                raise ValueError("DEBUG must be false in production.")
            if "*" in self.CORS_ORIGINS and self.CORS_ALLOW_CREDENTIALS:
                raise ValueError("Wildcard CORS_ORIGINS cannot be used with credentials in production.")
            if self.POSTGRES_PASSWORD.strip().lower() in _WEAK_PASSWORDS:
                raise ValueError("Weak POSTGRES_PASSWORD is not permitted in production.")
            if self.RABBITMQ_ENABLED and self.RABBITMQ_PASSWORD.strip().lower() in _WEAK_PASSWORDS:
                raise ValueError("Weak RABBITMQ_PASSWORD is not permitted in production.")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sqlalchemy_database_uri(self) -> str:
        """Return async SQLAlchemy PostgreSQL DSN."""
        if self.DATABASE_URL:
            return self.DATABASE_URL
        user = quote_plus(self.POSTGRES_USER)
        password = quote_plus(self.POSTGRES_PASSWORD)
        return (
            f"postgresql+asyncpg://{user}:{password}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def redis_connection_url(self) -> str:
        """Return Redis connection URL."""
        if self.REDIS_URL:
            return self.REDIS_URL
        auth = f":{quote_plus(self.REDIS_PASSWORD)}@" if self.REDIS_PASSWORD else ""
        return f"redis://{auth}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rabbitmq_connection_url(self) -> str:
        """Return AMQP connection URL."""
        if self.RABBITMQ_URL:
            return self.RABBITMQ_URL
        user = quote_plus(self.RABBITMQ_USER)
        password = quote_plus(self.RABBITMQ_PASSWORD)
        vhost = quote_plus(self.RABBITMQ_VHOST.lstrip("/")) if self.RABBITMQ_VHOST != "/" else ""
        return f"amqp://{user}:{password}@{self.RABBITMQ_HOST}:{self.RABBITMQ_PORT}/{vhost}"


class DevelopmentSettings(BaseServiceSettings):
    """Development environment defaults."""

    _FIXED_ENV: ClassVar[Environment] = Environment.DEVELOPMENT
    APP_ENV: Environment = Environment.DEVELOPMENT
    DEBUG: bool = True
    LOG_LEVEL: str = "DEBUG"


class TestingSettings(BaseServiceSettings):
    """Testing environment defaults."""

    _FIXED_ENV: ClassVar[Environment] = Environment.TESTING
    APP_ENV: Environment = Environment.TESTING
    DEBUG: bool = True
    LOG_LEVEL: str = "WARNING"


class ProductionSettings(BaseServiceSettings):
    """Production environment defaults."""

    _FIXED_ENV: ClassVar[Environment] = Environment.PRODUCTION
    APP_ENV: Environment = Environment.PRODUCTION
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"


_ENV_CLASS_MAP: dict[Environment, type[BaseServiceSettings]] = {
    Environment.DEVELOPMENT: DevelopmentSettings,
    Environment.TESTING: TestingSettings,
    Environment.PRODUCTION: ProductionSettings,
}


@lru_cache(maxsize=8)
def get_settings(
    service_name: str | None = None,
    postgres_schema: str | None = None,
) -> BaseServiceSettings:
    """Load, validate, and cache settings for the requested service."""
    probe = BaseServiceSettings()
    settings_cls = _ENV_CLASS_MAP.get(probe.APP_ENV, BaseServiceSettings)
    overrides: dict[str, Any] = {}
    if service_name:
        overrides["SERVICE_NAME"] = service_name
    if postgres_schema:
        overrides["POSTGRES_SCHEMA"] = postgres_schema
    return settings_cls(**overrides)


def clear_settings_cache() -> None:
    """Clear cached settings instances (primarily for tests)."""
    get_settings.cache_clear()
