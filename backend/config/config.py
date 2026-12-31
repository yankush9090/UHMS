"""Centralized configuration management using Pydantic v2 Settings."""

from __future__ import annotations

import json
import os
import re
import ssl
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal, TypeVar
from urllib.parse import quote_plus

from pydantic import Field, ValidationError, computed_field, field_validator, model_validator
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    NoDecode,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from config.tls import TlsConfigurationError, build_client_ssl_context, check_readable_file

_SCHEMA_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_WEAK_PASSWORDS = frozenset({"", "changeme", "password", "admin", "postgres", "guest", "secret"})
WEAK_PASSWORDS = _WEAK_PASSWORDS  # public alias for service-level production guards


# ---------------------------------------------------------------------------------------------------------------
# Local backend env file
#
# `backend/.env` is the ONLY dotenv file the backend reads, and it is located relative to this package, never to
# the current working directory (a root `.env` or a stray `.env` in whatever directory a process was launched from
# is ignored). It exists for local development outside Docker and for Compose interpolation in development.
#
# * `UHMS_ENV_FILE` may point at a different file; if it is set the file MUST exist (no silent fallback).
# * Production never reads any dotenv file: configuration there comes from the process environment and mounted
#   secrets (`UHMS_SECRETS_DIR`). See `_dotenv_allowed()` and `get_settings()`.
# ---------------------------------------------------------------------------------------------------------------
BACKEND_DIR = Path(__file__).resolve().parents[1]
DEFAULT_ENV_FILE = BACKEND_DIR / ".env"
ENV_FILE_OVERRIDE_VAR = "UHMS_ENV_FILE"
_DYNAMIC_ENV_FILE = Path("<uhms-dynamic-env-file>")
_ENV_EXAMPLE_HINT = "Copy backend/.env.example to backend/.env and fill in the values."


class ConfigurationError(RuntimeError):
    """Backend configuration is missing or invalid. The message never contains secret values."""


def resolve_env_file() -> Path | None:
    """Return the dotenv file to read, or None when only the process environment / secrets are used."""
    override = os.environ.get(ENV_FILE_OVERRIDE_VAR, "").strip()
    if override:
        path = Path(override).expanduser()
        if not path.is_file():
            raise ConfigurationError(f"{ENV_FILE_OVERRIDE_VAR} is set to '{override}' but that file does not exist.")
        return path
    return DEFAULT_ENV_FILE if DEFAULT_ENV_FILE.is_file() else None


def _read_dotenv_app_env(path: Path | None) -> str | None:
    """Return the APP_ENV value written in a dotenv file (lower-cased), without loading anything else."""
    if path is None:
        return None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("APP_ENV="):
            return line.split("=", 1)[1].strip().strip("\"'").lower()
    return None


def _dotenv_allowed() -> bool:
    """Production must never depend on (or be influenced by) a dotenv file."""
    return os.environ.get("APP_ENV", "").strip().lower() != "production"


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

    # Optional mounted-secrets directory (Docker/Compose secrets: one file per setting, file name == setting
    # name, case-insensitive). Enabled only when UHMS_SECRETS_DIR is set (production Compose sets it to
    # /run/secrets); unset in development, so local workflows and tests are unaffected.
    # Source precedence (highest first): init kwargs > process environment variables > backend/.env > secret files.
    # In production the dotenv layer is removed (see settings_customise_sources), leaving
    # init kwargs > process environment > secret files.
    # Verified: an environment variable - even an EMPTY one - overrides the secret file, so deployments must
    # NOT also define a secret's name in `environment:`.
    model_config = SettingsConfigDict(
        # Placeholder resolved at construction time by settings_customise_sources (honours UHMS_ENV_FILE and
        # never the working directory). An explicit `_env_file=...` init argument replaces it (tests use None).
        env_file=_DYNAMIC_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        secrets_dir=os.environ.get("UHMS_SECRETS_DIR") or None,
    )

    # Application identity
    APP_NAME: str = "UHMS Platform"
    APP_ENV: Environment = Environment.DEVELOPMENT
    SERVICE_NAME: str = Field(default="base", min_length=1, max_length=63)
    SERVICE_VERSION: str = Field(default="0.1.0", min_length=1)
    API_V1_PREFIX: str = "/api/v1"
    DEBUG: bool = False
    HOST: str = "0.0.0.0"
    # "migrate" marks a one-shot migration container: it keeps every DB-credential check but is not required
    # to hold runtime signing/encryption keys. A "migrate" process can never serve traffic - create_service_app()
    # refuses to build an app from such settings.
    PROCESS_ROLE: Literal["serve", "migrate"] = "serve"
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
    POSTGRES_TLS_ENABLED: bool = False
    POSTGRES_TLS_CA_FILE: str | None = None
    POSTGRES_TLS_CLIENT_CERT_FILE: str | None = None
    POSTGRES_TLS_CLIENT_KEY_FILE: str | None = None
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
    REDIS_TLS_ENABLED: bool = False
    REDIS_TLS_CA_FILE: str | None = None
    REDIS_TLS_CLIENT_CERT_FILE: str | None = None
    REDIS_TLS_CLIENT_KEY_FILE: str | None = None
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
    RABBITMQ_TLS_ENABLED: bool = False
    RABBITMQ_TLS_CA_FILE: str | None = None
    RABBITMQ_TLS_CLIENT_CERT_FILE: str | None = None
    RABBITMQ_TLS_CLIENT_KEY_FILE: str | None = None

    # When true, every enabled datastore connection must use verified TLS (fail closed at startup).
    DATASTORE_TLS_REQUIRED: bool = False
    RABBITMQ_EXCHANGE: str = Field(default="uhms.events", min_length=1)
    RABBITMQ_DLX_EXCHANGE: str = Field(default="uhms.events.dlx", min_length=1)
    RABBITMQ_CONNECT_TIMEOUT: float = Field(default=5.0, gt=0)
    RABBITMQ_MAX_DLQ_REPLAYS: int = Field(default=3, ge=1, le=20)

    # Logging
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"

    # Observability: GET /metrics is OFF by default. When enabled it requires `Authorization: Bearer <token>`
    # (constant-time compare) and is never routed by the gateway or the frontend nginx. Deliver the token as a
    # secret file (`METRICS_BEARER_TOKEN`) in production.
    METRICS_ENABLED: bool = False
    METRICS_BEARER_TOKEN: str | None = Field(default=None, repr=False)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Drop the dotenv layer in production so it can neither supply nor override production values."""
        if cls._FIXED_ENV == Environment.PRODUCTION or not _dotenv_allowed():
            return (init_settings, env_settings, file_secret_settings)
        if getattr(dotenv_settings, "env_file", None) == _DYNAMIC_ENV_FILE:
            dotenv_settings = DotEnvSettingsSource(
                settings_cls,
                env_file=resolve_env_file(),
                env_file_encoding="utf-8",
            )
        return (init_settings, env_settings, dotenv_settings, file_secret_settings)

    _FIXED_ENV: ClassVar[Environment | None] = None
    _FIXED_SERVICE_NAME: ClassVar[str | None] = None
    _FIXED_POSTGRES_SCHEMA: ClassVar[str | None] = None
    # The gateway holds no database connection; its POSTGRES_* fields are inert placeholders.
    _USES_POSTGRES: ClassVar[bool] = True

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

    @field_validator(
        "POSTGRES_TLS_CA_FILE",
        "POSTGRES_TLS_CLIENT_CERT_FILE",
        "POSTGRES_TLS_CLIENT_KEY_FILE",
        "REDIS_TLS_CA_FILE",
        "REDIS_TLS_CLIENT_CERT_FILE",
        "REDIS_TLS_CLIENT_KEY_FILE",
        "RABBITMQ_TLS_CA_FILE",
        "RABBITMQ_TLS_CLIENT_CERT_FILE",
        "RABBITMQ_TLS_CLIENT_KEY_FILE",
        mode="before",
    )
    @classmethod
    def _blank_tls_path_is_unset(cls, value: Any) -> Any:
        """Compose passes unset variables through as empty strings; treat them as 'not configured'."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def _validate_metrics(self) -> BaseServiceSettings:
        """An enabled metrics endpoint must be protected by a strong bearer token (fail closed)."""
        if self.METRICS_ENABLED:
            token = (self.METRICS_BEARER_TOKEN or "").strip()
            if len(token) < 24:
                raise ValueError("METRICS_BEARER_TOKEN (at least 24 characters) is required when METRICS_ENABLED is true.")
        return self

    @model_validator(mode="after")
    def _validate_datastore_tls(self) -> BaseServiceSettings:
        """TLS settings must be complete and usable; when required, every enabled datastore must use TLS."""
        stores = (
            ("POSTGRES", self._USES_POSTGRES, self.POSTGRES_TLS_ENABLED),
            ("REDIS", self.REDIS_ENABLED, self.REDIS_TLS_ENABLED),
            ("RABBITMQ", self.RABBITMQ_ENABLED, self.RABBITMQ_TLS_ENABLED),
        )
        for name, enabled, tls_on in stores:
            if self.DATASTORE_TLS_REQUIRED and enabled and not tls_on:
                raise ValueError(
                    f"{name}_TLS_ENABLED must be true because DATASTORE_TLS_REQUIRED is set."
                )
            if not tls_on:
                continue
            cert = getattr(self, f"{name}_TLS_CLIENT_CERT_FILE")
            key = getattr(self, f"{name}_TLS_CLIENT_KEY_FILE")
            if bool(cert) != bool(key):
                raise ValueError(
                    f"{name}_TLS_CLIENT_CERT_FILE and {name}_TLS_CLIENT_KEY_FILE must be set together."
                )
            try:
                for suffix in ("CA_FILE", "CLIENT_CERT_FILE", "CLIENT_KEY_FILE"):
                    check_readable_file(f"{name}_TLS_{suffix}", getattr(self, f"{name}_TLS_{suffix}"))
            except TlsConfigurationError as exc:
                raise ValueError(str(exc)) from exc
        # URL overrides must agree with the TLS switch (an explicit URL must not silently downgrade).
        if self.REDIS_URL and self.REDIS_ENABLED:
            secure = self.REDIS_URL.lower().startswith("rediss://")
            if (self.REDIS_TLS_ENABLED or self.DATASTORE_TLS_REQUIRED) and not secure:
                raise ValueError("REDIS_URL must use the rediss:// scheme when Redis TLS is enabled or required.")
        if self.RABBITMQ_URL and self.RABBITMQ_ENABLED:
            secure = self.RABBITMQ_URL.lower().startswith("amqps://")
            if (self.RABBITMQ_TLS_ENABLED or self.DATASTORE_TLS_REQUIRED) and not secure:
                raise ValueError("RABBITMQ_URL must use the amqps:// scheme when RabbitMQ TLS is enabled or required.")
        return self

    def postgres_ssl_context(self) -> ssl.SSLContext | None:
        """Verifying TLS context for PostgreSQL (asyncpg ``ssl=``), or None when TLS is disabled."""
        if not self.POSTGRES_TLS_ENABLED:
            return None
        return build_client_ssl_context(
            self.POSTGRES_TLS_CA_FILE, self.POSTGRES_TLS_CLIENT_CERT_FILE, self.POSTGRES_TLS_CLIENT_KEY_FILE
        )

    def rabbitmq_ssl_context(self) -> ssl.SSLContext | None:
        """Verifying TLS context for RabbitMQ (aio-pika ``ssl_context=``), or None when disabled."""
        if not self.RABBITMQ_TLS_ENABLED:
            return None
        return build_client_ssl_context(
            self.RABBITMQ_TLS_CA_FILE, self.RABBITMQ_TLS_CLIENT_CERT_FILE, self.RABBITMQ_TLS_CLIENT_KEY_FILE
        )

    def redis_tls_kwargs(self) -> dict[str, Any]:
        """redis-py keyword arguments enabling verified TLS (empty when disabled)."""
        if not self.REDIS_TLS_ENABLED:
            return {}
        kwargs: dict[str, Any] = {"ssl_cert_reqs": "required", "ssl_check_hostname": True}
        if self.REDIS_TLS_CA_FILE:
            kwargs["ssl_ca_certs"] = self.REDIS_TLS_CA_FILE
        if self.REDIS_TLS_CLIENT_CERT_FILE:
            kwargs["ssl_certfile"] = self.REDIS_TLS_CLIENT_CERT_FILE
            kwargs["ssl_keyfile"] = self.REDIS_TLS_CLIENT_KEY_FILE
        return kwargs

    @model_validator(mode="after")
    def _validate_environment_policies(self) -> BaseServiceSettings:
        """Enforce environment-specific security and configuration invariants."""
        if self.APP_ENV == Environment.PRODUCTION:
            if self.DEBUG:
                raise ValueError("DEBUG must be false in production.")
            if "*" in self.CORS_ORIGINS and self.CORS_ALLOW_CREDENTIALS:
                raise ValueError("Wildcard CORS_ORIGINS cannot be used with credentials in production.")
            secrets_dir = self.model_config.get("secrets_dir")
            if secrets_dir and not os.path.isdir(str(secrets_dir)):
                # pydantic-settings only warns about a missing directory; in production that would silently
                # drop every file-based secret, so fail closed.
                raise ValueError(f"UHMS_SECRETS_DIR is set but '{secrets_dir}' is not a directory.")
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
        scheme = "rediss" if self.REDIS_TLS_ENABLED else "redis"
        return f"{scheme}://{auth}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rabbitmq_connection_url(self) -> str:
        """Return AMQP connection URL."""
        if self.RABBITMQ_URL:
            return self.RABBITMQ_URL
        user = quote_plus(self.RABBITMQ_USER)
        password = quote_plus(self.RABBITMQ_PASSWORD)
        vhost = quote_plus(self.RABBITMQ_VHOST.lstrip("/")) if self.RABBITMQ_VHOST != "/" else ""
        scheme = "amqps" if self.RABBITMQ_TLS_ENABLED else "amqp"
        return f"{scheme}://{user}:{password}@{self.RABBITMQ_HOST}:{self.RABBITMQ_PORT}/{vhost}"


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


_S = TypeVar("_S", bound=BaseServiceSettings)


def _describe_source() -> str:
    try:
        env_file = resolve_env_file()
    except ConfigurationError:
        env_file = None
    if not _dotenv_allowed():
        return "process environment and mounted secrets (APP_ENV=production: no dotenv file is read)"
    if env_file is None:
        return f"process environment only (no env file at {DEFAULT_ENV_FILE}; {_ENV_EXAMPLE_HINT})"
    return f"process environment, then {env_file}"


def load_settings(settings_cls: type[_S], /, **overrides: Any) -> _S:
    """Instantiate ``settings_cls``; turn validation failures into one clear, secret-free ConfigurationError."""
    try:
        return settings_cls(**overrides)
    except ValidationError as exc:
        lines = []
        for err in exc.errors(include_input=False, include_url=False):
            name = ".".join(str(part) for part in err["loc"]) or "<settings>"
            kind = "missing (required, no default)" if err["type"] == "missing" else err["msg"]
            lines.append(f"  - {name}: {kind}")
        raise ConfigurationError(
            f"Invalid {settings_cls.__name__} configuration. Sources: {_describe_source()}.\n"
            + "\n".join(lines)
            + "\nNo unsafe default is substituted for these. "
            + (
                _ENV_EXAMPLE_HINT
                if _dotenv_allowed()
                else "Provide them through the process environment or Docker secrets (UHMS_SECRETS_DIR)."
            )
        ) from exc


@lru_cache(maxsize=8)
def get_settings(
    service_name: str | None = None,
    postgres_schema: str | None = None,
) -> BaseServiceSettings:
    """Load, validate, and cache settings for the requested service."""
    if resolve_env_file() is not None and "APP_ENV" not in os.environ and _dotenv_allowed():
        # APP_ENV decides which sources are trusted, so it may not be supplied by the dotenv file alone
        # when that file says "production".
        probe_env = _read_dotenv_app_env(resolve_env_file())
        if probe_env == Environment.PRODUCTION:
            raise ConfigurationError(
                "APP_ENV=production was found only in a dotenv file. Production must receive APP_ENV and every "
                "secret from the process environment / mounted secrets; a dotenv file is never used in production."
            )
    probe = load_settings(BaseServiceSettings)
    settings_cls = _ENV_CLASS_MAP.get(probe.APP_ENV, BaseServiceSettings)
    overrides: dict[str, Any] = {}
    if service_name:
        overrides["SERVICE_NAME"] = service_name
    if postgres_schema:
        overrides["POSTGRES_SCHEMA"] = postgres_schema
    return load_settings(settings_cls, **overrides)


def clear_settings_cache() -> None:
    """Clear cached settings instances (primarily for tests)."""
    get_settings.cache_clear()
