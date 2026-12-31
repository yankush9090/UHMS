"""Configuration settings for the UHMS Platform Management (`platform`) service."""

from __future__ import annotations

from functools import lru_cache
from typing import ClassVar

from pydantic import Field, field_validator, model_validator

from common.security import (
    ServiceKeyBinding,
    generate_ed25519_keypair,
    parse_service_key_registry,
)
from config.config import WEAK_PASSWORDS, BaseServiceSettings, Environment, load_settings

_MIN_PRODUCTION_DB_PASSWORD_LENGTH = 12
# Development placeholders shipped in docker-compose.yml / .env.example must never reach production.
_PLACEHOLDER_MARKERS = ("change_me", "changeme", "dev_password", "example", "placeholder", "not-a-secret")


def _require_production_db_password(name: str, value: str | None) -> str:
    """Return a validated production DB role password or raise. Never generates or substitutes a value."""
    if value is None or not value.strip():
        raise ValueError(f"{name} is required in production.")
    lowered = value.strip().lower()
    if lowered in WEAK_PASSWORDS:
        raise ValueError(f"Weak {name} is not permitted in production.")
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        raise ValueError(f"{name} looks like a development placeholder and is not permitted in production.")
    if len(value) < _MIN_PRODUCTION_DB_PASSWORD_LENGTH:
        raise ValueError(f"{name} must be at least {_MIN_PRODUCTION_DB_PASSWORD_LENGTH} characters in production.")
    return value


class PlatformSettings(BaseServiceSettings):
    """Platform control-plane microservice configuration extending centralized UHMS settings."""

    _FIXED_SERVICE_NAME: ClassVar[str] = "platform"
    _FIXED_POSTGRES_SCHEMA: ClassVar[str] = "platform"

    SERVICE_NAME: str = "platform"
    POSTGRES_SCHEMA: str = "platform"

    # Dedicated migration connection (never used by runtime/internal pools).
    MIGRATION_DATABASE_URL: str | None = None
    PLATFORM_RUNTIME_DB_USER: str = Field(default="svc_platform_runtime", min_length=1)
    PLATFORM_RUNTIME_DB_PASSWORD: str | None = None
    PLATFORM_INTERNAL_DB_USER: str = Field(default="svc_platform_internal", min_length=1)
    PLATFORM_INTERNAL_DB_PASSWORD: str | None = None
    INTERNAL_DB_POOL_SIZE: int = Field(default=5, ge=1, le=50)
    INTERNAL_DB_MAX_OVERFLOW: int = Field(default=5, ge=0, le=50)

    # Service-to-service cryptographic identity verification
    SERVICE_TOKEN_ISSUER: str = Field(default="uhms-service", min_length=1)
    ACTOR_ASSERTION_ISSUER: str = Field(default="uhms-gateway", min_length=1)
    SERVICE_KEY_ID: str = Field(default="svc-platform-v1", min_length=1)
    SERVICE_PRIVATE_KEY_PEM: str | None = None
    SERVICE_PUBLIC_KEYS_JSON: str | None = None

    # Downstream UHMS service URLs
    AUTH_SERVICE_URL: str = Field(default="http://auth-service:8000", min_length=1)
    TENANT_SERVICE_URL: str = Field(default="http://tenant-service:8000", min_length=1)
    AUTHORIZATION_SERVICE_URL: str = Field(default="http://authorization-service:8000", min_length=1)

    # MFA freshness, entitlement caching & quota governance defaults
    AUTH_MFA_FRESHNESS_SECONDS: int = Field(default=900, ge=60, le=3600)
    PLATFORM_ENTITLEMENT_CACHE_TTL_SECONDS: int = Field(default=300, ge=10, le=900)
    PLATFORM_SETTINGS_CACHE_TTL_SECONDS: int = Field(default=300, ge=10, le=900)

    # Background worker configuration
    PLATFORM_CONSUMER_QUEUE_NAME: str = Field(default="platform.domain_events", min_length=1)
    PLATFORM_ALLOWED_REPLAY_QUEUES: tuple[str, ...] = ()
    PLATFORM_CONSUMER_BINDING_KEYS: tuple[str, ...] = (
        "auth.user.status_changed.v1",
        "tenant.hospital.registered.v1",
        "tenant.hospital.lifecycle_changed.v1",
        "tenant.hospital.settings_updated.v1",
        "tenant.branch.created.v1",
        "tenant.branch.updated.v1",
        "tenant.membership.granted.v1",
        "tenant.membership.updated.v1",
        "tenant.membership.revoked.v1",
        "authorization.rollout.updated.v1",
    )
    PLATFORM_OUTBOX_POLL_INTERVAL_SECONDS: float = Field(default=2.0, ge=0.05, le=60.0)
    PLATFORM_CONSUMER_RETRY_DELAY_SECONDS: float = Field(default=5.0, ge=0.05, le=60.0)
    PLATFORM_CONSUMER_PREFETCH_COUNT: int = Field(default=10, ge=1, le=200)
    PLATFORM_WORKER_HEARTBEAT_TIMEOUT_SECONDS: float = Field(default=30.0, ge=0.1, le=300.0)

    @field_validator("SERVICE_PRIVATE_KEY_PEM", mode="before")
    @classmethod
    def _unescape_pem(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.replace("\\n", "\n").strip() or None
        return value

    @field_validator("AUTH_SERVICE_URL", "TENANT_SERVICE_URL", "AUTHORIZATION_SERVICE_URL")
    @classmethod
    def _validate_service_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("Internal service URL must start with 'http://' or 'https://'.")
        return cleaned

    def allowed_replay_queues(self) -> frozenset[str]:
        """Return explicit allowlist of platform work queues eligible for DLQ replay."""
        candidates = (self.PLATFORM_CONSUMER_QUEUE_NAME, *self.PLATFORM_ALLOWED_REPLAY_QUEUES)
        return frozenset(
            q.strip()
            for q in candidates
            if q and q.strip() and not q.strip().endswith((".dlq", ".quarantine"))
        )

    @model_validator(mode="after")
    def _validate_platform_security(self) -> PlatformSettings:
        if self.PLATFORM_RUNTIME_DB_USER == self.PLATFORM_INTERNAL_DB_USER:
            raise ValueError("PLATFORM_RUNTIME_DB_USER and PLATFORM_INTERNAL_DB_USER must be distinct roles.")
        if self.APP_ENV == Environment.PRODUCTION:
            if self.PROCESS_ROLE == "serve":  # migrate-only containers hold no service identity keys
                if not self.SERVICE_PRIVATE_KEY_PEM:
                    raise ValueError("SERVICE_PRIVATE_KEY_PEM is required in production.")
                if not self.SERVICE_PUBLIC_KEYS_JSON:
                    raise ValueError("SERVICE_PUBLIC_KEYS_JSON is required in production.")
            # Role credentials are validated for serving AND migration processes (migrations create the roles).
            runtime_pw = _require_production_db_password("PLATFORM_RUNTIME_DB_PASSWORD", self.PLATFORM_RUNTIME_DB_PASSWORD)
            internal_pw = _require_production_db_password("PLATFORM_INTERNAL_DB_PASSWORD", self.PLATFORM_INTERNAL_DB_PASSWORD)
            if runtime_pw == internal_pw:
                raise ValueError("Platform runtime and internal DB passwords must be distinct in production.")
        elif not self.SERVICE_PRIVATE_KEY_PEM:
            priv_pem, _ = generate_ed25519_keypair()
            self.SERVICE_PRIVATE_KEY_PEM = priv_pem
        return self

    def parsed_service_public_keys(self) -> tuple[dict[str, object], dict[str, ServiceKeyBinding]]:
        """Parse trusted internal service public keys and key bindings."""
        return parse_service_key_registry(self.SERVICE_PUBLIC_KEYS_JSON)


@lru_cache(maxsize=4)
def get_platform_settings() -> PlatformSettings:
    """Return cached PlatformSettings."""
    return load_settings(PlatformSettings, SERVICE_NAME="platform", POSTGRES_SCHEMA="platform")
