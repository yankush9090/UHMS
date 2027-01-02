"""Configuration settings for the UHMS Authorization & Access Control (`authorization`) service."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import ClassVar

from pydantic import Field, field_validator, model_validator

from common.security import (
    generate_ed25519_keypair,
    parse_service_key_registry,
)
from config.config import BaseServiceSettings, Environment, load_settings


class AuthorizationSettings(BaseServiceSettings):
    """Authorization microservice configuration extending centralized UHMS settings."""

    _FIXED_SERVICE_NAME: ClassVar[str] = "authorization"
    _FIXED_POSTGRES_SCHEMA: ClassVar[str] = "authorization"

    SERVICE_NAME: str = "authorization"
    POSTGRES_SCHEMA: str = "authorization"

    # Dedicated migration connection (never used by runtime/internal pools).
    MIGRATION_DATABASE_URL: str | None = None
    AUTHZ_RUNTIME_DB_USER: str = Field(default="svc_authz_runtime", min_length=1)
    AUTHZ_RUNTIME_DB_PASSWORD: str | None = None
    AUTHZ_INTERNAL_DB_USER: str = Field(default="svc_authz_internal", min_length=1)
    AUTHZ_INTERNAL_DB_PASSWORD: str | None = None
    AUTHZ_PLATFORM_DB_USER: str = Field(default="svc_authz_platform", min_length=1)
    AUTHZ_PLATFORM_DB_PASSWORD: str | None = None
    INTERNAL_DB_POOL_SIZE: int = Field(default=5, ge=1, le=50)
    INTERNAL_DB_MAX_OVERFLOW: int = Field(default=5, ge=0, le=50)

    # Service-to-service cryptographic identity verification
    SERVICE_TOKEN_ISSUER: str = Field(default="uhms-service", min_length=1)
    ACTOR_ASSERTION_ISSUER: str = Field(default="uhms-gateway", min_length=1)
    SERVICE_KEY_ID: str = Field(default="svc-authorization-v1", min_length=1)
    SERVICE_PRIVATE_KEY_PEM: str | None = None
    SERVICE_PUBLIC_KEYS_JSON: str | None = None

    # Tenant scope verification & cache policy bounds
    TENANT_SERVICE_URL: str = Field(default="http://tenant-service:8000", min_length=1)
    AUTHZ_CACHE_TTL_SECONDS: int = Field(default=300, ge=10, le=900)
    AUTHZ_MAX_BREAK_GLASS_MINUTES: int = Field(default=240, ge=5, le=240)
    AUTHZ_LOG_ROUTINE_ALLOWS: bool = False
    AUTHZ_MAX_CUSTOM_ROLES_PER_TENANT: int = Field(default=100, ge=1, le=1000)

    # Background worker tuning (overridable for integration isolation & operations)
    AUTHZ_CONSUMER_QUEUE_NAME: str = Field(default="authorization.domain_events", min_length=1)
    AUTHZ_ALLOWED_REPLAY_QUEUES: tuple[str, ...] = ()
    AUTHZ_CONSUMER_BINDING_KEYS: tuple[str, ...] = (
        "auth.user.status_changed.v1",
        "tenant.hospital.registered.v1",
        "tenant.hospital.lifecycle_changed.v1",
        "tenant.branch.updated.v1",
        "tenant.membership.granted.v1",
        "tenant.membership.updated.v1",
        "tenant.membership.revoked.v1",
    )
    AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS: float = Field(default=2.0, ge=0.05, le=60.0)
    AUTHZ_CONSUMER_RETRY_DELAY_SECONDS: float = Field(default=5.0, ge=0.05, le=60.0)
    AUTHZ_CONSUMER_PREFETCH_COUNT: int = Field(default=10, ge=1, le=200)
    AUTHZ_WORKER_HEARTBEAT_TIMEOUT_SECONDS: float = Field(default=30.0, ge=0.1, le=300.0)

    @field_validator("SERVICE_PRIVATE_KEY_PEM", mode="before")
    @classmethod
    def _unescape_pem(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.replace("\\n", "\n").strip() or None
        return value

    @field_validator("TENANT_SERVICE_URL")
    @classmethod
    def _validate_tenant_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("TENANT_SERVICE_URL must start with 'http://' or 'https://'.")
        return cleaned

    def allowed_replay_queues(self) -> frozenset[str]:
        """Return explicit allowlist of authorization work queues eligible for DLQ replay."""
        candidates = (self.AUTHZ_CONSUMER_QUEUE_NAME, *self.AUTHZ_ALLOWED_REPLAY_QUEUES)
        return frozenset(
            q.strip()
            for q in candidates
            if q and q.strip() and not q.strip().endswith((".dlq", ".quarantine"))
        )

    @model_validator(mode="after")
    def _validate_authz_security(self) -> AuthorizationSettings:
        if len({self.AUTHZ_RUNTIME_DB_USER, self.AUTHZ_INTERNAL_DB_USER, self.AUTHZ_PLATFORM_DB_USER}) < 3:
            raise ValueError("AUTHZ_RUNTIME_DB_USER, AUTHZ_INTERNAL_DB_USER, and AUTHZ_PLATFORM_DB_USER must be distinct roles.")
        if self.APP_ENV == Environment.PRODUCTION:
            if self.PROCESS_ROLE == "serve":  # migrate-only containers hold no service identity keys
                if not self.SERVICE_PRIVATE_KEY_PEM:
                    raise ValueError("SERVICE_PRIVATE_KEY_PEM is required in production.")
                if not self.SERVICE_PUBLIC_KEYS_JSON:
                    raise ValueError("SERVICE_PUBLIC_KEYS_JSON is required in production.")
            if not self.AUTHZ_RUNTIME_DB_PASSWORD:
                raise ValueError("AUTHZ_RUNTIME_DB_PASSWORD is required in production.")
            if not self.AUTHZ_INTERNAL_DB_PASSWORD:
                raise ValueError("AUTHZ_INTERNAL_DB_PASSWORD is required in production.")
            if not self.AUTHZ_PLATFORM_DB_PASSWORD:
                raise ValueError("AUTHZ_PLATFORM_DB_PASSWORD is required in production.")
            if len({self.AUTHZ_RUNTIME_DB_PASSWORD, self.AUTHZ_INTERNAL_DB_PASSWORD, self.AUTHZ_PLATFORM_DB_PASSWORD}) < 3:
                raise ValueError("Runtime, internal, and platform authorization DB passwords must be distinct in production.")
        elif not self.SERVICE_PRIVATE_KEY_PEM:
            priv_pem, _ = generate_ed25519_keypair()
            self.SERVICE_PRIVATE_KEY_PEM = priv_pem
        return self

    def runtime_db_settings(self) -> BaseServiceSettings:
        """Build BaseServiceSettings scoped strictly to `svc_authz_runtime`."""
        return self.model_copy(
            update={
                "POSTGRES_USER": self.AUTHZ_RUNTIME_DB_USER,
                "POSTGRES_PASSWORD": self.AUTHZ_RUNTIME_DB_PASSWORD or self.POSTGRES_PASSWORD,
                "DATABASE_URL": None,
            }
        )

    def internal_db_settings(self) -> BaseServiceSettings:
        """Build BaseServiceSettings scoped strictly to `svc_authz_internal`."""
        return self.model_copy(
            update={
                "POSTGRES_USER": self.AUTHZ_INTERNAL_DB_USER,
                "POSTGRES_PASSWORD": self.AUTHZ_INTERNAL_DB_PASSWORD or self.POSTGRES_PASSWORD,
                "DATABASE_URL": None,
                "DB_POOL_SIZE": self.INTERNAL_DB_POOL_SIZE,
                "DB_MAX_OVERFLOW": self.INTERNAL_DB_MAX_OVERFLOW,
            }
        )

    def platform_db_settings(self) -> BaseServiceSettings:
        """Build BaseServiceSettings scoped strictly to `svc_authz_platform` (`tenant_id IS NULL`)."""
        return self.model_copy(
            update={
                "POSTGRES_USER": self.AUTHZ_PLATFORM_DB_USER,
                "POSTGRES_PASSWORD": self.AUTHZ_PLATFORM_DB_PASSWORD or self.POSTGRES_PASSWORD,
                "DATABASE_URL": None,
                "DB_POOL_SIZE": self.INTERNAL_DB_POOL_SIZE,
                "DB_MAX_OVERFLOW": self.INTERNAL_DB_MAX_OVERFLOW,
            }
        )

    def parsed_service_public_keys(self) -> dict[str, str]:
        """Parse trusted internal service public keys JSON ({kid: pem})."""
        if not self.SERVICE_PUBLIC_KEYS_JSON:
            return {}
        loaded = json.loads(self.SERVICE_PUBLIC_KEYS_JSON)
        out: dict[str, str] = {}
        for k, v in loaded.items():
            pem = v["public_key"] if isinstance(v, dict) else v
            out[str(k)] = str(pem).replace("\\n", "\n")
        return out

    def parsed_service_key_registry(self):
        """Parse trusted public keys and explicit cryptographic `kid -> service` bindings."""
        return parse_service_key_registry(self.SERVICE_PUBLIC_KEYS_JSON)


@lru_cache(maxsize=4)
def get_authorization_settings() -> AuthorizationSettings:
    """Return cached AuthorizationSettings instance."""
    return load_settings(AuthorizationSettings, SERVICE_NAME="authorization", POSTGRES_SCHEMA="authorization")


def clear_authorization_settings_cache() -> None:
    get_authorization_settings.cache_clear()
