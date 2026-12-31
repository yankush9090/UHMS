"""Configuration settings for the UHMS Tenant Management (`tenant`) service."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import ClassVar

from pydantic import Field, field_validator, model_validator

from common.security import generate_ed25519_keypair
from config.config import BaseServiceSettings, Environment, load_settings


class TenantSettings(BaseServiceSettings):
    """Tenant microservice configuration extending centralized UHMS settings."""

    _FIXED_SERVICE_NAME: ClassVar[str] = "tenant"
    _FIXED_POSTGRES_SCHEMA: ClassVar[str] = "tenant"

    SERVICE_NAME: str = "tenant"
    POSTGRES_SCHEMA: str = "tenant"

    # Dedicated migration connection (never used by runtime service processes).
    MIGRATION_DATABASE_URL: str | None = None
    TENANT_DB_PASSWORD: str | None = None
    TENANT_RUNTIME_DB_USER: str = Field(default="svc_tenant_runtime", min_length=1)
    TENANT_RUNTIME_DB_PASSWORD: str | None = None
    TENANT_INTERNAL_DB_USER: str = Field(default="svc_tenant_internal", min_length=1)
    TENANT_INTERNAL_DB_PASSWORD: str | None = None
    INTERNAL_DB_POOL_SIZE: int = Field(default=5, ge=1, le=50)
    INTERNAL_DB_MAX_OVERFLOW: int = Field(default=5, ge=0, le=50)

    # Independent EdDSA (Ed25519) signing keypair for X-Tenant-Context tokens
    TENANT_JWT_ISSUER: str = Field(default="uhms-tenant", min_length=1)
    TENANT_JWT_AUDIENCE: str = Field(default="uhms-gateway", min_length=1)
    TENANT_CONTEXT_TTL_SECONDS: int = Field(default=900, ge=60, le=900)
    TENANT_JWT_KEY_ID: str = Field(default="tenant-ed25519-v1", min_length=1)
    TENANT_JWT_PRIVATE_KEY_PEM: str | None = None
    TENANT_JWT_PUBLIC_KEYS_JSON: str | None = None

    # Service-to-service identity verification & Authorization rollout
    SERVICE_TOKEN_ISSUER: str = Field(default="uhms-service", min_length=1)
    ACTOR_ASSERTION_ISSUER: str = Field(default="uhms-gateway", min_length=1)
    SERVICE_KEY_ID: str = Field(default="svc-tenant-v1", min_length=1)
    SERVICE_PRIVATE_KEY_PEM: str | None = None
    SERVICE_PUBLIC_KEYS_JSON: str | None = None
    AUTHORIZATION_SERVICE_URL: str = Field(default="http://authorization-service:8000", min_length=1)
    AUTHZ_ENFORCEMENT_MODE: str = Field(default="bootstrap_only", min_length=1)
    AUTHZ_QUERY_ROLLOUT_STATE: bool = False

    # Internal Auth lookup (optional identity check on onboarding/membership invite)
    AUTH_SERVICE_URL: str = Field(default="http://auth-service:8000", min_length=1)

    @field_validator("TENANT_JWT_PRIVATE_KEY_PEM", "SERVICE_PRIVATE_KEY_PEM", mode="before")
    @classmethod
    def _unescape_pem(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.replace("\\n", "\n").strip() or None
        return value

    @field_validator("AUTHZ_ENFORCEMENT_MODE")
    @classmethod
    def _validate_authz_mode(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if cleaned not in ("bootstrap_only", "pdp_shadow_audit", "pdp_strict"):
            raise ValueError("AUTHZ_ENFORCEMENT_MODE must be bootstrap_only, pdp_shadow_audit, or pdp_strict.")
        return cleaned

    @field_validator("AUTH_SERVICE_URL", "AUTHORIZATION_SERVICE_URL")
    @classmethod
    def _validate_service_urls(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("Service URL must start with 'http://' or 'https://'.")
        return cleaned

    @model_validator(mode="after")
    def _validate_tenant_crypto_settings(self) -> TenantSettings:
        if self.TENANT_RUNTIME_DB_USER == self.TENANT_INTERNAL_DB_USER:
            raise ValueError("TENANT_RUNTIME_DB_USER and TENANT_INTERNAL_DB_USER must be distinct roles.")
        if self.APP_ENV == Environment.PRODUCTION:
            if self.PROCESS_ROLE == "serve":  # migrate-only containers hold no signing keys
                if not self.TENANT_JWT_PRIVATE_KEY_PEM:
                    raise ValueError("TENANT_JWT_PRIVATE_KEY_PEM is required in production.")
                if not self.SERVICE_PUBLIC_KEYS_JSON:
                    raise ValueError("SERVICE_PUBLIC_KEYS_JSON is required in production.")
            if not self.TENANT_RUNTIME_DB_PASSWORD:
                raise ValueError("TENANT_RUNTIME_DB_PASSWORD is required in production.")
            if not self.TENANT_INTERNAL_DB_PASSWORD:
                raise ValueError("TENANT_INTERNAL_DB_PASSWORD is required in production.")
            if self.TENANT_RUNTIME_DB_PASSWORD == self.TENANT_INTERNAL_DB_PASSWORD:
                raise ValueError("Runtime and internal tenant DB passwords must be distinct in production.")
        elif not self.TENANT_JWT_PRIVATE_KEY_PEM:
            priv_pem, _ = generate_ed25519_keypair()
            self.TENANT_JWT_PRIVATE_KEY_PEM = priv_pem
        if self.APP_ENV != Environment.PRODUCTION and not self.SERVICE_PRIVATE_KEY_PEM:
            svc_priv_pem, _ = generate_ed25519_keypair()
            self.SERVICE_PRIVATE_KEY_PEM = svc_priv_pem
        return self

    def runtime_db_settings(self) -> BaseServiceSettings:
        """Build BaseServiceSettings scoped strictly to `svc_tenant_runtime`."""
        return self.model_copy(
            update={
                "POSTGRES_USER": self.TENANT_RUNTIME_DB_USER,
                "POSTGRES_PASSWORD": self.TENANT_RUNTIME_DB_PASSWORD or self.POSTGRES_PASSWORD,
                "DATABASE_URL": None,
            }
        )

    def internal_db_settings(self) -> BaseServiceSettings:
        """Build BaseServiceSettings scoped strictly to `svc_tenant_internal`."""
        return self.model_copy(
            update={
                "POSTGRES_USER": self.TENANT_INTERNAL_DB_USER,
                "POSTGRES_PASSWORD": self.TENANT_INTERNAL_DB_PASSWORD or self.POSTGRES_PASSWORD,
                "DATABASE_URL": None,
                "DB_POOL_SIZE": self.INTERNAL_DB_POOL_SIZE,
                "DB_MAX_OVERFLOW": self.INTERNAL_DB_MAX_OVERFLOW,
            }
        )

    def parsed_extra_public_keys(self) -> dict[str, str]:
        """Parse optional overlapping Tenant rotation public keys JSON ({kid: pem})."""
        if not self.TENANT_JWT_PUBLIC_KEYS_JSON:
            return {}
        loaded = json.loads(self.TENANT_JWT_PUBLIC_KEYS_JSON)
        return {str(k): str(v).replace("\\n", "\n") for k, v in loaded.items()}

    def parsed_service_public_keys(self) -> dict[str, str]:
        """Parse trusted internal service public keys JSON ({kid: pem})."""
        if not self.SERVICE_PUBLIC_KEYS_JSON:
            return {}
        loaded = json.loads(self.SERVICE_PUBLIC_KEYS_JSON)
        return {str(k): str(v).replace("\\n", "\n") for k, v in loaded.items()}


@lru_cache(maxsize=4)
def get_tenant_settings() -> TenantSettings:
    """Return cached TenantSettings instance."""
    return load_settings(TenantSettings, SERVICE_NAME="tenant", POSTGRES_SCHEMA="tenant")


def clear_tenant_settings_cache() -> None:
    get_tenant_settings.cache_clear()
