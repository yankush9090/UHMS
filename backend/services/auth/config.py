"""Configuration settings for the UHMS Authentication and Identity (`auth`) service."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import ClassVar

from pydantic import Field, field_validator, model_validator

from common.security import generate_aes256_key_b64, generate_ed25519_keypair
from config.config import BaseServiceSettings, Environment, load_settings


class AuthSettings(BaseServiceSettings):
    """Auth microservice configuration extending centralized UHMS settings."""

    _FIXED_SERVICE_NAME: ClassVar[str] = "auth"
    _FIXED_POSTGRES_SCHEMA: ClassVar[str] = "auth"

    SERVICE_NAME: str = "auth"
    POSTGRES_SCHEMA: str = "auth"

    # Dedicated migration connection (never used by runtime service processes).
    MIGRATION_DATABASE_URL: str | None = None
    AUTH_DB_ROLE: str = Field(default="svc_auth", min_length=1)
    AUTH_DB_PASSWORD: str | None = None

    # EdDSA (Ed25519) User Access Token settings
    AUTH_JWT_ISSUER: str = Field(default="uhms-auth", min_length=1)
    AUTH_JWT_AUDIENCE: str = Field(default="uhms-api", min_length=1)
    AUTH_ACCESS_TOKEN_TTL_SECONDS: int = Field(default=900, ge=60, le=3600)
    AUTH_REFRESH_TOKEN_TTL_SECONDS: int = Field(default=2_592_000, ge=300, le=7_776_000)
    AUTH_PASSWORD_RESET_TTL_SECONDS: int = Field(default=900, ge=60, le=3600)
    AUTH_JWT_KEY_ID: str = Field(default="auth-ed25519-v1", min_length=1)
    AUTH_JWT_PRIVATE_KEY_PEM: str | None = None
    AUTH_JWT_PUBLIC_KEYS_JSON: str | None = None

    # Encrypted outbox payload & MFA secret storage settings (AES-256-GCM)
    AUTH_OUTBOX_ENCRYPTION_KEY: str | None = None
    AUTH_OUTBOX_ENCRYPTION_KID: str = Field(default="enc-v1", min_length=1)
    AUTH_MFA_ENCRYPTION_KEY: str | None = None
    AUTH_MFA_ENCRYPTION_KID: str = Field(default="mfa-enc-v1", min_length=1)
    AUTH_MFA_CHALLENGE_TTL_SECONDS: int = Field(default=180, ge=30, le=600)
    AUTH_MFA_FRESHNESS_SECONDS: int = Field(default=900, ge=60, le=3600)
    AUTH_MFA_RATE_LIMIT_MAX: int = Field(default=10, ge=1, le=200)
    AUTH_MFA_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=10, le=3600)
    AUTH_PASSWORD_RESET_BASE_URL: str = Field(
        default="http://localhost:5173/auth/reset-password", min_length=1
    )

    # Password policy & brute-force protections
    AUTH_PASSWORD_MIN_LENGTH: int = Field(default=12, ge=8, le=64)
    AUTH_PASSWORD_MAX_LENGTH: int = Field(default=128, ge=64, le=512)
    AUTH_MAX_FAILED_LOGIN_ATTEMPTS: int = Field(default=5, ge=3, le=20)
    AUTH_LOCKOUT_DURATION_SECONDS: int = Field(default=900, ge=60, le=86400)
    AUTH_LOGIN_RATE_LIMIT_MAX: int = Field(default=10, ge=1, le=500)
    AUTH_LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=10, le=3600)
    AUTH_FORGOT_PASSWORD_RATE_LIMIT_MAX: int = Field(default=5, ge=1, le=100)
    AUTH_FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=300, ge=10, le=3600)

    # Service-to-service identity verification
    SERVICE_TOKEN_ISSUER: str = Field(default="uhms-service", min_length=1)
    ACTOR_ASSERTION_ISSUER: str = Field(default="uhms-gateway", min_length=1)
    SERVICE_PUBLIC_KEYS_JSON: str | None = None

    @field_validator("AUTH_JWT_PRIVATE_KEY_PEM", mode="before")
    @classmethod
    def _unescape_pem(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.replace("\\n", "\n").strip() or None
        return value

    @model_validator(mode="after")
    def _validate_auth_crypto_settings(self) -> AuthSettings:
        if self.APP_ENV == Environment.PRODUCTION:
            # Runtime signing/encryption keys are only needed by a serving process; a migrate-only container
            # (PROCESS_ROLE=migrate) never signs, encrypts or verifies anything.
            if self.PROCESS_ROLE == "serve":
                if not self.AUTH_JWT_PRIVATE_KEY_PEM:
                    raise ValueError("AUTH_JWT_PRIVATE_KEY_PEM is required in production.")
                if not self.AUTH_OUTBOX_ENCRYPTION_KEY:
                    raise ValueError("AUTH_OUTBOX_ENCRYPTION_KEY is required in production.")
                if not self.AUTH_MFA_ENCRYPTION_KEY:
                    raise ValueError("AUTH_MFA_ENCRYPTION_KEY is required in production.")
                if not self.SERVICE_PUBLIC_KEYS_JSON:
                    raise ValueError("SERVICE_PUBLIC_KEYS_JSON is required in production.")
        else:
            if not self.AUTH_JWT_PRIVATE_KEY_PEM:
                priv_pem, _ = generate_ed25519_keypair()
                self.AUTH_JWT_PRIVATE_KEY_PEM = priv_pem
            if not self.AUTH_OUTBOX_ENCRYPTION_KEY:
                self.AUTH_OUTBOX_ENCRYPTION_KEY = generate_aes256_key_b64()
            if not self.AUTH_MFA_ENCRYPTION_KEY:
                self.AUTH_MFA_ENCRYPTION_KEY = generate_aes256_key_b64()
        return self

    def parsed_extra_public_keys(self) -> dict[str, str]:
        """Parse optional overlapping rotation public keys JSON ({kid: pem})."""
        if not self.AUTH_JWT_PUBLIC_KEYS_JSON:
            return {}
        loaded = json.loads(self.AUTH_JWT_PUBLIC_KEYS_JSON)
        return {str(k): str(v).replace("\\n", "\n") for k, v in loaded.items()}

    def parsed_service_public_keys(self) -> dict[str, str]:
        """Parse trusted internal service public keys JSON ({kid: pem})."""
        if not self.SERVICE_PUBLIC_KEYS_JSON:
            return {}
        loaded = json.loads(self.SERVICE_PUBLIC_KEYS_JSON)
        return {str(k): str(v).replace("\\n", "\n") for k, v in loaded.items()}


@lru_cache(maxsize=4)
def get_auth_settings() -> AuthSettings:
    """Return cached AuthSettings instance."""
    return load_settings(AuthSettings, SERVICE_NAME="auth", POSTGRES_SCHEMA="auth")


def clear_auth_settings_cache() -> None:
    get_auth_settings.cache_clear()
