"""Configuration for the UHMS API Gateway."""

from __future__ import annotations

from typing import ClassVar

from pydantic import Field, field_validator, model_validator

from common.security import generate_ed25519_keypair
from config.config import BaseServiceSettings, Environment, load_settings


class GatewaySettings(BaseServiceSettings):
    """Gateway-specific configuration extending centralized service settings."""

    _FIXED_SERVICE_NAME: ClassVar[str] = "gateway"
    _USES_POSTGRES: ClassVar[bool] = False

    SERVICE_NAME: str = "gateway"

    # The gateway is stateless and never opens a database connection. The base settings
    # require POSTGRES_USER/PASSWORD/DB, which forced operators to hand database
    # credentials to the edge container. Override them with inert placeholders so the
    # gateway can run with no DB credentials at all (least privilege). Real values, if
    # supplied, are still honoured.
    POSTGRES_USER: str = Field(default="gateway-no-database", min_length=1)
    POSTGRES_PASSWORD: str = Field(default="gateway-no-database-credential", min_length=1)
    POSTGRES_DB: str = Field(default="gateway-no-database", min_length=1)

    BASE_SERVICE_URL: str = Field(default="http://base-service:8000", min_length=1)
    AUTH_SERVICE_URL: str = Field(default="http://auth-service:8000", min_length=1)
    TENANT_SERVICE_URL: str = Field(default="http://tenant-service:8000", min_length=1)
    AUTHORIZATION_SERVICE_URL: str = Field(default="http://authorization-service:8000", min_length=1)
    PLATFORM_SERVICE_URL: str = Field(default="http://platform-service:8000", min_length=1)
    AUTH_JWKS_URL: str | None = None
    AUTH_JWT_ISSUER: str = Field(default="uhms-auth", min_length=1)
    AUTH_JWT_AUDIENCE: str = Field(default="uhms-api", min_length=1)
    TENANT_JWKS_URL: str | None = None
    TENANT_JWT_ISSUER: str = Field(default="uhms-tenant", min_length=1)
    TENANT_JWT_AUDIENCE: str = Field(default="uhms-gateway", min_length=1)

    GATEWAY_UPSTREAM_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=120.0)
    GATEWAY_MAX_BODY_BYTES: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    GATEWAY_RATE_LIMIT_MAX: int = Field(default=120, ge=1, le=10000)
    GATEWAY_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=1, le=3600)
    GATEWAY_PLATFORM_RATE_LIMIT_MAX: int = Field(default=60, ge=1, le=5000)
    GATEWAY_PLATFORM_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=1, le=3600)
    GATEWAY_ENFORCE_EDGE_AUTH: bool = True

    GATEWAY_SERVICE_KEY_ID: str = Field(default="svc-gateway-v1", min_length=1)
    GATEWAY_SERVICE_PRIVATE_KEY_PEM: str | None = None
    SERVICE_TOKEN_ISSUER: str = Field(default="uhms-service", min_length=1)
    ACTOR_ASSERTION_ISSUER: str = Field(default="uhms-gateway", min_length=1)

    @field_validator(
        "BASE_SERVICE_URL",
        "AUTH_SERVICE_URL",
        "TENANT_SERVICE_URL",
        "AUTHORIZATION_SERVICE_URL",
        "PLATFORM_SERVICE_URL",
    )
    @classmethod
    def _validate_service_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("Service URL must start with 'http://' or 'https://'.")
        return cleaned

    @field_validator("GATEWAY_SERVICE_PRIVATE_KEY_PEM", mode="before")
    @classmethod
    def _unescape_pem(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            return value.replace("\\n", "\n").strip() or None
        return value

    @model_validator(mode="after")
    def _validate_gateway_security(self) -> GatewaySettings:
        if not self.AUTH_JWKS_URL:
            self.AUTH_JWKS_URL = f"{self.AUTH_SERVICE_URL}/api/v1/auth/.well-known/jwks.json"
        if not self.TENANT_JWKS_URL:
            self.TENANT_JWKS_URL = f"{self.TENANT_SERVICE_URL}/api/v1/tenant/.well-known/jwks.json"
        if self.APP_ENV == Environment.PRODUCTION:
            if not self.GATEWAY_SERVICE_PRIVATE_KEY_PEM:
                raise ValueError("GATEWAY_SERVICE_PRIVATE_KEY_PEM is required in production.")
        elif not self.GATEWAY_SERVICE_PRIVATE_KEY_PEM:
            priv_pem, _ = generate_ed25519_keypair()
            self.GATEWAY_SERVICE_PRIVATE_KEY_PEM = priv_pem
        return self


def get_gateway_settings() -> GatewaySettings:
    """Load and validate GatewaySettings from environment."""
    return load_settings(GatewaySettings, SERVICE_NAME="gateway")
