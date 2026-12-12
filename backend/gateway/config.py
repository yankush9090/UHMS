"""Configuration for the UHMS API Gateway foundation."""

from __future__ import annotations

from pydantic import Field, field_validator

from config.config import BaseServiceSettings


class GatewaySettings(BaseServiceSettings):
    """Gateway-specific configuration extending centralized service settings."""

    SERVICE_NAME: str = "gateway"
    BASE_SERVICE_URL: str = Field(default="http://base-service:8000", min_length=1)
    GATEWAY_UPSTREAM_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=120.0)

    @field_validator("BASE_SERVICE_URL")
    @classmethod
    def _validate_base_service_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("BASE_SERVICE_URL must start with 'http://' or 'https://'.")
        return cleaned


def get_gateway_settings() -> GatewaySettings:
    """Load and validate GatewaySettings from environment."""
    return GatewaySettings(SERVICE_NAME="gateway")
