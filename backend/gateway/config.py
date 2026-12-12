"""Configuration for the UHMS API Gateway foundation."""

from __future__ import annotations

from pydantic import Field

from config.config import BaseServiceSettings


class GatewaySettings(BaseServiceSettings):
    """Gateway-specific configuration extending centralized service settings."""

    SERVICE_NAME: str = "gateway"
    BASE_SERVICE_URL: str = Field(default="http://base-service:8000", min_length=1)


def get_gateway_settings() -> GatewaySettings:
    """Load and validate GatewaySettings from environment."""
    return GatewaySettings(SERVICE_NAME="gateway")
