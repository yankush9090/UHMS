"""FastAPI entrypoint for the UHMS API Gateway foundation."""

from __future__ import annotations

from fastapi import FastAPI

from common.app import create_service_app
from gateway.config import GatewaySettings, get_gateway_settings
from gateway.routes import router as gateway_router


def create_gateway_app(settings: GatewaySettings | None = None) -> FastAPI:
    """Build the API Gateway FastAPI application."""
    cfg = settings or get_gateway_settings()
    return create_service_app(
        cfg,
        routers=[gateway_router],
    )


app = create_gateway_app()
