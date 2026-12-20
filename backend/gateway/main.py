"""FastAPI entrypoint for the UHMS API Gateway."""

from __future__ import annotations

import httpx
from fastapi import FastAPI

from common.app import create_service_app
from common.redis import RedisManager
from common.security import JWKSKeyStore, load_ed25519_private_key
from gateway.config import GatewaySettings, get_gateway_settings
from gateway.routes import router as gateway_router


def create_gateway_app(
    settings: GatewaySettings | None = None,
    *,
    http_client: httpx.AsyncClient | None = None,
    jwks_store: JWKSKeyStore | None = None,
    tenant_jwks_store: JWKSKeyStore | None = None,
    redis_manager: RedisManager | None = None,
) -> FastAPI:
    """Build the API Gateway FastAPI application with managed HTTP client, Redis, and JWKS."""
    cfg = settings or get_gateway_settings()
    rm = redis_manager if redis_manager is not None else RedisManager(cfg)
    assert cfg.GATEWAY_SERVICE_PRIVATE_KEY_PEM is not None
    gateway_private_key = load_ed25519_private_key(cfg.GATEWAY_SERVICE_PRIVATE_KEY_PEM)
    key_store = jwks_store or JWKSKeyStore(jwks_url=cfg.AUTH_JWKS_URL)
    tenant_key_store = tenant_jwks_store or JWKSKeyStore(jwks_url=cfg.TENANT_JWKS_URL)

    async def _startup_http_client(app: FastAPI) -> None:
        if getattr(app.state, "http_client", None) is None:
            app.state.http_client = httpx.AsyncClient(
                timeout=httpx.Timeout(cfg.GATEWAY_UPSTREAM_TIMEOUT_SECONDS),
                follow_redirects=False,
            )
            app.state.owns_http_client = True

    async def _shutdown_http_client(app: FastAPI) -> None:
        client: httpx.AsyncClient | None = getattr(app.state, "http_client", None)
        owns_client: bool = getattr(app.state, "owns_http_client", False)
        if client is not None and owns_client:
            await client.aclose()
            app.state.http_client = None

    app = create_service_app(
        cfg,
        routers=[gateway_router],
        redis_manager=rm,
        on_startup=[_startup_http_client],
        on_shutdown=[_shutdown_http_client],
    )
    app.state.gateway_private_key = gateway_private_key
    app.state.jwks_store = key_store
    app.state.tenant_jwks_store = tenant_key_store
    if http_client is not None:
        app.state.http_client = http_client
        app.state.owns_http_client = False
    return app


app = create_gateway_app()
