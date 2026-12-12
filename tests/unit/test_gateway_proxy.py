"""Unit tests for API Gateway HTTP forwarding, edge auth, headers, timeouts, and error handling."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from common.security import (
    JWKSKeyStore,
    encode_eddsa_jwt,
    generate_ed25519_keypair,
    load_ed25519_private_key,
)
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app

pytestmark = pytest.mark.unit


class _InMemoryRedisClient:
    """Minimal async Redis stub for isolated unit testing of Gateway edge checks."""

    def __init__(self) -> None:
        self.revoked: set[str] = set()
        self.counters: dict[str, int] = {}

    async def exists(self, key: str) -> int:
        return 1 if key in self.revoked else 0

    async def setex(self, key: str, _ttl: int, _val: str) -> None:
        self.revoked.add(key)

    async def eval(self, _script: str, _numkeys: int, key: str, _window: str) -> int:
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]


class _FakeRedisManager:
    def __init__(self, enabled: bool = True, available: bool = True) -> None:
        self.enabled = enabled
        self._client = _InMemoryRedisClient() if available else None

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    def get_client(self) -> _InMemoryRedisClient | None:
        return self._client

    async def health_check(self) -> dict[str, Any]:
        return {"status": "healthy" if self._client else "unhealthy", "required": self.enabled}


def _gateway_settings() -> GatewaySettings:
    return GatewaySettings(
        _env_file=None,
        SERVICE_NAME="gateway",
        APP_ENV="testing",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        BASE_SERVICE_URL="http://base-service:8000",
        AUTH_SERVICE_URL="http://auth-service:8000",
        GATEWAY_UPSTREAM_TIMEOUT_SECONDS=2.0,
    )


def _mint_test_access_token(
    *,
    kid: str = "auth-ed25519-v1",
    user_id: str | None = None,
    session_id: str | None = None,
) -> tuple[str, JWKSKeyStore]:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    now = datetime.now(UTC)
    claims = {
        "iss": "uhms-auth",
        "aud": "uhms-api",
        "sub": user_id or str(uuid4()),
        "sid": session_id or str(uuid4()),
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "token_type": "access",
        "amr": ["pwd"],
        "ver": 1,
    }
    token = encode_eddsa_jwt(claims, private_key=priv, kid=kid)
    store = JWKSKeyStore(static_keys={kid: priv.public_key()})
    return token, store


def test_gateway_forwards_info_and_ping_with_correlation_id() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "method": request.method,
                "url": str(request.url),
                "correlation_id": request.headers.get("x-correlation-id"),
                "service_auth": request.headers.get("x-service-authorization"),
            }
        )
        if request.url.path == "/api/v1/info":
            return httpx.Response(
                200,
                json={"success": True, "data": {"name": "base", "api_version": "v1"}},
                headers={"X-Correlation-ID": request.headers.get("x-correlation-id", "")},
            )
        if request.url.path == "/api/v1/ping":
            return httpx.Response(
                200,
                json={"success": True, "message": "pong", "data": {"status": "pong"}},
                headers={"X-Correlation-ID": request.headers.get("x-correlation-id", "")},
            )
        return httpx.Response(404, json={"success": False})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_gateway_app(_gateway_settings(), http_client=mock_client)

    with TestClient(app) as client:
        r_info = client.get("/api/v1/info", headers={"X-Correlation-ID": "gw-corr-1"})
        assert r_info.status_code == 200
        assert r_info.json()["data"]["name"] == "base"
        assert r_info.headers["X-Correlation-ID"] == "gw-corr-1"

        r_ping = client.get("/api/v1/ping", headers={"X-Correlation-ID": "gw-corr-2"})
        assert r_ping.status_code == 200
        assert r_ping.json()["data"]["status"] == "pong"
        assert r_ping.headers["X-Correlation-ID"] == "gw-corr-2"

    assert captured[0]["url"] == "http://base-service:8000/api/v1/info"
    assert captured[0]["correlation_id"] == "gw-corr-1"
    assert str(captured[0]["service_auth"]).startswith("Bearer ")
    assert captured[1]["url"] == "http://base-service:8000/api/v1/ping"
    assert captured[1]["correlation_id"] == "gw-corr-2"


def test_gateway_forwards_query_params_methods_bodies_and_strips_hop_and_spoof_headers() -> None:
    captured: list[dict[str, Any]] = []
    token, key_store = _mint_test_access_token()
    fake_redis = _FakeRedisManager(enabled=True, available=True)

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "method": request.method,
                "url": str(request.url),
                "body": request.content.decode("utf-8") if request.content else None,
                "keep_alive": request.headers.get("keep-alive"),
                "proxy_auth": request.headers.get("proxy-authorization"),
                "custom_hop": request.headers.get("x-custom-hop"),
                "spoofed_user": request.headers.get("x-user-id"),
                "spoofed_tenant": request.headers.get("x-tenant-id"),
                "service_auth": request.headers.get("x-service-authorization"),
                "actor_assertion": request.headers.get("x-actor-assertion"),
            }
        )
        return httpx.Response(
            200,
            json={"ok": True, "method": request.method},
            headers={"Keep-Alive": "timeout=5", "X-Upstream-Header": "kept"},
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = _gateway_settings()
    settings.REDIS_ENABLED = True
    app = create_gateway_app(
        settings,
        http_client=mock_client,
        jwks_store=key_store,
        redis_manager=fake_redis,  # type: ignore[arg-type]
    )

    with TestClient(app) as client:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            resp = client.request(
                method,
                "/api/v1/future/items?page=2&active=true",
                json={"item": "sample"},
                headers={
                    "Authorization": f"Bearer {token}",
                    "Connection": "X-Custom-Hop",
                    "X-Custom-Hop": "drop-me",
                    "Keep-Alive": "timeout=10",
                    "Proxy-Authorization": "Basic secret",
                    "X-User-ID": "spoofed-user",
                    "X-Tenant-ID": "spoofed-tenant",
                },
            )
            assert resp.status_code == 200
            assert resp.json()["method"] == method
            assert "keep-alive" not in {k.lower() for k in resp.headers}
            assert resp.headers.get("X-Upstream-Header") == "kept"

    assert len(captured) == 4
    for idx, method in enumerate(("POST", "PUT", "PATCH", "DELETE")):
        assert captured[idx]["method"] == method
        assert captured[idx]["url"] == "http://base-service:8000/api/v1/future/items?page=2&active=true"
        assert json.loads(captured[idx]["body"]) == {"item": "sample"}
        assert captured[idx]["keep_alive"] is None
        assert captured[idx]["proxy_auth"] is None
        assert captured[idx]["custom_hop"] is None
        assert captured[idx]["spoofed_user"] is None
        assert captured[idx]["spoofed_tenant"] is None
        assert str(captured[idx]["service_auth"]).startswith("Bearer ")
        assert str(captured[idx]["actor_assertion"]).startswith("Bearer ")


def test_gateway_handles_upstream_timeout_and_unavailable_without_leaking_urls() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out connecting to http://base-service:8000", request=request)

    timeout_client = httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler))
    app_timeout = create_gateway_app(_gateway_settings(), http_client=timeout_client)
    with TestClient(app_timeout) as client:
        resp = client.get("/api/v1/info", headers={"X-Correlation-ID": "to-corr-1"})
        assert resp.status_code == 504
        body = resp.json()
        assert body["success"] is False
        assert body["error"]["code"] == "UPSTREAM_TIMEOUT"
        assert body["correlation_id"] == "to-corr-1"
        assert "base-service" not in str(body)

    def down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused to http://base-service:8000", request=request)

    down_client = httpx.AsyncClient(transport=httpx.MockTransport(down_handler))
    app_down = create_gateway_app(_gateway_settings(), http_client=down_client)
    with TestClient(app_down) as client:
        resp = client.get("/api/v1/ping", headers={"X-Correlation-ID": "down-corr-1"})
        assert resp.status_code == 502
        body = resp.json()
        assert body["success"] is False
        assert body["error"]["code"] == "EXTERNAL_SERVICE_ERROR"
        assert body["correlation_id"] == "down-corr-1"
        assert "base-service" not in str(body)


def test_gateway_preserves_upstream_error_responses_blocks_internal_and_fails_closed_on_redis() -> None:
    token, key_store = _mint_test_access_token()
    fake_redis = _FakeRedisManager(enabled=True, available=True)

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            422,
            json={
                "success": False,
                "message": "Request validation failed.",
                "data": None,
                "error": {"code": "VALIDATION_ERROR", "message": "Invalid field"},
                "correlation_id": "up-corr",
            },
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(error_handler))
    settings = _gateway_settings()
    settings.REDIS_ENABLED = True
    app = create_gateway_app(
        settings,
        http_client=mock_client,
        jwks_store=key_store,
        redis_manager=fake_redis,  # type: ignore[arg-type]
    )

    with TestClient(app) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 200
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/gateway/info").status_code == 200
        assert client.get("/api/v1/gateway/unknown").status_code == 404
        assert client.post("/internal/v1/auth/users", json={}).status_code == 404
        assert client.post("/api/v1/internal/v1/auth/users", headers={"Authorization": f"Bearer {token}"}).status_code == 404

        # Unauthenticated protected route returns 401
        assert client.get("/api/v1/auth/me").status_code == 401

        r_422 = client.get(
            "/api/v1/some-invalid-endpoint",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r_422.status_code == 422
        assert r_422.json()["error"]["code"] == "VALIDATION_ERROR"

    # Redis outage must fail closed with 503 on protected routes
    down_redis = _FakeRedisManager(enabled=True, available=False)
    app_down_redis = create_gateway_app(
        settings,
        http_client=mock_client,
        jwks_store=key_store,
        redis_manager=down_redis,  # type: ignore[arg-type]
    )
    with TestClient(app_down_redis) as client:
        r_503 = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r_503.status_code == 503
        assert r_503.json()["error"]["code"] == "AUTH_DEPENDENCY_UNAVAILABLE"
