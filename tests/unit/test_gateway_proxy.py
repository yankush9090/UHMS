"""Unit tests for API Gateway HTTP forwarding, headers, timeouts, and error handling."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from gateway.config import GatewaySettings
from gateway.main import create_gateway_app

pytestmark = pytest.mark.unit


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
        GATEWAY_UPSTREAM_TIMEOUT_SECONDS=2.0,
    )


def test_gateway_forwards_info_and_ping_with_correlation_id() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "method": request.method,
                "url": str(request.url),
                "correlation_id": request.headers.get("x-correlation-id"),
                "connection": request.headers.get("connection"),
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
    assert captured[1]["url"] == "http://base-service:8000/api/v1/ping"
    assert captured[1]["correlation_id"] == "gw-corr-2"


def test_gateway_forwards_query_params_methods_bodies_and_strips_hop_headers() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "method": request.method,
                "url": str(request.url),
                "body": request.content.decode("utf-8") if request.content else None,
                "keep_alive": request.headers.get("keep-alive"),
                "proxy_auth": request.headers.get("proxy-authorization"),
                "custom_hop": request.headers.get("x-custom-hop"),
            }
        )
        return httpx.Response(
            200,
            json={"ok": True, "method": request.method},
            headers={"Keep-Alive": "timeout=5", "X-Upstream-Header": "kept"},
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_gateway_app(_gateway_settings(), http_client=mock_client)

    with TestClient(app) as client:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            resp = client.request(
                method,
                "/api/v1/future/items?page=2&active=true",
                json={"item": "sample"},
                headers={
                    "Connection": "X-Custom-Hop",
                    "X-Custom-Hop": "drop-me",
                    "Keep-Alive": "timeout=10",
                    "Proxy-Authorization": "Basic secret",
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


def test_gateway_preserves_upstream_error_responses_and_gateway_health() -> None:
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
    app = create_gateway_app(_gateway_settings(), http_client=mock_client)

    with TestClient(app) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 200
        assert client.get("/health").status_code == 200
        assert client.get("/api/v1/gateway/info").status_code == 200

        r_404 = client.get("/api/v1/gateway/unknown")
        assert r_404.status_code == 404

        r_422 = client.get("/api/v1/some-invalid-endpoint")
        assert r_422.status_code == 422
        assert r_422.json()["error"]["code"] == "VALIDATION_ERROR"
