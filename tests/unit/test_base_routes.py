"""Unit tests for BASE foundation routes, CORS, and OpenAPI docs."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.unit


def test_base_info_and_ping_endpoints(base_client: TestClient) -> None:
    info = base_client.get("/api/v1/info")
    assert info.status_code == 200
    body = info.json()
    assert body["success"] is True
    assert body["data"]["name"] == "base"
    assert body["data"]["api_version"] == "v1"

    ping = base_client.get("/api/v1/ping")
    assert ping.status_code == 200
    assert ping.json()["data"]["status"] == "pong"
    assert ping.json()["data"]["schema_name"] == "base"


def test_openapi_and_cors_headers(base_client: TestClient) -> None:
    openapi = base_client.get("/api/v1/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    assert "/health/live" in paths
    assert "/api/v1/info" in paths

    cors = base_client.options(
        "/api/v1/info",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert cors.status_code == 200
    assert cors.headers.get("access-control-allow-origin") == "http://localhost:3000"
