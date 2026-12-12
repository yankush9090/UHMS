"""Integration tests verifying live Gateway forwarding to the running Base Service."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from gateway.config import get_gateway_settings
from gateway.main import create_gateway_app

pytestmark = pytest.mark.integration


def test_gateway_forwards_live_requests_to_base_service() -> None:
    settings = get_gateway_settings()
    app = create_gateway_app(settings)

    with TestClient(app) as client:
        r_info = client.get("/api/v1/info", headers={"X-Correlation-ID": "int-gw-info"})
        assert r_info.status_code == 200
        info_body = r_info.json()
        assert info_body["success"] is True
        assert info_body["data"]["name"] == "base"
        assert info_body["correlation_id"] == "int-gw-info"
        assert r_info.headers["X-Correlation-ID"] == "int-gw-info"

        r_ping = client.get("/api/v1/ping", headers={"X-Correlation-ID": "int-gw-ping"})
        assert r_ping.status_code == 200
        ping_body = r_ping.json()
        assert ping_body["success"] is True
        assert ping_body["data"]["status"] == "pong"
        assert ping_body["data"]["schema_name"] == "base"
        assert ping_body["correlation_id"] == "int-gw-ping"
