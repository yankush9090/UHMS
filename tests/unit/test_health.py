"""Unit tests for /health, /health/live, and /health/ready endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from common.app import create_service_app
from config.config import TestingSettings

pytestmark = pytest.mark.unit


def test_liveness_is_independent_of_external_dependencies(
    test_settings: TestingSettings,
) -> None:
    async def failing_dep() -> dict[str, object]:
        return {"status": "unhealthy", "required": True, "detail": "down"}

    app = create_service_app(
        test_settings,
        extra_health_checkers={"postgres": failing_dep},
    )
    with TestClient(app) as client:
        live = client.get("/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "alive"

        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json()["status"] == "not_ready"
        assert ready.json()["dependencies"]["postgres"]["status"] == "unhealthy"

        agg = client.get("/health")
        assert agg.status_code == 503
        assert agg.json()["status"] == "unhealthy"


def test_readiness_returns_200_when_required_dependencies_are_healthy(
    test_settings: TestingSettings,
) -> None:
    async def healthy_dep() -> dict[str, object]:
        return {"status": "healthy", "required": True, "latency_ms": 1.2}

    async def disabled_dep() -> dict[str, object]:
        return {"status": "disabled", "required": False}

    app = create_service_app(
        test_settings,
        extra_health_checkers={"postgres": healthy_dep, "redis": disabled_dep},
    )
    with TestClient(app) as client:
        ready = client.get("/health/ready")
        assert ready.status_code == 200
        assert ready.json()["status"] == "ready"

        agg = client.get("/health")
        assert agg.status_code == 200
        assert agg.json()["status"] == "healthy"
