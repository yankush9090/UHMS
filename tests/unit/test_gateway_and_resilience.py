"""Unit tests for graceful broker unavailability handling and gateway app."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from config.config import TestingSettings
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app

pytestmark = pytest.mark.unit


async def test_redis_unavailable_degrades_gracefully() -> None:
    settings = TestingSettings(
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        REDIS_ENABLED=True,
        REDIS_HOST="127.0.0.1",
        REDIS_PORT=63999,
        REDIS_CONNECT_TIMEOUT=0.2,
        REDIS_SOCKET_TIMEOUT=0.2,
    )
    manager = RedisManager(settings)
    await manager.connect()
    health = await manager.health_check()
    assert health["status"] == "unhealthy"
    assert health["required"] is True
    await manager.close()


async def test_rabbitmq_unavailable_degrades_gracefully() -> None:
    settings = TestingSettings(
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        RABBITMQ_ENABLED=True,
        RABBITMQ_HOST="127.0.0.1",
        RABBITMQ_PORT=56999,
        RABBITMQ_CONNECT_TIMEOUT=0.2,
    )
    manager = RabbitMQManager(settings)
    await manager.connect()
    health = await manager.health_check()
    assert health["status"] == "unhealthy"
    assert health["required"] is True
    await manager.close()


def test_gateway_health_and_info() -> None:
    gw_settings = GatewaySettings(
        _env_file=None,
        SERVICE_NAME="gateway",
        APP_ENV="testing",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
    )
    app = create_gateway_app(gw_settings)
    with TestClient(app) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 200
        info = client.get("/api/v1/gateway/info")
        assert info.status_code == 200
        assert info.json()["data"]["service"] == "gateway"
