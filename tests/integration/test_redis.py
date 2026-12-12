"""Integration tests for live Redis connectivity."""

from __future__ import annotations

import pytest

from common.redis import RedisManager
from config.config import get_settings

pytestmark = pytest.mark.integration


async def test_redis_live_ping_and_health() -> None:
    settings = get_settings(service_name="base", postgres_schema="base")
    if not settings.REDIS_ENABLED:
        pytest.skip("REDIS_ENABLED is false in current environment.")

    redis_manager = RedisManager(settings)
    await redis_manager.connect()
    try:
        assert await redis_manager.ping() is True
        health = await redis_manager.health_check()
        assert health["status"] == "healthy"
    finally:
        await redis_manager.close()
