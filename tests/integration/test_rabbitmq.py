"""Integration tests for live RabbitMQ connectivity and event publishing."""

from __future__ import annotations

import pytest

from common.rabbitmq import RabbitMQManager
from config.config import get_settings
from shared.events import EventEnvelope

pytestmark = pytest.mark.integration


async def test_rabbitmq_live_connect_and_publish() -> None:
    settings = get_settings(service_name="base", postgres_schema="base")
    if not settings.RABBITMQ_ENABLED:
        pytest.skip("RABBITMQ_ENABLED is false in current environment.")

    mq = RabbitMQManager(settings)
    await mq.connect()
    try:
        health = await mq.health_check()
        assert health["status"] == "healthy"

        envelope = EventEnvelope(
            event_name="platform.base.healthcheck.v1",
            source_service="base",
            correlation_id="integration-test-corr",
            payload={"ok": True},
        )
        await mq.publish_event(envelope)
    finally:
        await mq.close()
