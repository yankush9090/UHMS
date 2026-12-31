"""Shared background-worker loops.

Only the *simple* outbox relay loop lives here (auth, tenant). The authorization and platform services keep their own
loops because they additionally publish heartbeat/error state for their readiness checks.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from common.database import DatabaseManager
from common.outbox import relay_outbox_batch
from common.rabbitmq import RabbitMQManager


async def run_outbox_relay_loop(
    db_manager: DatabaseManager,
    rabbitmq_manager: RabbitMQManager,
    outbox_model: type[Any],
    *,
    source_service: str,
    label: str,
    logger: logging.Logger,
    internal_service: bool = False,
    poll_interval_seconds: float = 2.0,
) -> None:
    """Periodically publish pending outbox rows of ``outbox_model`` until cancelled.

    A failed iteration is logged (error type only, never the payload) and retried after the poll interval;
    ``asyncio.CancelledError`` always propagates so shutdown cancels the task cleanly. Nothing happens while RabbitMQ is
    disabled.
    """
    while True:
        try:
            if rabbitmq_manager.enabled:
                async with db_manager.session(internal_service=internal_service) as session:
                    await relay_outbox_batch(
                        session,
                        outbox_model,
                        rabbitmq_manager,
                        source_service=source_service,
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                f"{label} outbox relay iteration failed",
                extra={"error_type": type(exc).__name__},
            )
        await asyncio.sleep(poll_interval_seconds)
