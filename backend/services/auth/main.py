"""FastAPI entrypoint and outbox relay lifecycle for the UHMS `auth` service."""

from __future__ import annotations

import asyncio
import contextlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI

from common.app import create_service_app
from common.database import DatabaseManager
from common.logging import get_logger
from common.outbox import relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import load_ed25519_public_key
from services.auth.config import AuthSettings, get_auth_settings
from services.auth.models import AuthOutboxEvent
from services.auth.routes import internal_router, public_router
from services.auth.service import AuthService

logger = get_logger("uhms.auth")


async def _outbox_relay_loop(
    db_manager: DatabaseManager,
    rabbitmq_manager: RabbitMQManager,
    *,
    poll_interval_seconds: float = 2.0,
) -> None:
    """Periodically publish pending `auth.outbox_events` rows to RabbitMQ."""
    while True:
        try:
            if rabbitmq_manager.enabled:
                async with db_manager.session() as session:
                    await relay_outbox_batch(
                        session,
                        AuthOutboxEvent,
                        rabbitmq_manager,
                        source_service="auth",
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Auth outbox relay iteration failed",
                extra={"error_type": type(exc).__name__},
            )
        await asyncio.sleep(poll_interval_seconds)


def create_auth_app(
    settings: AuthSettings | None = None,
    *,
    service_public_keys: dict[str, Ed25519PublicKey] | None = None,
    enable_outbox_worker: bool = True,
) -> FastAPI:
    """Build and wire the Auth FastAPI application."""
    cfg = settings or get_auth_settings()
    db_manager = DatabaseManager(cfg)
    redis_manager = RedisManager(cfg)
    rabbitmq_manager = RabbitMQManager(cfg)
    auth_service = AuthService(cfg)

    resolved_service_keys: dict[str, Ed25519PublicKey] = {}
    for kid, pem in cfg.parsed_service_public_keys().items():
        resolved_service_keys[kid] = load_ed25519_public_key(pem)
    if service_public_keys:
        resolved_service_keys.update(service_public_keys)

    async def _start_outbox_worker(app: FastAPI) -> None:
        if enable_outbox_worker:
            app.state.outbox_task = asyncio.create_task(
                _outbox_relay_loop(db_manager, rabbitmq_manager)
            )

    async def _stop_outbox_worker(app: FastAPI) -> None:
        task: asyncio.Task[None] | None = getattr(app.state, "outbox_task", None)
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = create_service_app(
        cfg,
        routers=[public_router],
        db_manager=db_manager,
        redis_manager=redis_manager,
        rabbitmq_manager=rabbitmq_manager,
        on_startup=[_start_outbox_worker],
        on_shutdown=[_stop_outbox_worker],
    )
    app.include_router(internal_router)
    app.state.auth_service = auth_service
    app.state.service_public_keys = resolved_service_keys
    return app


app = create_auth_app()
