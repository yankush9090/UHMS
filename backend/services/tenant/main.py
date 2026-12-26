"""FastAPI entrypoint, outbox relay, and Auth event consumer for the UHMS `tenant` service."""

from __future__ import annotations

import asyncio
import contextlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI

from common.app import create_service_app
from common.authorization import AuthorizationClient
from common.database import DatabaseManager
from common.logging import get_logger
from common.outbox import relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import load_ed25519_private_key, load_ed25519_public_key
from services.tenant.config import TenantSettings, get_tenant_settings
from services.tenant.models import TenantOutboxEvent
from services.tenant.routes import internal_router, public_router
from services.tenant.service import TenantService
from shared.events import EventEnvelope

logger = get_logger("uhms.tenant")


async def _outbox_relay_loop(
    db_manager: DatabaseManager,
    rabbitmq_manager: RabbitMQManager,
    *,
    poll_interval_seconds: float = 2.0,
) -> None:
    """Periodically publish pending `tenant.outbox_events` rows to RabbitMQ."""
    while True:
        try:
            if rabbitmq_manager.enabled:
                async with db_manager.session(internal_service=True) as session:
                    await relay_outbox_batch(
                        session,
                        TenantOutboxEvent,
                        rabbitmq_manager,
                        source_service="tenant",
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Tenant outbox relay iteration failed",
                extra={"error_type": type(exc).__name__},
            )
        await asyncio.sleep(poll_interval_seconds)


async def _auth_event_consumer_loop(
    db_manager: DatabaseManager,
    redis_manager: RedisManager,
    rabbitmq_manager: RabbitMQManager,
    tenant_service: TenantService,
    *,
    retry_delay_seconds: float = 5.0,
) -> None:
    """Consume `auth.user.status_changed.v1` events via durable DLQ-backed queue."""
    while True:
        try:
            if not rabbitmq_manager.enabled:
                await asyncio.sleep(retry_delay_seconds)
                continue

            queue, _ = await rabbitmq_manager.declare_service_queue(
                "tenant.auth_events",
                binding_keys=(
                    "auth.user.status_changed.v1",
                    "authorization.rollout.updated.v1",
                    "platform.subscription.limits_updated.v1",
                ),
                prefetch_count=10,
            )

            async def _on_event(envelope: EventEnvelope) -> None:
                async with db_manager.session(internal_service=True) as session:
                    await tenant_service.handle_auth_event(session, redis_manager, envelope)

            async with queue.iterator() as queue_iter:
                async for incoming in queue_iter:
                    await rabbitmq_manager.handle_incoming_message(
                        incoming,
                        _on_event,
                        retry_queue_name="tenant.auth_events",
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Tenant auth-event consumer loop interrupted; retrying",
                extra={"error_type": type(exc).__name__},
            )
            await asyncio.sleep(retry_delay_seconds)


def create_tenant_app(
    settings: TenantSettings | None = None,
    *,
    service_public_keys: dict[str, Ed25519PublicKey] | None = None,
    enable_workers: bool = True,
) -> FastAPI:
    """Build and wire the Tenant Management FastAPI application with separate runtime/internal pools."""
    cfg = settings or get_tenant_settings()
    runtime_db_manager = DatabaseManager(cfg.runtime_db_settings(), allow_internal_service=False)
    internal_db_manager = DatabaseManager(cfg.internal_db_settings(), allow_internal_service=True)
    redis_manager = RedisManager(cfg)
    rabbitmq_manager = RabbitMQManager(cfg)
    authz_client: AuthorizationClient | None = None
    if cfg.SERVICE_PRIVATE_KEY_PEM and cfg.AUTHORIZATION_SERVICE_URL:
        authz_client = AuthorizationClient(
            authorization_service_url=cfg.AUTHORIZATION_SERVICE_URL,
            caller_service=cfg.SERVICE_NAME,
            service_private_key=load_ed25519_private_key(cfg.SERVICE_PRIVATE_KEY_PEM),
            service_key_id=cfg.SERVICE_KEY_ID,
            service_token_issuer=cfg.SERVICE_TOKEN_ISSUER,
            actor_assertion_issuer=cfg.ACTOR_ASSERTION_ISSUER,
        )
    tenant_service = TenantService(cfg, authorization_client=authz_client)

    resolved_service_keys: dict[str, Ed25519PublicKey] = {}
    for kid, pem in cfg.parsed_service_public_keys().items():
        resolved_service_keys[kid] = load_ed25519_public_key(pem)
    if service_public_keys:
        resolved_service_keys.update(service_public_keys)

    async def _start_workers(app: FastAPI) -> None:
        internal_db_manager.connect()
        if enable_workers:
            app.state.outbox_task = asyncio.create_task(
                _outbox_relay_loop(internal_db_manager, rabbitmq_manager)
            )
            app.state.consumer_task = asyncio.create_task(
                _auth_event_consumer_loop(
                    internal_db_manager, redis_manager, rabbitmq_manager, tenant_service
                )
            )

    async def _stop_workers(app: FastAPI) -> None:
        for attr in ("consumer_task", "outbox_task"):
            task: asyncio.Task[None] | None = getattr(app.state, attr, None)
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        await internal_db_manager.dispose()

    app = create_service_app(
        cfg,
        routers=[public_router],
        db_manager=runtime_db_manager,
        redis_manager=redis_manager,
        rabbitmq_manager=rabbitmq_manager,
        extra_health_checkers={"postgres_internal": internal_db_manager.health_check},
        on_startup=[_start_workers],
        on_shutdown=[_stop_workers],
    )
    app.include_router(internal_router)
    app.state.internal_db_manager = internal_db_manager
    app.state.tenant_service = tenant_service
    app.state.authorization_client = authz_client
    app.state.service_public_keys = resolved_service_keys
    return app


app = create_tenant_app()
