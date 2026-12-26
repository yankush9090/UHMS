"""FastAPI entrypoint, dual-role pools, outbox relay, and event consumers for `platform`."""

from __future__ import annotations

import asyncio
import contextlib
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI

from common.app import create_service_app
from common.authorization import AuthorizationClient
from common.database import DatabaseManager
from common.logging import get_logger
from common.outbox import relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import (
    ServiceKeyBinding,
    load_ed25519_private_key,
    resolve_service_key_binding,
)
from services.platform.config import PlatformSettings, get_platform_settings
from services.platform.models import PlatformOutboxEvent
from services.platform.routes import internal_router, public_router
from services.platform.service import PlatformDlqReplayTracker, PlatformService
from shared.events import EventEnvelope

logger = get_logger("uhms.platform")


async def _outbox_relay_loop(
    internal_db_manager: DatabaseManager,
    rabbitmq_manager: RabbitMQManager,
    *,
    app: FastAPI | None = None,
    poll_interval_seconds: float = 2.0,
) -> None:
    """Periodically publish pending `platform.outbox_events` rows to RabbitMQ."""
    while True:
        iter_err = False
        if app is not None:
            app.state.outbox_inflight_started_at = time.monotonic()
        try:
            if rabbitmq_manager.enabled:
                async with internal_db_manager.session(internal_service=True) as session:
                    await relay_outbox_batch(
                        session,
                        PlatformOutboxEvent,
                        rabbitmq_manager,
                        source_service="platform",
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            iter_err = True
            if app is not None:
                app.state.outbox_errors = getattr(app.state, "outbox_errors", 0) + 1
                app.state.outbox_last_error = type(exc).__name__
            logger.warning("Platform outbox relay iteration failed", extra={"error_type": type(exc).__name__})
        finally:
            if app is not None:
                app.state.outbox_inflight_started_at = None

        if app is not None and not iter_err:
            app.state.outbox_last_error = None
            app.state.outbox_last_heartbeat_at = time.monotonic()
        await asyncio.sleep(poll_interval_seconds)


async def _domain_event_consumer_loop(
    rabbitmq_manager: RabbitMQManager,
    platform_service: PlatformService,
    *,
    app: FastAPI | None = None,
    queue_name: str = "platform.domain_events",
    binding_keys: tuple[str, ...] = (),
    retry_delay_seconds: float = 5.0,
    prefetch_count: int = 10,
) -> None:
    """Consume upstream Auth, Tenant, and Authorization events idempotently."""
    while True:
        try:
            if not rabbitmq_manager.enabled:
                if app is not None:
                    app.state.consumer_last_heartbeat_at = time.monotonic()
                await asyncio.sleep(retry_delay_seconds)
                continue

            queue, _ = await rabbitmq_manager.declare_service_queue(
                queue_name,
                binding_keys=binding_keys,
                prefetch_count=prefetch_count,
            )

            async def _on_event(envelope: EventEnvelope) -> None:
                async with platform_service.internal_db_manager.session(internal_service=True) as session:
                    await platform_service.handle_domain_event(session, envelope=envelope)

            async with queue.iterator() as queue_iter:
                async for incoming in queue_iter:
                    await rabbitmq_manager.handle_incoming_message(
                        incoming,
                        _on_event,
                        retry_queue_name=queue_name,
                    )
                    if app is not None:
                        app.state.consumer_last_heartbeat_at = time.monotonic()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if app is not None:
                app.state.consumer_errors = getattr(app.state, "consumer_errors", 0) + 1
                app.state.consumer_last_error = type(exc).__name__
            logger.warning("Platform domain consumer interrupted; retrying", extra={"error_type": type(exc).__name__})
            await asyncio.sleep(retry_delay_seconds)


def create_platform_app(
    settings: PlatformSettings | None = None,
    *,
    service_public_keys: dict[str, Ed25519PublicKey] | None = None,
    service_key_bindings: dict[str, ServiceKeyBinding] | None = None,
    http_client: httpx.AsyncClient | None = None,
    enable_workers: bool = True,
) -> FastAPI:
    """Build and wire the Platform Management FastAPI application."""
    cfg = settings or get_platform_settings()

    runtime_cfg = cfg.model_copy(
        update={
            "POSTGRES_USER": cfg.PLATFORM_RUNTIME_DB_USER,
            "POSTGRES_PASSWORD": cfg.PLATFORM_RUNTIME_DB_PASSWORD or cfg.POSTGRES_PASSWORD,
        }
    )
    internal_cfg = cfg.model_copy(
        update={
            "POSTGRES_USER": cfg.PLATFORM_INTERNAL_DB_USER,
            "POSTGRES_PASSWORD": cfg.PLATFORM_INTERNAL_DB_PASSWORD or cfg.POSTGRES_PASSWORD,
            "DB_POOL_SIZE": cfg.INTERNAL_DB_POOL_SIZE,
            "DB_MAX_OVERFLOW": cfg.INTERNAL_DB_MAX_OVERFLOW,
        }
    )

    db_manager = DatabaseManager(runtime_cfg, allow_internal_service=False)
    internal_db_manager = DatabaseManager(internal_cfg, allow_internal_service=True)
    redis_manager = RedisManager(cfg)
    dlq_tracker = PlatformDlqReplayTracker(internal_db_manager)
    rabbitmq_manager = RabbitMQManager(cfg, replay_tracker=dlq_tracker)

    parsed_keys, parsed_bindings = cfg.parsed_service_public_keys()
    resolved_keys: dict[str, Ed25519PublicKey] = dict(parsed_keys)  # type: ignore[arg-type]
    resolved_bindings: dict[str, ServiceKeyBinding] = dict(parsed_bindings)
    if service_public_keys:
        for k, pub in service_public_keys.items():
            resolved_keys[k] = pub
            if k not in resolved_bindings:
                resolved_bindings[k] = resolve_service_key_binding(k, service_key_bindings)
    if service_key_bindings:
        resolved_bindings.update(service_key_bindings)

    assert cfg.SERVICE_PRIVATE_KEY_PEM is not None
    private_key = load_ed25519_private_key(cfg.SERVICE_PRIVATE_KEY_PEM)
    authz_client = AuthorizationClient(
        authorization_service_url=cfg.AUTHORIZATION_SERVICE_URL,
        caller_service="platform",
        service_private_key=private_key,
        service_key_id=cfg.SERVICE_KEY_ID,
        service_token_issuer=cfg.SERVICE_TOKEN_ISSUER,
        actor_assertion_issuer=cfg.ACTOR_ASSERTION_ISSUER,
        http_client=http_client,
    )
    platform_svc = PlatformService(
        cfg,
        internal_db_manager=internal_db_manager,
        redis_manager=redis_manager,
        http_client=http_client,
    )

    async def _startup_workers(app: FastAPI) -> None:
        internal_db_manager.connect()
        if enable_workers:
            app.state.outbox_task = asyncio.create_task(
                _outbox_relay_loop(
                    internal_db_manager,
                    rabbitmq_manager,
                    app=app,
                    poll_interval_seconds=cfg.PLATFORM_OUTBOX_POLL_INTERVAL_SECONDS,
                )
            )
            app.state.consumer_task = asyncio.create_task(
                _domain_event_consumer_loop(
                    rabbitmq_manager,
                    platform_svc,
                    app=app,
                    queue_name=cfg.PLATFORM_CONSUMER_QUEUE_NAME,
                    binding_keys=cfg.PLATFORM_CONSUMER_BINDING_KEYS,
                    retry_delay_seconds=cfg.PLATFORM_CONSUMER_RETRY_DELAY_SECONDS,
                    prefetch_count=cfg.PLATFORM_CONSUMER_PREFETCH_COUNT,
                )
            )

    async def _shutdown_workers(app: FastAPI) -> None:
        for attr in ("outbox_task", "consumer_task"):
            task: asyncio.Task[None] | None = getattr(app.state, attr, None)
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        await internal_db_manager.dispose()

    app = create_service_app(
        cfg,
        routers=[public_router],
        db_manager=db_manager,
        redis_manager=redis_manager,
        rabbitmq_manager=rabbitmq_manager,
        on_startup=[_startup_workers],
        on_shutdown=[_shutdown_workers],
    )
    app.include_router(internal_router)
    app.state.internal_db_manager = internal_db_manager
    app.state.platform_service = platform_svc
    app.state.authorization_client = authz_client
    app.state.service_public_keys = resolved_keys
    app.state.service_key_bindings = resolved_bindings
    return app


app = create_platform_app()
