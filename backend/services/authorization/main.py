"""FastAPI entrypoint, outbox relay, and Auth/Tenant event consumers for `authorization`."""

from __future__ import annotations

import asyncio
import contextlib
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI

from common.app import create_service_app
from common.database import DatabaseManager
from common.logging import get_logger
from common.outbox import relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import ServiceKeyBinding, resolve_service_key_binding
from services.authorization.config import AuthorizationSettings, get_authorization_settings
from services.authorization.models import AuthzOutboxEvent
from services.authorization.routes import internal_router, platform_router, public_router
from services.authorization.service import AuthorizationDlqReplayTracker, AuthorizationService
from shared.events import EventEnvelope

logger = get_logger("uhms.authorization")


async def _outbox_relay_loop(
    db_manager: DatabaseManager,
    rabbitmq_manager: RabbitMQManager,
    authz_service: AuthorizationService,
    *,
    app: FastAPI | None = None,
    poll_interval_seconds: float = 2.0,
) -> None:
    """Periodically sweep pending Redis invalidations and publish pending `authorization.outbox_events` rows."""
    while True:
        iter_had_error = False
        if app is not None:
            app.state.outbox_inflight_started_at = time.monotonic()
        try:
            try:
                await authz_service.flush_pending_invalidations()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                iter_had_error = True
                if app is not None:
                    app.state.outbox_errors = getattr(app.state, "outbox_errors", 0) + 1
                    app.state.outbox_consecutive_errors = getattr(app.state, "outbox_consecutive_errors", 0) + 1
                    app.state.outbox_last_error = type(exc).__name__
                logger.warning(
                    "Authorization pending invalidation sweep failed",
                    extra={"error_type": type(exc).__name__},
                )

            try:
                if rabbitmq_manager.enabled:
                    async with db_manager.session(internal_service=True) as session:
                        await relay_outbox_batch(
                            session,
                            AuthzOutboxEvent,
                            rabbitmq_manager,
                            source_service="authorization",
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                iter_had_error = True
                if app is not None:
                    app.state.outbox_errors = getattr(app.state, "outbox_errors", 0) + 1
                    app.state.outbox_consecutive_errors = getattr(app.state, "outbox_consecutive_errors", 0) + 1
                    app.state.outbox_last_error = type(exc).__name__
                logger.warning(
                    "Authorization outbox relay batch iteration failed",
                    extra={"error_type": type(exc).__name__},
                )
        finally:
            if app is not None:
                app.state.outbox_inflight_started_at = None

        if app is not None:
            if not iter_had_error:
                app.state.outbox_consecutive_errors = 0
                app.state.outbox_last_error = None
                app.state.outbox_last_heartbeat_at = time.monotonic()
            app.state.outbox_iterations = getattr(app.state, "outbox_iterations", 0) + 1
        await asyncio.sleep(poll_interval_seconds)


async def _domain_event_consumer_loop(
    rabbitmq_manager: RabbitMQManager,
    authz_service: AuthorizationService,
    *,
    app: FastAPI | None = None,
    queue_name: str = "authorization.domain_events",
    binding_keys: tuple[str, ...] = (
        "auth.user.status_changed.v1",
        "tenant.hospital.registered.v1",
        "tenant.hospital.lifecycle_changed.v1",
        "tenant.branch.updated.v1",
        "tenant.membership.granted.v1",
        "tenant.membership.updated.v1",
        "tenant.membership.revoked.v1",
    ),
    prefetch_count: int = 10,
    retry_delay_seconds: float = 5.0,
) -> None:
    """Consume Auth and Tenant lifecycle/membership events via durable DLQ-backed queue."""
    while True:
        try:
            if not rabbitmq_manager.enabled:
                await asyncio.sleep(retry_delay_seconds)
                continue

            queue, _ = await rabbitmq_manager.declare_service_queue(
                queue_name,
                binding_keys=binding_keys,
                prefetch_count=prefetch_count,
            )
            if app is not None:
                app.state.consumer_consecutive_errors = 0
                app.state.consumer_last_error = None
                app.state.consumer_last_heartbeat_at = time.monotonic()
                ready_evt = getattr(app.state, "consumer_ready", None)
                if isinstance(ready_evt, asyncio.Event):
                    ready_evt.set()

            async def _on_event(envelope: EventEnvelope) -> None:
                await authz_service.handle_domain_event(envelope)

            async with queue.iterator() as queue_iter:
                async for incoming in queue_iter:
                    if app is not None:
                        app.state.consumer_inflight_started_at = time.monotonic()
                    try:
                        await rabbitmq_manager.handle_incoming_message(
                            incoming,
                            _on_event,
                            retry_queue_name=queue_name,
                        )
                    finally:
                        if app is not None:
                            app.state.consumer_inflight_started_at = None
                    if app is not None:
                        app.state.consumer_consecutive_errors = 0
                        app.state.consumer_last_error = None
                        app.state.consumer_last_heartbeat_at = time.monotonic()
                        app.state.consumer_messages_handled = getattr(app.state, "consumer_messages_handled", 0) + 1
        except asyncio.CancelledError:
            if app is not None:
                app.state.consumer_inflight_started_at = None
                app.state.consumer_last_heartbeat_at = None
                ready_evt = getattr(app.state, "consumer_ready", None)
                if isinstance(ready_evt, asyncio.Event):
                    ready_evt.clear()
            raise
        except Exception as exc:
            if app is not None:
                app.state.consumer_inflight_started_at = None
                ready_evt = getattr(app.state, "consumer_ready", None)
                if isinstance(ready_evt, asyncio.Event):
                    ready_evt.clear()
                app.state.consumer_errors = getattr(app.state, "consumer_errors", 0) + 1
                app.state.consumer_consecutive_errors = getattr(app.state, "consumer_consecutive_errors", 0) + 1
                app.state.consumer_last_error = type(exc).__name__
            logger.warning(
                "Authorization domain-event consumer loop interrupted; retrying",
                extra={"error_type": type(exc).__name__},
            )
            await asyncio.sleep(retry_delay_seconds)


def create_authorization_app(
    settings: AuthorizationSettings | None = None,
    *,
    service_public_keys: dict[str, Ed25519PublicKey] | None = None,
    service_key_bindings: dict[str, ServiceKeyBinding] | None = None,
    enable_workers: bool = True,
) -> FastAPI:
    """Build and wire the UHMS Authorization (`authorization`) microservice cleanly."""
    cfg = settings or get_authorization_settings()
    runtime_db_manager = DatabaseManager(cfg.runtime_db_settings(), allow_internal_service=False)
    internal_db_manager = DatabaseManager(cfg.internal_db_settings(), allow_internal_service=True)
    platform_db_manager = DatabaseManager(cfg.platform_db_settings(), allow_internal_service=False)
    redis_manager = RedisManager(cfg)
    rabbitmq_manager = RabbitMQManager(
        cfg,
        replay_tracker=AuthorizationDlqReplayTracker(internal_db_manager),
    )

    resolved_service_keys, resolved_bindings = cfg.parsed_service_key_registry()
    if service_public_keys:
        resolved_service_keys.update(service_public_keys)
        for extra_kid in service_public_keys:
            if extra_kid not in resolved_bindings:
                resolved_bindings[extra_kid] = resolve_service_key_binding(extra_kid, service_key_bindings)
    if service_key_bindings:
        resolved_bindings.update(service_key_bindings)

    authz_service = AuthorizationService(
        settings=cfg,
        redis_manager=redis_manager,
        internal_db_manager=internal_db_manager,
        service_public_keys=resolved_service_keys,
        service_key_bindings=resolved_bindings,
    )

    async def _start_workers(app: FastAPI) -> None:
        internal_db_manager.connect()
        platform_db_manager.connect()
        app.state.workers_enabled = enable_workers
        app.state.outbox_task = None
        app.state.consumer_task = None
        app.state.outbox_iterations = 0
        app.state.outbox_errors = 0
        app.state.outbox_consecutive_errors = 0
        app.state.outbox_last_error = None
        app.state.outbox_last_heartbeat_at = None
        app.state.outbox_inflight_started_at = None
        app.state.consumer_messages_handled = 0
        app.state.consumer_errors = 0
        app.state.consumer_consecutive_errors = 0
        app.state.consumer_last_error = None
        app.state.consumer_last_heartbeat_at = None
        app.state.consumer_inflight_started_at = None
        app.state.consumer_ready = asyncio.Event()
        if enable_workers:
            app.state.outbox_task = asyncio.create_task(
                _outbox_relay_loop(
                    internal_db_manager,
                    rabbitmq_manager,
                    authz_service,
                    app=app,
                    poll_interval_seconds=cfg.AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS,
                )
            )
            app.state.consumer_task = asyncio.create_task(
                _domain_event_consumer_loop(
                    rabbitmq_manager,
                    authz_service,
                    app=app,
                    queue_name=cfg.AUTHZ_CONSUMER_QUEUE_NAME,
                    binding_keys=cfg.AUTHZ_CONSUMER_BINDING_KEYS,
                    prefetch_count=cfg.AUTHZ_CONSUMER_PREFETCH_COUNT,
                    retry_delay_seconds=cfg.AUTHZ_CONSUMER_RETRY_DELAY_SECONDS,
                )
            )

    async def _stop_workers(app: FastAPI) -> None:
        ready_evt = getattr(app.state, "consumer_ready", None)
        if isinstance(ready_evt, asyncio.Event):
            ready_evt.clear()
        app.state.outbox_last_heartbeat_at = None
        app.state.consumer_last_heartbeat_at = None
        app.state.outbox_inflight_started_at = None
        app.state.consumer_inflight_started_at = None
        for attr in ("consumer_task", "outbox_task"):
            task: asyncio.Task[None] | None = getattr(app.state, attr, None)
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                setattr(app.state, attr, None)
        await platform_db_manager.dispose()
        await internal_db_manager.dispose()

    def _task_unhealthy_detail(task: asyncio.Task[None] | None, *, label: str) -> str | None:
        if task is None:
            return f"{label} task is missing."
        if task.cancelled():
            return f"{label} task was cancelled."
        if task.done():
            exc = task.exception()
            reason = type(exc).__name__ if exc is not None else "exited"
            return f"{label} task stopped unexpectedly ({reason})."
        return None

    app_ref: list[FastAPI] = []

    async def _check_outbox_worker() -> dict[str, object]:
        if not enable_workers:
            return {"status": "disabled", "required": False, "detail": "Background workers disabled."}
        target = app_ref[0]
        detail = _task_unhealthy_detail(getattr(target.state, "outbox_task", None), label="Outbox worker")
        if detail is not None:
            return {"status": "unhealthy", "required": True, "detail": detail}
        consec = getattr(target.state, "outbox_consecutive_errors", 0)
        if consec >= 3:
            err_type = getattr(target.state, "outbox_last_error", "Exception")
            return {"status": "unhealthy", "required": True, "detail": f"Outbox worker repeatedly failing ({err_type})."}
        now_m = time.monotonic()
        stale_timeout = cfg.AUTHZ_WORKER_HEARTBEAT_TIMEOUT_SECONDS
        inflight_at = getattr(target.state, "outbox_inflight_started_at", None)
        if inflight_at is not None and (now_m - inflight_at) > stale_timeout:
            return {"status": "unhealthy", "required": True, "detail": "Outbox worker stalled during loop execution."}
        last_hb = getattr(target.state, "outbox_last_heartbeat_at", None)
        if last_hb is None:
            return {"status": "unhealthy", "required": True, "detail": "Outbox worker awaiting initial healthy cycle."}
        if (now_m - last_hb) > stale_timeout:
            return {"status": "unhealthy", "required": True, "detail": "Outbox worker heartbeat is stale."}
        return {"status": "healthy", "required": True}

    async def _check_consumer_worker() -> dict[str, object]:
        if not enable_workers:
            return {"status": "disabled", "required": False, "detail": "Background workers disabled."}
        target = app_ref[0]
        detail = _task_unhealthy_detail(getattr(target.state, "consumer_task", None), label="Domain-event consumer")
        if detail is not None:
            return {"status": "unhealthy", "required": True, "detail": detail}
        consec = getattr(target.state, "consumer_consecutive_errors", 0)
        if consec >= 3:
            err_type = getattr(target.state, "consumer_last_error", "Exception")
            return {"status": "unhealthy", "required": True, "detail": f"Domain-event consumer repeatedly failing ({err_type})."}
        now_m = time.monotonic()
        stale_timeout = cfg.AUTHZ_WORKER_HEARTBEAT_TIMEOUT_SECONDS
        inflight_at = getattr(target.state, "consumer_inflight_started_at", None)
        if inflight_at is not None and (now_m - inflight_at) > stale_timeout:
            return {"status": "unhealthy", "required": True, "detail": "Domain-event consumer stalled processing message."}
        ready_evt = getattr(target.state, "consumer_ready", None)
        last_hb = getattr(target.state, "consumer_last_heartbeat_at", None)
        if rabbitmq_manager.enabled:
            if ready_evt is None or not ready_evt.is_set() or last_hb is None:
                return {"status": "unhealthy", "required": True, "detail": "Domain-event consumer queue not ready."}
            if (
                rabbitmq_manager._connection is None
                or rabbitmq_manager._connection.is_closed
                or rabbitmq_manager._channel is None
                or rabbitmq_manager._channel.is_closed
            ):
                return {"status": "unhealthy", "required": True, "detail": "Domain-event consumer broker channel closed."}
        elif last_hb is None:
            return {"status": "unhealthy", "required": True, "detail": "Domain-event consumer awaiting initial cycle."}
        return {"status": "healthy", "required": True}

    app = create_service_app(
        cfg,
        routers=[public_router, platform_router],
        db_manager=runtime_db_manager,
        redis_manager=redis_manager,
        rabbitmq_manager=rabbitmq_manager,
        extra_health_checkers={
            "postgres_internal": internal_db_manager.health_check,
            "postgres_platform": platform_db_manager.health_check,
            "outbox_worker": _check_outbox_worker,
            "consumer_worker": _check_consumer_worker,
        },
        on_startup=[_start_workers],
        on_shutdown=[_stop_workers],
    )
    app_ref.append(app)
    app.include_router(internal_router)
    app.state.internal_db_manager = internal_db_manager
    app.state.platform_db_manager = platform_db_manager
    app.state.authorization_service = authz_service
    app.state.service_public_keys = resolved_service_keys
    app.state.service_key_bindings = resolved_bindings
    return app


app = create_authorization_app()
