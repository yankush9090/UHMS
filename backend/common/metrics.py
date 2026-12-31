"""Prometheus metrics for UHMS services (opt-in, internal-only, PHI-free).

Design rules (see docs/operations/observability.md):

* Labels are low-cardinality constants only: service name, HTTP method, *route template* (never the raw
  path), status code, dependency/worker name and result.
  Never a user, patient, tenant, branch or token identifier.
* Metric emission must never affect request handling: every helper swallows its own errors.
* One process per container, so the default in-process registry is correct (no multiprocess mode).
"""

from __future__ import annotations

import asyncio
import hmac
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from fastapi import FastAPI, Request, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from common.logging import get_logger

logger = get_logger("uhms.metrics")

REGISTRY = CollectorRegistry(auto_describe=True)

METRICS_PATH = "/metrics"
_UNMATCHED_ROUTE = "unmatched"
_CHECK_TIMEOUT_SECONDS = 2.0

HTTP_REQUESTS = Counter(
    "uhms_http_requests_total",
    "HTTP requests handled, by route template and status code.",
    ("service", "method", "route", "status"),
    registry=REGISTRY,
)
HTTP_DURATION = Histogram(
    "uhms_http_request_duration_seconds",
    "HTTP request latency by route template.",
    ("service", "method", "route"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=REGISTRY,
)
HTTP_IN_PROGRESS = Gauge(
    "uhms_http_requests_in_progress",
    "HTTP requests currently being handled.",
    ("service",),
    registry=REGISTRY,
)
SERVICE_INFO = Gauge(
    "uhms_service_info",
    "Constant 1; carries the service version as a label.",
    ("service", "version"),
    registry=REGISTRY,
)
SERVICE_READY = Gauge(
    "uhms_service_ready",
    "1 when every required readiness check passes (same logic as GET /health/ready), else 0.",
    ("service",),
    registry=REGISTRY,
)
CHECK_UP = Gauge(
    "uhms_dependency_up",
    "1 when a readiness check (postgres, redis, rabbitmq, outbox_worker, ...) is healthy, else 0.",
    ("service", "check"),
    registry=REGISTRY,
)
DB_POOL_CONNECTIONS = Gauge(
    "uhms_db_pool_connections",
    "Primary SQLAlchemy pool connections by state (checked_out, idle, overflow).",
    ("service", "state"),
    registry=REGISTRY,
)
DB_POOL_CAPACITY = Gauge(
    "uhms_db_pool_capacity",
    "Maximum connections the primary pool may open (DB_POOL_SIZE + DB_MAX_OVERFLOW).",
    ("service",),
    registry=REGISTRY,
)
WORKER_UP = Gauge(
    "uhms_worker_up",
    "1 while a background worker task (outbox, consumer) is running, 0 once it has stopped.",
    ("service", "worker"),
    registry=REGISTRY,
)
OUTBOX_EVENTS = Counter(
    "uhms_outbox_events_total",
    "Outbox rows processed by the relay, by result (published, retried, failed).",
    ("service", "result"),
    registry=REGISTRY,
)
CONSUMER_EVENTS = Counter(
    "uhms_consumer_events_total",
    "Event handler invocations by result (success, error). An error is retried or dead-lettered.",
    ("service", "result"),
    registry=REGISTRY,
)
CONSUMER_DURATION = Histogram(
    "uhms_consumer_event_duration_seconds",
    "Event handler duration.",
    ("service",),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
    registry=REGISTRY,
)


def record_outbox_batch(service: str, result: Mapping[str, int]) -> None:
    """Count the outcome of one ``relay_outbox_batch`` call. Never raises."""
    try:
        for key in ("published", "retried", "failed"):
            count = int(result.get(key, 0))
            if count:
                OUTBOX_EVENTS.labels(service, key).inc(count)
    except Exception:  # pragma: no cover - metrics must not break the relay
        logger.debug("outbox metric emission failed")


def record_consumer_event(service: str, *, success: bool, duration_seconds: float) -> None:
    """Count one handler invocation and its duration. Never raises."""
    try:
        CONSUMER_EVENTS.labels(service, "success" if success else "error").inc()
        CONSUMER_DURATION.labels(service).observe(duration_seconds)
    except Exception:  # pragma: no cover
        logger.debug("consumer metric emission failed")


class MetricsMiddleware:
    """Pure-ASGI request instrumentation (no body buffering, negligible overhead)."""

    def __init__(self, app: ASGIApp, *, service_name: str) -> None:
        self.app = app
        self._service = service_name

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") == METRICS_PATH:
            await self.app(scope, receive, send)
            return

        status_code = 500
        started = time.perf_counter()

        async def _send(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)

        HTTP_IN_PROGRESS.labels(self._service).inc()
        try:
            await self.app(scope, receive, _send)
        finally:
            HTTP_IN_PROGRESS.labels(self._service).dec()
            try:
                route = getattr(scope.get("route"), "path", None) or _UNMATCHED_ROUTE
                method = str(scope.get("method", "GET")).upper()
                HTTP_REQUESTS.labels(self._service, method, route, str(status_code)).inc()
                elapsed = time.perf_counter() - started
                HTTP_DURATION.labels(self._service, method, route).observe(elapsed)
            except Exception:  # pragma: no cover
                logger.debug("http metric emission failed")


def _update_pool_gauges(service: str, app: FastAPI) -> None:
    manager = getattr(app.state, "db_manager", None)
    if manager is None:
        return
    try:
        pool = manager.engine.sync_engine.pool
        checked_out = int(pool.checkedout())
        overflow = max(int(pool.overflow()), 0)
        size = int(pool.size())
        DB_POOL_CONNECTIONS.labels(service, "checked_out").set(checked_out)
        DB_POOL_CONNECTIONS.labels(service, "idle").set(max(int(pool.checkedin()), 0))
        DB_POOL_CONNECTIONS.labels(service, "overflow").set(overflow)
        settings = app.state.settings
        DB_POOL_CAPACITY.labels(service).set(size + int(settings.DB_MAX_OVERFLOW))
    except Exception:  # engine not connected yet, or a pool type without these counters
        return


def _update_worker_gauges(service: str, app: FastAPI) -> None:
    for worker, attr in (("outbox", "outbox_task"), ("consumer", "consumer_task")):
        task = getattr(app.state, attr, None)
        if task is not None:
            WORKER_UP.labels(service, worker).set(0 if task.done() else 1)


async def _update_check_gauges(
    service: str, checkers: Mapping[str, Callable[[], Awaitable[dict[str, Any]]]]
) -> None:
    all_required_ok = True
    for name, checker in checkers.items():
        try:
            raw = await asyncio.wait_for(checker(), timeout=_CHECK_TIMEOUT_SECONDS)
            status = raw.get("status")
            required = bool(raw.get("required", True))
        except Exception:
            status, required = "unhealthy", True
        if status == "disabled":
            continue
        healthy = status == "healthy"
        CHECK_UP.labels(service, name).set(1 if healthy else 0)
        if required and not healthy:
            all_required_ok = False
    SERVICE_READY.labels(service).set(1 if all_required_ok else 0)


def install_metrics(
    app: FastAPI,
    *,
    service_name: str,
    service_version: str,
    bearer_token: str,
    checkers: Mapping[str, Callable[[], Awaitable[dict[str, Any]]]],
) -> None:
    """Add the instrumentation middleware and the token-protected ``GET /metrics`` endpoint."""
    expected = bearer_token.encode("utf-8")
    SERVICE_INFO.labels(service_name, service_version).set(1)

    app.add_middleware(MetricsMiddleware, service_name=service_name)

    @app.get(METRICS_PATH, include_in_schema=False)
    async def metrics(request: Request) -> Response:
        header = request.headers.get("authorization", "")
        scheme, _, presented = header.partition(" ")
        presented_bytes = presented.strip().encode("utf-8")
        if scheme.lower() != "bearer" or not hmac.compare_digest(presented_bytes, expected):
            return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
        await _update_check_gauges(service_name, checkers)
        _update_pool_gauges(service_name, request.app)
        _update_worker_gauges(service_name, request.app)
        return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)
