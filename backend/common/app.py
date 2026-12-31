"""FastAPI service factory implementing UHMS microservice standards."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from common.database import DatabaseManager
from common.exceptions import register_exception_handlers
from common.health import DependencyChecker, create_health_router
from common.logging import CorrelationIdMiddleware, configure_logging, get_logger
from common.metrics import install_metrics
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from config.config import BaseServiceSettings

logger = get_logger("uhms.app")


def create_service_app(
    settings: BaseServiceSettings,
    *,
    routers: Iterable[APIRouter] = (),
    db_manager: DatabaseManager | None = None,
    redis_manager: RedisManager | None = None,
    rabbitmq_manager: RabbitMQManager | None = None,
    extra_health_checkers: dict[str, DependencyChecker] | None = None,
    on_startup: Iterable[Callable[[FastAPI], Awaitable[None]]] = (),
    on_shutdown: Iterable[Callable[[FastAPI], Awaitable[None]]] = (),
) -> FastAPI:
    """Create a configured FastAPI application adhering to UHMS standards."""
    if settings.PROCESS_ROLE != "serve":
        # Migration-only settings relax runtime-key requirements; they must never back a serving process.
        raise RuntimeError("Refusing to start a service app with PROCESS_ROLE != 'serve'.")
    configure_logging(
        service_name=settings.SERVICE_NAME,
        level=settings.LOG_LEVEL,
        log_format=settings.LOG_FORMAT,
    )

    startup_hooks = tuple(on_startup)
    shutdown_hooks = tuple(on_shutdown)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting UHMS service",
            extra={"environment": settings.APP_ENV.value, "version": settings.SERVICE_VERSION},
        )
        if db_manager is not None:
            db_manager.connect()
        if redis_manager is not None:
            await redis_manager.connect()
        if rabbitmq_manager is not None:
            await rabbitmq_manager.connect()
        for hook in startup_hooks:
            await hook(app)
        try:
            yield
        finally:
            for hook in reversed(shutdown_hooks):
                await hook(app)
            if rabbitmq_manager is not None:
                await rabbitmq_manager.close()
            if redis_manager is not None:
                await redis_manager.close()
            if db_manager is not None:
                await db_manager.dispose()
            logger.info("UHMS service shutdown complete")

    app = FastAPI(
        title=f"{settings.APP_NAME} - {settings.SERVICE_NAME}",
        version=settings.SERVICE_VERSION,
        # Keep Starlette debug=False so unhandled errors use our JSON handler and never leak stack traces.
        debug=False,
        openapi_url=f"{settings.API_V1_PREFIX}/openapi.json",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.db_manager = db_manager
    app.state.redis_manager = redis_manager
    app.state.rabbitmq_manager = rabbitmq_manager

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=settings.CORS_ALLOW_CREDENTIALS,
        allow_methods=settings.CORS_ALLOW_METHODS,
        allow_headers=settings.CORS_ALLOW_HEADERS,
    )
    app.add_middleware(CorrelationIdMiddleware, service_name=settings.SERVICE_NAME)

    register_exception_handlers(
        app,
        service_name=settings.SERVICE_NAME,
        service_version=settings.SERVICE_VERSION,
    )

    checkers: dict[str, DependencyChecker] = {}
    if db_manager is not None:
        checkers["postgres"] = db_manager.health_check
    if redis_manager is not None:
        checkers["redis"] = redis_manager.health_check
    if rabbitmq_manager is not None:
        checkers["rabbitmq"] = rabbitmq_manager.health_check
    if extra_health_checkers:
        checkers.update(extra_health_checkers)

    app.include_router(create_health_router(settings, checkers=checkers))
    if settings.METRICS_ENABLED:
        # Never routed by the gateway/nginx; token-protected (see common/metrics.py). Added last => outermost.
        install_metrics(
            app,
            service_name=settings.SERVICE_NAME,
            service_version=settings.SERVICE_VERSION,
            bearer_token=settings.METRICS_BEARER_TOKEN or "",
            checkers=checkers,
        )
    for router in routers:
        app.include_router(router, prefix=settings.API_V1_PREFIX)

    return app
