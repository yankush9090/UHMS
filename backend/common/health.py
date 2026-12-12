"""Standard health, liveness, and readiness endpoints for UHMS services."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from config.config import BaseServiceSettings
from shared.schemas import HealthDependencyStatus, HealthResponse

DependencyChecker = Callable[[], Awaitable[dict[str, Any]]]


async def _evaluate_dependencies(
    checkers: dict[str, DependencyChecker],
) -> tuple[bool, dict[str, HealthDependencyStatus]]:
    """Run registered async dependency checks and determine overall readiness."""
    results: dict[str, HealthDependencyStatus] = {}
    all_ready = True

    for name, checker in checkers.items():
        raw = await checker()
        dep = HealthDependencyStatus(**raw)
        results[name] = dep
        if dep.required and dep.status != "healthy":
            all_ready = False

    return all_ready, results


def create_health_router(
    settings: BaseServiceSettings,
    *,
    checkers: dict[str, DependencyChecker] | None = None,
) -> APIRouter:
    """Create standardized /health, /health/live, and /health/ready routes."""
    router = APIRouter(tags=["Health"])
    registered_checkers = checkers or {}

    @router.get("/health/live", summary="Liveness probe")
    async def liveness() -> HealthResponse:
        """Pure process liveness probe independent of external services."""
        return HealthResponse(
            status="alive",
            service=settings.SERVICE_NAME,
            version=settings.SERVICE_VERSION,
            environment=settings.APP_ENV.value,
        )

    @router.get("/health/ready", summary="Readiness probe")
    async def readiness() -> JSONResponse:
        """Check all required backing dependencies before serving traffic."""
        all_ready, deps = await _evaluate_dependencies(registered_checkers)
        payload = HealthResponse(
            status="ready" if all_ready else "not_ready",
            service=settings.SERVICE_NAME,
            version=settings.SERVICE_VERSION,
            environment=settings.APP_ENV.value,
            dependencies=deps,
        )
        code = status.HTTP_200_OK if all_ready else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=code, content=payload.model_dump(mode="json"))

    @router.get("/health", summary="Aggregate health status")
    async def health() -> JSONResponse:
        """Aggregate service health summary."""
        all_ready, deps = await _evaluate_dependencies(registered_checkers)
        payload = HealthResponse(
            status="healthy" if all_ready else "unhealthy",
            service=settings.SERVICE_NAME,
            version=settings.SERVICE_VERSION,
            environment=settings.APP_ENV.value,
            dependencies=deps,
        )
        code = status.HTTP_200_OK if all_ready else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=code, content=payload.model_dump(mode="json"))

    return router
