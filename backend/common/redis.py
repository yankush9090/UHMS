"""Reusable asynchronous Redis connection management."""

from __future__ import annotations

import time
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

from common.logging import get_logger
from config.config import BaseServiceSettings

logger = get_logger("uhms.redis")


class RedisManager:
    """Manages an async Redis client with graceful degradation when unavailable."""

    def __init__(self, settings: BaseServiceSettings) -> None:
        self._settings = settings
        self._client: Redis | None = None

    @property
    def enabled(self) -> bool:
        return self._settings.REDIS_ENABLED

    async def connect(self) -> None:
        """Create the Redis client and test connectivity without crashing on outage."""
        if not self.enabled or self._client is not None:
            return

        self._client = Redis.from_url(
            self._settings.redis_connection_url,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=self._settings.REDIS_CONNECT_TIMEOUT,
            socket_timeout=self._settings.REDIS_SOCKET_TIMEOUT,
            **self._settings.redis_tls_kwargs(),
        )
        try:
            await self._client.ping()
            logger.info("Redis connection established")
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning(
                "Redis unavailable during startup; continuing gracefully",
                extra={"error_type": type(exc).__name__},
            )

    def get_client(self) -> Redis | None:
        """Return the active Redis client, or None if disabled/uninitialized."""
        return self._client

    async def close(self) -> None:
        """Close the Redis connection pool."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None
            logger.info("Redis connection closed")

    async def ping(self) -> bool:
        """Ping Redis safely, returning False if unreachable."""
        if not self.enabled:
            return False
        if self._client is None:
            await self.connect()
        if self._client is None:
            return False
        try:
            return bool(await self._client.ping())
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("Redis ping failed", extra={"error_type": type(exc).__name__})
            return False

    async def health_check(self) -> dict[str, Any]:
        """Return structured health status for readiness probes."""
        if not self.enabled:
            return {"status": "disabled", "required": False, "detail": "Redis disabled."}

        start = time.perf_counter()
        ok = await self.ping()
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        if ok:
            return {"status": "healthy", "required": True, "latency_ms": latency_ms}
        return {
            "status": "unhealthy",
            "required": True,
            "latency_ms": latency_ms,
            "detail": "Redis connection check failed.",
        }
