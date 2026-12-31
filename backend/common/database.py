"""Async SQLAlchemy 2.0 PostgreSQL engine, schema isolation, and session lifecycle."""

from __future__ import annotations

import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

from sqlalchemy import MetaData, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from common.logging import get_logger
from config.config import BaseServiceSettings
from shared.context import get_actor_context

logger = get_logger("uhms.database")

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def create_schema_base(schema_name: str) -> type[DeclarativeBase]:
    """Create a DeclarativeBase bound exclusively to a single service PostgreSQL schema."""
    schema_metadata = MetaData(schema=schema_name, naming_convention=NAMING_CONVENTION)

    class ServiceBase(DeclarativeBase):
        metadata = schema_metadata

    return ServiceBase


class DatabaseManager:
    """Manages async PostgreSQL connection pooling, transactions, and health checks."""

    def __init__(
        self,
        settings: BaseServiceSettings,
        *,
        allow_internal_service: bool = True,
    ) -> None:
        self._settings = settings
        self._schema = settings.POSTGRES_SCHEMA
        self._allow_internal_service = allow_internal_service
        self._engine: AsyncEngine | None = None
        self._session_factory: async_sessionmaker[AsyncSession] | None = None

    @property
    def schema(self) -> str:
        """Return the PostgreSQL schema owned by this service."""
        return self._schema

    @property
    def engine(self) -> AsyncEngine:
        """Return the initialized async engine."""
        if self._engine is None:
            raise RuntimeError("DatabaseManager has not been initialized. Call connect() first.")
        return self._engine

    def connect(self) -> None:
        """Initialize the async SQLAlchemy engine and session factory."""
        if self._engine is not None:
            return

        uri = self._settings.sqlalchemy_database_uri
        engine_kwargs: dict[str, Any] = {
            "echo": self._settings.DB_ECHO,
            "pool_pre_ping": True,
        }
        ssl_context = self._settings.postgres_ssl_context()
        if uri.startswith("postgresql+asyncpg"):
            engine_kwargs.update(
                {
                    "pool_size": self._settings.DB_POOL_SIZE,
                    "max_overflow": self._settings.DB_MAX_OVERFLOW,
                    "pool_timeout": self._settings.DB_POOL_TIMEOUT,
                    "pool_recycle": self._settings.DB_POOL_RECYCLE,
                    "connect_args": {
                        "server_settings": {"search_path": f'"{self._schema}",public'}
                    },
                }
            )

        if ssl_context is not None and uri.startswith("postgresql+asyncpg"):
            engine_kwargs["connect_args"]["ssl"] = ssl_context
        self._engine = create_async_engine(uri, **engine_kwargs)
        self._session_factory = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
        logger.info("Database engine initialized", extra={"schema": self._schema})

    async def dispose(self) -> None:
        """Close all pooled database connections."""
        if self._engine is not None:
            await self._engine.dispose()
            self._engine = None
            self._session_factory = None
            logger.info("Database engine disposed", extra={"schema": self._schema})

    @asynccontextmanager
    async def session(
        self,
        *,
        tenant_id: UUID | str | None = None,
        user_id: UUID | str | None = None,
        internal_service: bool = False,
    ) -> AsyncGenerator[AsyncSession, None]:
        """Provide a transactional async session with transaction-local context and commit/rollback."""
        if internal_service and not self._allow_internal_service:
            raise RuntimeError(
                "Internal service session requested on a restricted runtime DatabaseManager pool."
            )
        if self._session_factory is None:
            self.connect()
        assert self._session_factory is not None

        actor = get_actor_context()
        eff_tenant = tenant_id if tenant_id is not None else (actor.tenant_id if actor else None)
        eff_user = user_id if user_id is not None else (actor.user_id if actor else None)

        async with self._session_factory() as db_session:
            try:
                if self._settings.sqlalchemy_database_uri.startswith("postgresql"):
                    await db_session.execute(
                        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                        {"tid": str(eff_tenant) if eff_tenant else ""},
                    )
                    await db_session.execute(
                        text("SELECT set_config('app.current_user_id', :uid, true)"),
                        {"uid": str(eff_user) if eff_user else ""},
                    )
                    await db_session.execute(
                        text("SELECT set_config('app.internal_service', :isvc, true)"),
                        {"isvc": "true" if internal_service else ""},
                    )
                yield db_session
                await db_session.commit()
            except Exception:
                await db_session.rollback()
                raise

    async def ensure_schema_exists(self) -> None:
        """Create the service-owned schema if it does not yet exist."""
        async with self.engine.begin() as conn:
            await conn.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{self._schema}"'))

    async def health_check(self) -> dict[str, Any]:
        """Verify PostgreSQL connectivity and schema accessibility."""
        start = time.perf_counter()
        try:
            if self._engine is None:
                self.connect()
            async with self.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
                schema_exists = await conn.scalar(
                    text(
                        "SELECT 1 FROM information_schema.schemata "
                        "WHERE schema_name = :schema_name"
                    ),
                    {"schema_name": self._schema},
                )
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            if not schema_exists:
                return {
                    "status": "unhealthy",
                    "latency_ms": latency_ms,
                    "detail": f"Owned schema '{self._schema}' does not exist.",
                }
            return {
                "status": "healthy",
                "latency_ms": latency_ms,
                "detail": f"Connected to schema '{self._schema}'.",
            }
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.warning("Database health check failed", extra={"error_type": type(exc).__name__})
            return {
                "status": "unhealthy",
                "latency_ms": latency_ms,
                "detail": "PostgreSQL connection check failed.",
            }
