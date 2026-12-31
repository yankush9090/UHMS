"""Async Alembic environment enforcing per-service PostgreSQL schema isolation for `authorization`."""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from services.authorization.config import get_authorization_settings
from services.authorization.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

settings = get_authorization_settings()
target_schema = settings.POSTGRES_SCHEMA
target_metadata = Base.metadata
migration_url = settings.MIGRATION_DATABASE_URL or settings.sqlalchemy_database_uri
_ssl_context = settings.postgres_ssl_context()
_connect_args = {"ssl": _ssl_context} if _ssl_context is not None else {}


def include_object(
    object_: object,
    name: str | None,
    type_: str,
    reflected: bool,
    compare_to: object | None,
) -> bool:
    """Restrict Alembic inspection strictly to the `authorization` schema."""
    if type_ == "table":
        schema = getattr(object_, "schema", None)
        return schema == target_schema
    return True


def run_migrations_offline() -> None:
    """Run migrations in offline SQL generation mode."""
    context.configure(
        url=migration_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=True,
        include_object=include_object,
        version_table_schema=target_schema,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Execute migrations against a synchronous connection wrapper."""
    connection.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{target_schema}"'))
    connection.execute(text(f'SET search_path TO "{target_schema}", public'))
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_schemas=True,
        include_object=include_object,
        version_table_schema=target_schema,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Create an async SQLAlchemy engine and run migrations cleanly."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = migration_url

    connectable = async_engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=_connect_args,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
        await connection.commit()

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in online async mode."""
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
