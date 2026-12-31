"""The BASE serving role (`svc_base`) holds no privilege beyond LOGIN and USAGE on schema `base`."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import asyncpg
import pytest
from alembic import command
from alembic.config import Config

from common.database import DatabaseManager
from services.base.config import BaseServiceAppSettings

pytestmark = pytest.mark.integration

ROLE = "svc_base"


def _dsn_args(user: str, password: str) -> dict[str, object]:
    return {
        "host": os.environ["POSTGRES_HOST"],
        "port": int(os.environ.get("POSTGRES_PORT", "5432")),
        "database": os.environ["POSTGRES_DB"],
        "user": user,
        "password": password,
    }


@pytest.fixture
async def migrated() -> None:
    ini = Path(__file__).resolve().parents[2] / "backend" / "services" / "base" / "alembic.ini"
    await asyncio.to_thread(command.upgrade, Config(str(ini)), "head")


@pytest.fixture
async def admin(migrated: None):
    conn = await asyncpg.connect(**_dsn_args(os.environ["POSTGRES_USER"], os.environ["POSTGRES_PASSWORD"]))
    yield conn
    await conn.close()


@pytest.fixture
async def runtime(migrated: None):
    conn = await asyncpg.connect(**_dsn_args(ROLE, os.environ["BASE_DB_PASSWORD"]))
    yield conn
    await conn.close()


async def test_role_attributes_are_minimal(admin: asyncpg.Connection) -> None:
    row = await admin.fetchrow(
        "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication, rolcanlogin, rolinherit "
        "FROM pg_roles WHERE rolname = $1",
        ROLE,
    )
    assert row is not None
    assert not (row["rolsuper"] or row["rolcreatedb"] or row["rolcreaterole"] or row["rolbypassrls"] or row["rolreplication"])
    assert row["rolcanlogin"]
    assert await admin.fetchval(
        "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = $1", ROLE
    ) == 0, "svc_base must not be a member of any role"


async def test_role_privileges_are_schema_usage_only(admin: asyncpg.Connection) -> None:
    database = os.environ["POSTGRES_DB"]
    assert await admin.fetchval("SELECT has_schema_privilege($1, 'base', 'USAGE')", ROLE)
    assert not await admin.fetchval("SELECT has_schema_privilege($1, 'base', 'CREATE')", ROLE)
    assert not await admin.fetchval("SELECT has_schema_privilege($1, 'public', 'CREATE')", ROLE)
    assert not await admin.fetchval("SELECT has_database_privilege($1, $2, 'CREATE')", ROLE, database)
    leaked = await admin.fetch(
        "SELECT n.nspname || '.' || c.relname AS rel FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relkind IN ('r','v','m','p','S') AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') "
        "AND (has_table_privilege($1, c.oid, 'SELECT,INSERT,UPDATE,DELETE') "
        "     OR has_any_column_privilege($1, c.oid, 'SELECT,INSERT,UPDATE'))",
        ROLE,
    )
    assert [r["rel"] for r in leaked] == []


async def test_role_cannot_perform_administrator_operations(runtime: asyncpg.Connection) -> None:
    assert await runtime.fetchval("SELECT 1") == 1
    for statement in (
        "CREATE ROLE svc_base_escalation",
        "CREATE DATABASE svc_base_escalation",
        "CREATE SCHEMA svc_base_escalation",
        "CREATE TABLE base.svc_base_escalation (x int)",
        "CREATE TABLE public.svc_base_escalation (x int)",
        "ALTER ROLE svc_base SUPERUSER",
        "SELECT * FROM base.alembic_version",
        "SELECT * FROM auth.users",
    ):
        with pytest.raises(
            (asyncpg.InsufficientPrivilegeError, asyncpg.UndefinedTableError, asyncpg.InvalidSchemaNameError)
        ):
            await runtime.execute(statement)


async def test_role_still_satisfies_the_service_health_check(migrated: None) -> None:
    cfg = BaseServiceAppSettings(
        POSTGRES_HOST=os.environ["POSTGRES_HOST"],
        POSTGRES_USER=ROLE,
        POSTGRES_PASSWORD=os.environ["BASE_DB_PASSWORD"],
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        _env_file=None,
    )
    manager = DatabaseManager(cfg)
    try:
        result = await manager.health_check()
    finally:
        await manager.dispose()
    assert result["status"] == "healthy", result
