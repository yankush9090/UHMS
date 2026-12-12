"""Integration tests verifying Alembic migrations inside the 'base' schema."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text

from common.database import DatabaseManager
from config.config import get_settings

pytestmark = pytest.mark.integration


async def test_alembic_upgrade_creates_base_version_table() -> None:
    alembic_ini = Path(__file__).resolve().parents[2] / "backend" / "services" / "base" / "alembic.ini"
    alembic_cfg = Config(str(alembic_ini))
    await asyncio.to_thread(command.upgrade, alembic_cfg, "head")

    settings = get_settings(service_name="base", postgres_schema="base")
    db = DatabaseManager(settings)
    db.connect()
    try:
        async with db.session() as session:
            exists = await session.scalar(
                text(
                    "SELECT to_regclass('base.alembic_version') IS NOT NULL"
                )
            )
            assert exists is True
    finally:
        await db.dispose()
