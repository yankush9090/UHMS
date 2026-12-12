"""Integration tests for PostgreSQL connectivity, pooling, and schema isolation."""

from __future__ import annotations

import pytest
from sqlalchemy import text

from common.database import DatabaseManager
from config.config import get_settings

pytestmark = pytest.mark.integration


async def test_postgres_connectivity_and_schema_isolation() -> None:
    settings = get_settings(service_name="base", postgres_schema="base")
    db = DatabaseManager(settings)
    db.connect()
    try:
        await db.ensure_schema_exists()
        health = await db.health_check()
        assert health["status"] == "healthy"

        async with db.session() as session:
            result = await session.scalar(text("SELECT current_schema()"))
            assert result == "base"
    finally:
        await db.dispose()
