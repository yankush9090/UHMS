"""Database wiring and schema-scoped base model for the BASE service."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from common.database import DatabaseManager, create_schema_base

Base = create_schema_base("base")


async def get_db_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding a transactional AsyncSession for the BASE service."""
    db_manager: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if db_manager is None:
        raise RuntimeError("DatabaseManager is not attached to application state.")
    async with db_manager.session() as session:
        yield session
