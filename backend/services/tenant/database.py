"""Database wiring and schema-scoped base model for the `tenant` service."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from common.database import DatabaseManager, create_schema_base
from common.exceptions import UnauthenticatedException
from common.security import require_service_identity
from shared.context import ActorContext

Base = create_schema_base("tenant")


async def get_db_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """Yield a transactional AsyncSession bound to the `svc_tenant_runtime` pool."""
    db_manager: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if db_manager is None:
        raise RuntimeError("Runtime DatabaseManager is not attached to application state.")
    actor: ActorContext | None = getattr(request.state, "actor_context", None)
    async with db_manager.session(
        tenant_id=actor.tenant_id if actor else None,
        user_id=actor.user_id if actor else None,
        internal_service=False,
    ) as session:
        yield session


async def get_internal_db_session(
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield a transactional AsyncSession on the `svc_tenant_internal` pool after service auth."""
    if not caller.service_name:
        raise UnauthenticatedException("Verified internal service identity is required.")
    internal_db_manager: DatabaseManager | None = getattr(request.app.state, "internal_db_manager", None)
    if internal_db_manager is None:
        raise RuntimeError("Internal DatabaseManager is not attached to application state.")
    actor: ActorContext | None = getattr(request.state, "actor_context", None)
    async with internal_db_manager.session(
        tenant_id=(actor.tenant_id if actor else caller.tenant_id),
        user_id=(actor.user_id if actor else caller.user_id),
        internal_service=True,
    ) as session:
        yield session
