"""Database wiring, dual-role pools, and hardened session guards for `authorization`."""

from __future__ import annotations

from collections.abc import AsyncGenerator

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from common.database import DatabaseManager, create_schema_base
from common.exceptions import ForbiddenException, UnauthenticatedException
from common.security import require_service_identity
from shared.context import ActorContext

Base = create_schema_base("authorization")


async def get_db_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """Yield a transactional AsyncSession on the restricted `svc_authz_runtime` pool."""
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
    """Yield a transactional AsyncSession on `svc_authz_internal` after cryptographic service auth."""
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


async def require_platform_operator(
    request: Request,
    caller: ActorContext = Depends(require_service_identity),
) -> ActorContext:
    """Cryptographically require a gateway-authenticated platform user with verified MFA (`amr`)."""
    if caller.service_name != "gateway":
        raise ForbiddenException(
            "Platform endpoints must be invoked through the verified API Gateway.",
            error_code="PLATFORM_GATEWAY_REQUIRED",
        )
    if caller.actor_type != "user" or caller.user_id is None or caller.session_id is None:
        raise UnauthenticatedException("Authenticated platform operator identity is required.")
    if caller.tenant_id is not None:
        raise ForbiddenException(
            "Platform operations cannot execute inside a hospital tenant context.",
            error_code="TENANT_CONTEXT_NOT_ALLOWED",
        )
    if "mfa" not in caller.amr:
        raise ForbiddenException(
            "Multi-factor authentication (MFA) assurance is required for platform operations.",
            error_code="MFA_REQUIRED",
        )
    request.state.actor_context = caller
    return caller


async def get_platform_db_session(
    request: Request,
    caller: ActorContext = Depends(require_platform_operator),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield a restricted `svc_authz_platform` session scoped strictly by RLS to platform (`tenant_id IS NULL`) rows."""
    platform_db_manager: DatabaseManager | None = getattr(request.app.state, "platform_db_manager", None)
    if platform_db_manager is None:
        raise RuntimeError("Platform DatabaseManager is not attached to application state.")
    async with platform_db_manager.session(
        tenant_id=None,
        user_id=caller.user_id,
        internal_service=False,
    ) as session:
        yield session
