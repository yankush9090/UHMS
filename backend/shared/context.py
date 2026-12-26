"""Immutable trusted actor and tenant-context contracts shared across UHMS services."""

from __future__ import annotations

from contextvars import ContextVar, Token
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

ActorType = Literal["user", "service", "anonymous"]


class ActorContext(BaseModel):
    """Immutable request-scoped identity and tenant context."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID | None = None
    session_id: UUID | None = None
    actor_type: ActorType = "anonymous"
    service_name: str | None = None
    tenant_id: UUID | None = None
    branch_id: UUID | None = None
    amr: tuple[str, ...] = ()
    mfa_verified_at: int | None = None
    correlation_id: str | None = None


actor_context_ctx: ContextVar[ActorContext | None] = ContextVar("actor_context", default=None)


def get_actor_context() -> ActorContext | None:
    """Return the active request ActorContext if bound."""
    return actor_context_ctx.get()


def set_actor_context(context: ActorContext) -> Token[ActorContext | None]:
    """Bind an ActorContext to the current async execution context."""
    return actor_context_ctx.set(context)


def reset_actor_context(token: Token[ActorContext | None]) -> None:
    """Restore the previous ActorContext when exiting a request scope."""
    actor_context_ctx.reset(token)
