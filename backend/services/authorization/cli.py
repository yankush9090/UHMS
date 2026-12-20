"""Idempotent CLI backfill and reconciliation tool for UHMS Authorization."""

from __future__ import annotations

import argparse
import asyncio
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from common.database import DatabaseManager
from common.redis import RedisManager
from services.authorization.config import get_authorization_settings
from services.authorization.models import BootstrapStatus, RolloutEnforcementMode, TenantRolloutState
from services.authorization.schemas import BootstrapOwnerProvisionRequest
from services.authorization.service import AuthorizationService


async def reconcile_bootstrap_owners(pairs: list[tuple[UUID, UUID]]) -> int:
    """Idempotently backfill `hospital_owner` role assignments and `tenant_rollout_states`."""
    cfg = get_authorization_settings()
    internal_db = DatabaseManager(cfg.internal_db_settings(), allow_internal_service=True)
    redis = RedisManager(cfg)
    await redis.connect()
    internal_db.connect()
    svc = AuthorizationService(settings=cfg, redis_manager=redis, internal_db_manager=internal_db)
    count = 0
    try:
        for tid, uid in pairs:
            async with internal_db.session(tenant_id=tid, user_id=uid, internal_service=True) as session:
                await svc.bootstrap_owner_internal(
                    session,
                    payload=BootstrapOwnerProvisionRequest(
                        tenant_id=tid,
                        user_id=uid,
                        reason="Idempotent CLI bootstrap_owner backfill",
                    ),
                )
                count += 1
    finally:
        await internal_db.dispose()
        await redis.close()
    return count


async def set_tenant_rollout_mode(tenant_id: UUID, mode: RolloutEnforcementMode) -> None:
    """Safely transition a hospital tenant enforcement mode (`bootstrap_only` | `pdp_shadow_audit` | `pdp_strict`)."""
    cfg = get_authorization_settings()
    internal_db = DatabaseManager(cfg.internal_db_settings(), allow_internal_service=True)
    internal_db.connect()
    try:
        async with internal_db.session(internal_service=True) as session:
            row = (
                await session.execute(select(TenantRolloutState).where(TenantRolloutState.tenant_id == tenant_id))
            ).scalar_one_or_none()
            if row is None:
                await session.execute(
                    pg_insert(TenantRolloutState).values(
                        tenant_id=tenant_id,
                        bootstrap_status=BootstrapStatus.PENDING,
                        enforcement_mode=mode,
                        updated_at=datetime.now(UTC),
                    )
                )
            else:
                if mode == RolloutEnforcementMode.PDP_STRICT and row.bootstrap_status != BootstrapStatus.COMPLETED:
                    raise RuntimeError(
                        f"Refusing pdp_strict for tenant {tenant_id}: bootstrap_status is {row.bootstrap_status.value}"
                    )
                row.enforcement_mode = mode
                row.updated_at = datetime.now(UTC)
            await session.commit()
    finally:
        await internal_db.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="UHMS Authorization bootstrap reconciliation CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("reconcile-bootstrap", help="Backfill TENANT_ID:USER_ID bootstrap owner pairs")
    b.add_argument("pairs", nargs="+", help="<tenant_uuid>:<user_uuid>")

    r = sub.add_parser("set-rollout", help="Set enforcement mode for tenant")
    r.add_argument("tenant_id", type=UUID)
    r.add_argument("mode", choices=[m.value for m in RolloutEnforcementMode])

    args = parser.parse_args()
    if args.cmd == "reconcile-bootstrap":
        parsed = [(UUID(p.split(":", 1)[0]), UUID(p.split(":", 1)[1])) for p in args.pairs]
        res = asyncio.run(reconcile_bootstrap_owners(parsed))
        print(f"Reconciled {res} bootstrap owner assignments.")
    elif args.cmd == "set-rollout":
        asyncio.run(set_tenant_rollout_mode(args.tenant_id, RolloutEnforcementMode(args.mode)))
        print(f"Updated tenant {args.tenant_id} rollout mode to {args.mode}.")


if __name__ == "__main__":
    main()
