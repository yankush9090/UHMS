"""Integration tests for Tenant DB role isolation, composite FKs, RLS, Gateway context, and consumer idempotency."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import desc, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError

from common.database import DatabaseManager
from common.redis import RedisManager
from common.security import (
    JWKSKeyStore,
    encode_eddsa_jwt,
    generate_ed25519_keypair,
    load_ed25519_private_key,
    load_ed25519_public_key,
    mint_service_token,
    require_service_identity,
    verify_actor_assertion,
)
from config.config import get_settings
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app
from services.tenant.config import TenantSettings
from services.tenant.main import create_tenant_app
from services.tenant.models import TenantOutboxEvent, TenantStatus
from shared.events import EventEnvelope

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parents[2]


async def _clear_gateway_ip_rate_limits(redis_client) -> None:
    """Delete only the gateway per-IP rate-limit counters (`rl:gw:ip:*`) left in the shared test Redis.

    Every in-process gateway in the suite appears as the same client IP, and the counter is a fixed 60 s window,
    so on a fast runner earlier modules' requests are still counted here. Targeted deletion only: never FLUSHDB,
    and `rl:login:*`, tenant-context gates, revocations and authorization caches are left alone.
    """
    assert redis_client is not None
    stale = [key async for key in redis_client.scan_iter(match="rl:gw:ip:*", count=500)]
    if stale:
        await redis_client.delete(*stale)


def _run_tenant_migrations() -> None:
    tenant_ini = _ROOT / "backend" / "services" / "tenant" / "alembic.ini"
    command.upgrade(Config(str(tenant_ini)), "head")


async def test_svc_tenant_role_rls_and_composite_constraints() -> None:
    await asyncio.to_thread(_run_tenant_migrations)

    admin_settings = get_settings(service_name="tenant", postgres_schema="tenant")
    admin_db = DatabaseManager(admin_settings)
    admin_db.connect()
    try:
        async with admin_db.session(internal_service=True) as s:
            roles = {
                row[0]: tuple(row[1:])
                for row in (
                    await s.execute(
                        text(
                            "SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolcanlogin "
                            "FROM pg_roles WHERE rolname IN ('svc_tenant_runtime', 'svc_tenant_internal', 'svc_tenant')"
                        )
                    )
                ).all()
            }
            assert roles["svc_tenant_runtime"] == (False, False, False, False, True)
            assert roles["svc_tenant_internal"] == (False, False, False, False, True)
            if "svc_tenant" in roles:
                assert roles["svc_tenant"][4] is False

            schema_owner = await s.scalar(
                text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'tenant'")
            )
            table_owners = (
                await s.execute(
                    text("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'tenant'")
                )
            ).all()
            assert schema_owner not in {"svc_tenant_runtime", "svc_tenant_internal", "svc_tenant"}
            assert all(owner not in {"svc_tenant_runtime", "svc_tenant_internal", "svc_tenant"} for _, owner in table_owners)

            # Seed two isolated hospitals (H1, H2) via admin connection to test composite FKs & RLS
            h1, h2 = uuid4(), uuid4()
            b1_h1, b2_h1, b1_h2 = uuid4(), uuid4(), uuid4()
            dept_b1, bld1, flr1 = uuid4(), uuid4(), uuid4()
            idem_key = f"idem-rls-{uuid4().hex[:8]}"
            proc_evt_id = uuid4()
            await s.execute(
                text(
                    "INSERT INTO tenant.hospitals (id, code, name, legal_name, status) "
                    "VALUES (:h1, :c1, 'H1', 'H1 Legal', 'active'), (:h2, :c2, 'H2', 'H2 Legal', 'active')"
                ),
                {"h1": h1, "c1": f"H1{uuid4().hex[:6].upper()}", "h2": h2, "c2": f"H2{uuid4().hex[:6].upper()}"},
            )
            await s.execute(
                text(
                    "INSERT INTO tenant.branches (id, tenant_id, code, name, branch_type, status, is_primary) "
                    "VALUES (:b1, :h1, 'B1', 'H1 B1', 'main', 'active', true), "
                    "(:b2, :h1, 'B2', 'H1 B2', 'satellite', 'active', false), "
                    "(:b3, :h2, 'B1', 'H2 B1', 'main', 'active', true)"
                ),
                {"b1": b1_h1, "h1": h1, "b2": b2_h1, "b3": b1_h2, "h2": h2},
            )
            await s.execute(
                text(
                    "INSERT INTO tenant.departments (id, tenant_id, branch_id, code, name, department_type) "
                    "VALUES (:d1, :h1, :b1, 'OPD1', 'OPD One', 'opd')"
                ),
                {"d1": dept_b1, "h1": h1, "b1": b1_h1},
            )
            await s.execute(
                text(
                    "INSERT INTO tenant.buildings (id, tenant_id, branch_id, code, name) "
                    "VALUES (:bld1, :h1, :b1, 'BLD1', 'Block A')"
                ),
                {"bld1": bld1, "h1": h1, "b1": b1_h1},
            )
            await s.execute(
                text(
                    "INSERT INTO tenant.floors (id, tenant_id, branch_id, building_id, floor_number, name) "
                    "VALUES (:flr1, :h1, :b1, :bld1, 1, 'Floor 1')"
                ),
                {"flr1": flr1, "h1": h1, "b1": b1_h1, "bld1": bld1},
            )
            await s.execute(
                text(
                    "INSERT INTO tenant.onboarding_idempotency (idempotency_key, request_hash, hospital_id, response_snapshot) "
                    "VALUES (:k, 'hash', :h1, '{}'::jsonb)"
                ),
                {"k": idem_key, "h1": h1},
            )
            await s.execute(
                text(
                    "INSERT INTO tenant.processed_events (event_id, event_name) "
                    "VALUES (:eid, 'auth.user.status_changed.v1')"
                ),
                {"eid": proc_evt_id},
            )
    finally:
        await admin_db.dispose()

    base_tenant_cfg = TenantSettings()
    dual_cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=admin_settings.POSTGRES_HOST,
        POSTGRES_PORT=admin_settings.POSTGRES_PORT,
        POSTGRES_USER=base_tenant_cfg.TENANT_RUNTIME_DB_USER,
        POSTGRES_PASSWORD=base_tenant_cfg.TENANT_RUNTIME_DB_PASSWORD or "",
        TENANT_RUNTIME_DB_USER=base_tenant_cfg.TENANT_RUNTIME_DB_USER,
        TENANT_RUNTIME_DB_PASSWORD=base_tenant_cfg.TENANT_RUNTIME_DB_PASSWORD,
        TENANT_INTERNAL_DB_USER=base_tenant_cfg.TENANT_INTERNAL_DB_USER,
        TENANT_INTERNAL_DB_PASSWORD=base_tenant_cfg.TENANT_INTERNAL_DB_PASSWORD,
        POSTGRES_DB=admin_settings.POSTGRES_DB,
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        DB_POOL_SIZE=1,
        DB_MAX_OVERFLOW=0,
        INTERNAL_DB_POOL_SIZE=1,
        INTERNAL_DB_MAX_OVERFLOW=0,
    )
    runtime_db = DatabaseManager(dual_cfg.runtime_db_settings(), allow_internal_service=False)
    internal_db = DatabaseManager(dual_cfg.internal_db_settings(), allow_internal_service=True)
    runtime_db.connect()
    internal_db.connect()
    try:
        # 1. Both roles are blocked from auth and base schemas
        for pool in (runtime_db, internal_db):
            for forbidden_sql in (
                "SELECT version_num FROM base.alembic_version",
                "SELECT id FROM auth.users LIMIT 1",
            ):
                with pytest.raises(ProgrammingError):
                    async with pool.session() as s:
                        await s.execute(text(forbidden_sql))

        # 2. App-level guard blocks internal_service=True on runtime pool
        with pytest.raises(RuntimeError):
            async with runtime_db.session(internal_service=True):
                pass

        # 3. Runtime role CANNOT activate internal RLS via app.internal_service='true' or SET ROLE
        async with runtime_db.session() as s:
            assert await s.scalar(text("SELECT current_user")) == "svc_tenant_runtime"
            await s.execute(text("SELECT set_config('app.internal_service', 'true', true)"))
            assert (await s.execute(text("SELECT id FROM tenant.hospitals WHERE id IN (:h1, :h2)"), {"h1": h1, "h2": h2})).scalars().all() == []
            assert (await s.execute(text("SELECT id FROM tenant.branches WHERE id IN (:b1, :b2, :b3)"), {"b1": b1_h1, "b2": b2_h1, "b3": b1_h2})).scalars().all() == []
            assert (await s.execute(text("SELECT id FROM tenant.departments WHERE id = :d1"), {"d1": dept_b1})).scalars().all() == []
            assert (await s.execute(text("SELECT id FROM tenant.outbox_events"))).scalars().all() == []

        for denied_sql in (
            "SELECT idempotency_key FROM tenant.onboarding_idempotency",
            "SELECT event_id FROM tenant.processed_events",
            "INSERT INTO tenant.hospitals (id, code, name, legal_name, status) VALUES (gen_random_uuid(), 'ROGUE', 'Rogue', 'Rogue', 'active')",
            "SET LOCAL ROLE svc_tenant_internal",
        ):
            with pytest.raises(ProgrammingError):
                async with runtime_db.session() as s:
                    await s.execute(text("SELECT set_config('app.internal_service', 'true', true)"))
                    await s.execute(text(denied_sql))

        # 4. Internal role fails closed without internal_service=True, succeeds with it, and clears on pool reuse
        async with internal_db.session(internal_service=False) as s:
            assert await s.scalar(text("SELECT current_user")) == "svc_tenant_internal"
            assert (await s.execute(text("SELECT id FROM tenant.hospitals WHERE id IN (:h1, :h2)"), {"h1": h1, "h2": h2})).scalars().all() == []
            assert (await s.execute(text("SELECT idempotency_key FROM tenant.onboarding_idempotency WHERE idempotency_key = :k"), {"k": idem_key})).scalars().all() == []
            assert (await s.execute(text("SELECT event_id FROM tenant.processed_events WHERE event_id = :eid"), {"eid": proc_evt_id})).scalars().all() == []

        async with internal_db.session(internal_service=True) as s:
            seen_h = set((await s.execute(text("SELECT id FROM tenant.hospitals WHERE id IN (:h1, :h2)"), {"h1": h1, "h2": h2})).scalars().all())
            assert seen_h == {h1, h2}
            assert (await s.execute(text("SELECT idempotency_key FROM tenant.onboarding_idempotency WHERE idempotency_key = :k"), {"k": idem_key})).scalar_one() == idem_key
            assert (await s.execute(text("SELECT event_id FROM tenant.processed_events WHERE event_id = :eid"), {"eid": proc_evt_id})).scalar_one() == proc_evt_id

        # Pool reuse with internal_service=False resets app.internal_service cleanly back to empty
        async with internal_db.session(internal_service=False) as s:
            assert (await s.execute(text("SELECT id FROM tenant.hospitals WHERE id IN (:h1, :h2)"), {"h1": h1, "h2": h2})).scalars().all() == []

        # 5. Tenant T1 runtime pool reads only T1; pooled connection cleared to 0 rows on reuse
        async with runtime_db.session(tenant_id=h1) as s:
            seen_branches = set((await s.execute(text("SELECT id FROM tenant.branches"))).scalars().all())
            assert {b1_h1, b2_h1}.issubset(seen_branches)
            assert b1_h2 not in seen_branches

        async with runtime_db.session() as s:
            assert (await s.execute(text("SELECT id FROM tenant.branches WHERE id IN (:b1, :b3)"), {"b1": b1_h1, "b3": b1_h2})).scalars().all() == []

        # 6. Composite FK prevents attaching H1 building to H2 tenant_id or wrong branch
        with pytest.raises(IntegrityError):
            async with runtime_db.session(tenant_id=h2) as s:
                await s.execute(
                    text(
                        "INSERT INTO tenant.floors (id, tenant_id, branch_id, building_id, floor_number, name) "
                        "VALUES (:id, :h2, :b3, :bld1, 9, 'Cross-Tenant Floor')"
                    ),
                    {"id": uuid4(), "h2": h2, "b3": b1_h2, "bld1": bld1},
                )

        # 7. DB trigger rejects linking a Ward in Branch B2 to a Department owned by Branch B1
        with pytest.raises(DBAPIError):
            flr_b2 = uuid4()
            bld_b2 = uuid4()
            async with runtime_db.session(tenant_id=h1) as s:
                await s.execute(
                    text("INSERT INTO tenant.buildings (id, tenant_id, branch_id, code, name) VALUES (:bld, :h1, :b2, 'BLDB2', 'B2 Block')"),
                    {"bld": bld_b2, "h1": h1, "b2": b2_h1},
                )
                await s.execute(
                    text("INSERT INTO tenant.floors (id, tenant_id, branch_id, building_id, floor_number, name) VALUES (:flr, :h1, :b2, :bld, 1, 'F1')"),
                    {"flr": flr_b2, "h1": h1, "b2": b2_h1, "bld": bld_b2},
                )
                await s.execute(
                    text(
                        "INSERT INTO tenant.wards (id, tenant_id, branch_id, floor_id, department_id, code, name) "
                        "VALUES (:w, :h1, :b2, :flr, :d1, 'W1', 'Mismatch Ward')"
                    ),
                    {"w": uuid4(), "h1": h1, "b2": b2_h1, "flr": flr_b2, "d1": dept_b1},
                )

        # 8. Trigger prevents updating a Department's branch_id to another branch when referenced by a Ward
        with pytest.raises(DBAPIError):
            ward_b1 = uuid4()
            async with runtime_db.session(tenant_id=h1) as s:
                await s.execute(
                    text(
                        "INSERT INTO tenant.wards (id, tenant_id, branch_id, floor_id, department_id, code, name) "
                        "VALUES (:w, :h1, :b1, :flr, :d1, 'W_B1', 'Branch 1 Ward')"
                    ),
                    {"w": ward_b1, "h1": h1, "b1": b1_h1, "flr": flr1, "d1": dept_b1},
                )
                await s.execute(
                    text("UPDATE tenant.departments SET branch_id = :b2 WHERE id = :d1"),
                    {"b2": b2_h1, "d1": dept_b1},
                )
    finally:
        await runtime_db.dispose()
        await internal_db.dispose()


async def test_tenant_full_lifecycle_security_and_auth_event_consumer() -> None:
    await asyncio.to_thread(_run_tenant_migrations)

    base_settings = get_settings()
    env_tenant_cfg = TenantSettings()
    runtime_pw = env_tenant_cfg.TENANT_RUNTIME_DB_PASSWORD or ""
    internal_pw = env_tenant_cfg.TENANT_INTERNAL_DB_PASSWORD or ""
    auth_jwt_priv, _ = generate_ed25519_keypair()
    tenant_jwt_priv, _ = generate_ed25519_keypair()
    gw_svc_priv, _ = generate_ed25519_keypair()

    auth_priv_obj = load_ed25519_private_key(auth_jwt_priv)
    gw_priv_obj = load_ed25519_private_key(gw_svc_priv)

    tenant_settings = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=base_settings.POSTGRES_HOST,
        POSTGRES_PORT=base_settings.POSTGRES_PORT,
        POSTGRES_USER=env_tenant_cfg.TENANT_RUNTIME_DB_USER,
        POSTGRES_PASSWORD=runtime_pw,
        TENANT_RUNTIME_DB_USER=env_tenant_cfg.TENANT_RUNTIME_DB_USER,
        TENANT_RUNTIME_DB_PASSWORD=runtime_pw,
        TENANT_INTERNAL_DB_USER=env_tenant_cfg.TENANT_INTERNAL_DB_USER,
        TENANT_INTERNAL_DB_PASSWORD=internal_pw,
        POSTGRES_DB=base_settings.POSTGRES_DB,
        REDIS_ENABLED=True,
        REDIS_HOST=base_settings.REDIS_HOST,
        REDIS_PORT=base_settings.REDIS_PORT,
        REDIS_PASSWORD=base_settings.REDIS_PASSWORD,
        RABBITMQ_ENABLED=False,
        TENANT_JWT_PRIVATE_KEY_PEM=tenant_jwt_priv,
    )
    gw_settings = GatewaySettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        REDIS_ENABLED=True,
        REDIS_HOST=base_settings.REDIS_HOST,
        REDIS_PORT=base_settings.REDIS_PORT,
        REDIS_PASSWORD=base_settings.REDIS_PASSWORD,
        RABBITMQ_ENABLED=False,
        TENANT_SERVICE_URL="http://tenant-service:8000",
        GATEWAY_SERVICE_PRIVATE_KEY_PEM=gw_svc_priv,
        # Test-only headroom (production default is 120 per 60 s per IP); all requests share one in-process IP.
        GATEWAY_RATE_LIMIT_MAX=5000,
    )

    tenant_app = create_tenant_app(
        tenant_settings,
        service_public_keys={"svc-gateway-v1": gw_priv_obj.public_key()},
        enable_workers=False,
    )

    def _mint_user_jwt(uid: UUID, sid: UUID) -> str:
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        return encode_eddsa_jwt(
            {
                "iss": "uhms-auth",
                "aud": "uhms-api",
                "sub": str(uid),
                "sid": str(sid),
                "jti": str(uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=15)).timestamp()),
                "token_type": "access",
                "amr": ["pwd"],
                "ver": 1,
            },
            private_key=auth_priv_obj,
            kid="auth-ed25519-v1",
        )

    async with (
        tenant_app.router.lifespan_context(tenant_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=tenant_app),
            base_url="http://tenant-service:8000",
        ) as tenant_direct_client,
    ):
        gw_app = create_gateway_app(
            gw_settings,
            http_client=tenant_direct_client,
            jwks_store=JWKSKeyStore(static_keys={"auth-ed25519-v1": auth_priv_obj.public_key()}),
            tenant_jwks_store=JWKSKeyStore(
                static_keys={"tenant-ed25519-v1": load_ed25519_private_key(tenant_jwt_priv).public_key()}
            ),
        )
        async with (
            gw_app.router.lifespan_context(gw_app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gw_app),
                base_url="http://gateway:8000",
            ) as gw_client,
        ):
            await _clear_gateway_ip_rate_limits(tenant_app.state.redis_manager.get_client())
            owner_id, member_id = uuid4(), uuid4()
            owner_sid, member_sid = uuid4(), uuid4()
            owner_jwt = _mint_user_jwt(owner_id, owner_sid)
            member_jwt = _mint_user_jwt(member_id, member_sid)

            svc_tok = mint_service_token(
                caller_service="gateway",
                target_service="tenant",
                private_key=gw_priv_obj,
                kid="svc-gateway-v1",
            )
            hosp_code = f"UHMS{uuid4().hex[:6].upper()}"
            idem_key = f"onboard-{uuid4().hex[:10]}"
            onboard_body = {
                "code": hosp_code,
                "name": "Apex Care Hospital",
                "legal_name": "Apex Care Medical Pvt Ltd",
                "bootstrap_owner_user_id": str(owner_id),
                "initial_branch_code": "MAIN",
                "initial_branch_name": "Main Hospital",
                "max_branches": 2,
            }

            # 1. Gateway blocks internal onboarding
            assert (await gw_client.post("/api/v1/internal/v1/tenant/hospitals", json=onboard_body)).status_code == 404

            # 2. Idempotent internal onboarding
            r_onb1 = await tenant_direct_client.post(
                "/internal/v1/tenant/hospitals",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": idem_key},
                json=onboard_body,
            )
            assert r_onb1.status_code == 201, r_onb1.text
            r_onb_replay = await tenant_direct_client.post(
                "/internal/v1/tenant/hospitals",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": idem_key},
                json=onboard_body,
            )
            assert r_onb_replay.status_code == 201
            assert r_onb_replay.json()["data"]["hospital"]["id"] == r_onb1.json()["data"]["hospital"]["id"]

            r_onb_mismatch = await tenant_direct_client.post(
                "/internal/v1/tenant/hospitals",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": idem_key},
                json={**onboard_body, "name": "Different Hospital"},
            )
            assert r_onb_mismatch.status_code == 409
            assert r_onb_mismatch.json()["error"]["code"] == "IDEMPOTENCY_KEY_CONFLICT"

            tenant_id = UUID(r_onb1.json()["data"]["hospital"]["id"])
            main_branch_id = UUID(r_onb1.json()["data"]["primary_branch"]["id"])

            # 3. Owner discovery & context select (branchless all_branches=True)
            r_my = await gw_client.get(
                "/api/v1/tenant/my-tenants",
                headers={"Authorization": f"Bearer {owner_jwt}"},
            )
            assert r_my.status_code == 200
            assert len(r_my.json()["data"]) == 1

            r_ctx_owner = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_id)},
            )
            assert r_ctx_owner.status_code == 200
            owner_tctx = r_ctx_owner.json()["data"]["tenant_context_token"]
            owner_headers = {"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": owner_tctx}

            # Missing X-Tenant-Context on tenant-scoped route fails closed (403)
            assert (await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {owner_jwt}"})).status_code == 403

            # 4. Create secondary branch, facility hierarchy, & enforce inactive branch restriction for branchless owner
            r_br2 = await gw_client.post(
                "/api/v1/tenant/branches",
                headers=owner_headers,
                json={"code": "NORTH", "name": "North Wing", "branch_type": "satellite"},
            )
            assert r_br2.status_code == 201
            north_branch_id = UUID(r_br2.json()["data"]["id"])

            # Deactivate North branch and verify tenant-wide owner CANNOT create building in inactive branch
            r_deact = await gw_client.patch(
                f"/api/v1/tenant/branches/{north_branch_id}",
                headers=owner_headers,
                json={"status": "inactive"},
            )
            assert r_deact.status_code == 200
            r_bld_inactive = await gw_client.post(
                "/api/v1/tenant/buildings",
                headers=owner_headers,
                json={"branch_id": str(north_branch_id), "code": "NB1", "name": "North Block"},
            )
            assert r_bld_inactive.status_code == 403
            assert r_bld_inactive.json()["error"]["code"] == "BRANCH_INACTIVE"

            # Reactivate North branch and create full facility hierarchy
            assert (await gw_client.patch(f"/api/v1/tenant/branches/{north_branch_id}", headers=owner_headers, json={"status": "active"})).status_code == 200
            r_dept = await gw_client.post(
                "/api/v1/tenant/departments",
                headers=owner_headers,
                json={"branch_id": str(north_branch_id), "code": "CARD", "name": "Cardiology", "department_type": "opd"},
            )
            assert r_dept.status_code == 201
            r_bld = await gw_client.post(
                "/api/v1/tenant/buildings",
                headers=owner_headers,
                json={"branch_id": str(north_branch_id), "code": "NB1", "name": "North Block"},
            )
            assert r_bld.status_code == 201
            r_flr = await gw_client.post(
                "/api/v1/tenant/floors",
                headers=owner_headers,
                json={"branch_id": str(north_branch_id), "building_id": r_bld.json()["data"]["id"], "floor_number": 1, "name": "First"},
            )
            assert r_flr.status_code == 201
            r_ward = await gw_client.post(
                "/api/v1/tenant/wards",
                headers=owner_headers,
                json={"branch_id": str(north_branch_id), "floor_id": r_flr.json()["data"]["id"], "department_id": r_dept.json()["data"]["id"], "code": "W1", "name": "Ward 1"},
            )
            assert r_ward.status_code == 201
            r_room = await gw_client.post(
                "/api/v1/tenant/rooms",
                headers=owner_headers,
                json={"branch_id": str(north_branch_id), "ward_id": r_ward.json()["data"]["id"], "room_number": "101", "capacity": 2},
            )
            assert r_room.status_code == 201

            # 5. Membership management, anti-escalation, revocation & reactivation version enforcement
            r_esc = await gw_client.post(
                "/api/v1/tenant/memberships",
                headers=owner_headers,
                json={"user_id": str(member_id), "all_branches": False, "branch_ids": [str(main_branch_id)], "is_bootstrap_owner": True},
            )
            assert r_esc.status_code == 422

            r_mem = await gw_client.post(
                "/api/v1/tenant/memberships",
                headers=owner_headers,
                json={"user_id": str(member_id), "all_branches": False, "branch_ids": [str(main_branch_id)]},
            )
            assert r_mem.status_code == 201

            # Branch-restricted user cannot select branchless token nor North branch
            assert (await gw_client.post("/api/v1/tenant/context/select", headers={"Authorization": f"Bearer {member_jwt}"}, json={"tenant_id": str(tenant_id)})).status_code == 403
            assert (await gw_client.post("/api/v1/tenant/context/select", headers={"Authorization": f"Bearer {member_jwt}"}, json={"tenant_id": str(tenant_id), "branch_id": str(north_branch_id)})).status_code == 403

            r_m_ctx1 = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {member_jwt}"},
                json={"tenant_id": str(tenant_id), "branch_id": str(main_branch_id)},
            )
            assert r_m_ctx1.status_code == 200
            m_tctx_v1 = r_m_ctx1.json()["data"]["tenant_context_token"]
            assert (await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {member_jwt}", "X-Tenant-Context": m_tctx_v1})).status_code == 200
            # Non-owner blocked from creating branches (temporary bootstrap-owner guard)
            assert (await gw_client.post("/api/v1/tenant/branches", headers={"Authorization": f"Bearer {member_jwt}", "X-Tenant-Context": m_tctx_v1}, json={"code": "ROGUE", "name": "Rogue"})).status_code == 403

            # Suspend member -> v1 rejected (MEMBERSHIP_REVOKED) -> Reactivate -> v1 STILL rejected (TENANT_CONTEXT_STALE), fresh v2 succeeds!
            assert (await gw_client.patch(f"/api/v1/tenant/memberships/{member_id}", headers=owner_headers, json={"status": "suspended"})).status_code == 200
            r_rev_use = await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {member_jwt}", "X-Tenant-Context": m_tctx_v1})
            assert r_rev_use.status_code == 403
            assert r_rev_use.json()["error"]["code"] == "MEMBERSHIP_REVOKED"

            assert (await gw_client.patch(f"/api/v1/tenant/memberships/{member_id}", headers=owner_headers, json={"status": "active"})).status_code == 200
            r_old_after_react = await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {member_jwt}", "X-Tenant-Context": m_tctx_v1})
            assert r_old_after_react.status_code == 403
            assert r_old_after_react.json()["error"]["code"] == "TENANT_CONTEXT_STALE"

            r_m_ctx_fresh = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {member_jwt}"},
                json={"tenant_id": str(tenant_id), "branch_id": str(main_branch_id)},
            )
            assert r_m_ctx_fresh.status_code == 200
            m_tctx_fresh = r_m_ctx_fresh.json()["data"]["tenant_context_token"]
            assert (await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {member_jwt}", "X-Tenant-Context": m_tctx_fresh})).status_code == 200

            # 6. Consumed `auth.user.status_changed.v1` auto-suspends active membership idempotently
            evt = EventEnvelope(
                event_name="auth.user.status_changed.v1",
                source_service="auth",
                payload={"user_id": str(member_id), "new_status": "suspended"},
            )
            async with tenant_app.state.internal_db_manager.session(internal_service=True) as s:
                await tenant_app.state.tenant_service.handle_auth_event(s, tenant_app.state.redis_manager, evt)
            async with tenant_app.state.internal_db_manager.session(internal_service=True) as s:
                # Duplicate delivery is idempotent
                await tenant_app.state.tenant_service.handle_auth_event(s, tenant_app.state.redis_manager, evt)

            r_post_auth_susp = await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {member_jwt}", "X-Tenant-Context": m_tctx_fresh})
            assert r_post_auth_susp.status_code == 403
            assert r_post_auth_susp.json()["error"]["code"] == "MEMBERSHIP_REVOKED"

            # 7. Hospital lifecycle suspend & reactivate invalidates prior tokens and permits fresh context
            r_susp_h = await tenant_direct_client.patch(
                f"/internal/v1/tenant/hospitals/{tenant_id}/lifecycle",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                json={"status": "suspended", "reason": "Compliance review"},
            )
            assert r_susp_h.status_code == 200
            assert (await gw_client.get("/api/v1/tenant/current", headers=owner_headers)).status_code == 403
            assert (await tenant_direct_client.patch(
                f"/internal/v1/tenant/hospitals/{tenant_id}/lifecycle",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                json={"status": "active", "reason": "Cleared"},
            )).status_code == 200
            r_owner_fresh = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_id)},
            )
            assert r_owner_fresh.status_code == 200
            assert (await gw_client.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": r_owner_fresh.json()["data"]["tenant_context_token"]})).status_code == 200

            # 8. Safe Redis over-revocation policy:
            # 8a. "revoked" Redis gate MUST fail closed on /context/select (never self-cleared)
            rc = tenant_app.state.redis_manager.get_client()
            assert rc is not None
            await rc.setex(f"tctx:gate:{tenant_id}:{owner_id}", 300, "revoked")
            r_rev_select = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_id)},
            )
            assert r_rev_select.status_code == 403
            assert r_rev_select.json()["error"]["code"] == "MEMBERSHIP_REVOKED"

            # 8b. Version-bump reconciliation on active membership ("min_ver > db_version") succeeds safely
            await rc.setex(f"tctx:gate:{tenant_id}:{owner_id}", 300, "min_ver:99")
            r_reconcile = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_id)},
            )
            assert r_reconcile.status_code == 200
            assert r_reconcile.json()["data"]["membership_version"] >= 100
            assert (
                await gw_client.get(
                    "/api/v1/tenant/current",
                    headers={
                        "Authorization": f"Bearer {owner_jwt}",
                        "X-Tenant-Context": r_reconcile.json()["data"]["tenant_context_token"],
                    },
                )
            ).status_code == 200

            # 9. Bootstrap owner immutability (cannot be restricted or suspended publicly)
            assert (
                await gw_client.patch(
                    f"/api/v1/tenant/memberships/{owner_id}",
                    headers={
                        "Authorization": f"Bearer {owner_jwt}",
                        "X-Tenant-Context": r_reconcile.json()["data"]["tenant_context_token"],
                    },
                    json={"all_branches": False},
                )
            ).status_code == 403

            # 10. Concurrent idempotent onboarding (5 simultaneous identical requests -> all 201 same hospital)
            conc_idem = f"conc-{uuid4().hex[:10]}"
            conc_payload = {
                "code": f"CONC{uuid4().hex[:5].upper()}",
                "name": "Concurrent General Hospital",
                "legal_name": "Concurrent General Ltd",
                "bootstrap_owner_user_id": str(uuid4()),
            }
            conc_responses = await asyncio.gather(
                *[
                    tenant_direct_client.post(
                        "/internal/v1/tenant/hospitals",
                        headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": conc_idem},
                        json=conc_payload,
                    )
                    for _ in range(5)
                ]
            )
            assert all(r.status_code == 201 for r in conc_responses)
            assert len({r.json()["data"]["hospital"]["id"] for r in conc_responses}) == 1

            # 11. Concurrent context/select + suspend never yields an active post-suspension token
            conc_user_id, conc_sid = uuid4(), uuid4()
            conc_user_jwt = _mint_user_jwt(conc_user_id, conc_sid)
            assert (
                await gw_client.post(
                    "/api/v1/tenant/memberships",
                    headers={
                        "Authorization": f"Bearer {owner_jwt}",
                        "X-Tenant-Context": r_reconcile.json()["data"]["tenant_context_token"],
                    },
                    json={"user_id": str(conc_user_id), "all_branches": True},
                )
            ).status_code == 201
            r_sel_conc, r_susp_conc = await asyncio.gather(
                gw_client.post(
                    "/api/v1/tenant/context/select",
                    headers={"Authorization": f"Bearer {conc_user_jwt}"},
                    json={"tenant_id": str(tenant_id)},
                ),
                gw_client.patch(
                    f"/api/v1/tenant/memberships/{conc_user_id}",
                    headers={
                        "Authorization": f"Bearer {owner_jwt}",
                        "X-Tenant-Context": r_reconcile.json()["data"]["tenant_context_token"],
                    },
                    json={"status": "suspended"},
                ),
            )
            assert r_susp_conc.status_code == 200
            if r_sel_conc.status_code == 200:
                leaked_tctx = r_sel_conc.json()["data"]["tenant_context_token"]
                assert (
                    await gw_client.get(
                        "/api/v1/tenant/current",
                        headers={"Authorization": f"Bearer {conc_user_jwt}", "X-Tenant-Context": leaked_tctx},
                    )
                ).status_code == 403

            # Verify outbox events persisted and dual pools verified
            async with tenant_app.state.internal_db_manager.session(internal_service=True) as s:
                assert await s.scalar(text("SELECT current_user")) == "svc_tenant_internal"
                outbox_names = set(
                    (
                        await s.scalars(
                            select(TenantOutboxEvent.event_name).where(TenantOutboxEvent.tenant_id == tenant_id)
                        )
                    ).all()
                )
            async with tenant_app.state.db_manager.session(tenant_id=tenant_id) as s:
                assert await s.scalar(text("SELECT current_user")) == "svc_tenant_runtime"
            r_ready = await tenant_direct_client.get("/health/ready")
            assert r_ready.status_code == 200
            assert r_ready.json()["dependencies"]["postgres"]["status"] == "healthy"
            assert r_ready.json()["dependencies"]["postgres_internal"]["status"] == "healthy"
            assert {
                "tenant.hospital.registered.v1",
                "tenant.branch.created.v1",
                "tenant.department.created.v1",
                "tenant.membership.granted.v1",
                "tenant.membership.revoked.v1",
                "tenant.hospital.lifecycle_changed.v1",
            }.issubset(outbox_names)


@pytest.mark.integration
async def test_redis_data_loss_and_internal_rls_security() -> None:
    """Verify Redis FLUSHDB/loss fails closed to authoritative PostgreSQL and never revives stale/revoked tokens,
    plus negative tests on internal service dependencies and shared-role RLS isolation."""
    if not os.getenv("INTEGRATION_TESTS"):
        pytest.skip("Set INTEGRATION_TESTS=1 to run PostgreSQL/Redis tenant security integration tests")

    from services.tenant.config import get_tenant_settings
    from services.tenant.database import get_internal_db_session
    from services.tenant.main import create_tenant_app
    from services.tenant.models import Branch, Hospital, TenantMembership
    from shared.context import ActorContext

    auth_priv_pem, auth_pub_pem = generate_ed25519_keypair()
    auth_priv = load_ed25519_private_key(auth_priv_pem)
    auth_pub = load_ed25519_public_key(auth_pub_pem)

    tenant_priv_pem, tenant_pub_pem = generate_ed25519_keypair()
    tenant_pub = load_ed25519_public_key(tenant_pub_pem)

    gw_priv_pem, gw_pub_pem = generate_ed25519_keypair()
    gw_priv = load_ed25519_private_key(gw_priv_pem)

    base_settings = get_settings()
    env_tenant_cfg = TenantSettings()
    settings = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=base_settings.POSTGRES_HOST,
        POSTGRES_PORT=base_settings.POSTGRES_PORT,
        POSTGRES_USER=env_tenant_cfg.TENANT_RUNTIME_DB_USER,
        POSTGRES_PASSWORD=env_tenant_cfg.TENANT_RUNTIME_DB_PASSWORD or base_settings.POSTGRES_PASSWORD,
        TENANT_RUNTIME_DB_USER=env_tenant_cfg.TENANT_RUNTIME_DB_USER,
        TENANT_RUNTIME_DB_PASSWORD=env_tenant_cfg.TENANT_RUNTIME_DB_PASSWORD,
        TENANT_INTERNAL_DB_USER=env_tenant_cfg.TENANT_INTERNAL_DB_USER,
        TENANT_INTERNAL_DB_PASSWORD=env_tenant_cfg.TENANT_INTERNAL_DB_PASSWORD,
        POSTGRES_DB=base_settings.POSTGRES_DB,
        REDIS_ENABLED=True,
        REDIS_HOST=base_settings.REDIS_HOST,
        REDIS_PORT=base_settings.REDIS_PORT,
        REDIS_PASSWORD=base_settings.REDIS_PASSWORD,
        RABBITMQ_ENABLED=False,
        TENANT_JWT_PRIVATE_KEY_PEM=tenant_priv_pem,
    )
    tenant_app = create_tenant_app(
        settings,
        service_public_keys={"gw-k1": gw_pub_pem and load_ed25519_public_key(gw_pub_pem)},
        enable_workers=False,
    )

    gw_settings = GatewaySettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        CORS_ORIGINS=["http://localhost:5173"],
        REDIS_ENABLED=True,
        REDIS_HOST=base_settings.REDIS_HOST,
        REDIS_PORT=base_settings.REDIS_PORT,
        REDIS_PASSWORD=base_settings.REDIS_PASSWORD,
        RABBITMQ_ENABLED=False,
        AUTH_JWT_ISSUER="uhms-auth",
        AUTH_JWT_AUDIENCE="uhms-api",
        TENANT_JWT_ISSUER=settings.TENANT_JWT_ISSUER,
        TENANT_JWT_AUDIENCE=settings.TENANT_JWT_AUDIENCE,
        GATEWAY_SERVICE_KEY_ID="gw-k1",
        GATEWAY_SERVICE_PRIVATE_KEY_PEM=gw_priv_pem,
        TENANT_SERVICE_URL="http://tenant-test",
        # Test-only headroom (production default is 120 per 60 s per IP); all requests share one in-process IP.
        GATEWAY_RATE_LIMIT_MAX=5000,
    )

    def _mint_user_jwt(uid: UUID, sid: UUID) -> str:
        now = datetime.now(UTC)
        return encode_eddsa_jwt(
            {
                "iss": "uhms-auth",
                "aud": "uhms-api",
                "sub": str(uid),
                "sid": str(sid),
                "jti": str(uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=15)).timestamp()),
                "token_type": "access",
                "amr": ["pwd"],
                "ver": 1,
            },
            private_key=auth_priv,
            kid="auth-k1",
        )

    async with (
        tenant_app.router.lifespan_context(tenant_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=tenant_app),
            base_url="http://tenant-test",
        ) as tenant_direct_client,
    ):
        gw_app = create_gateway_app(
            gw_settings,
            http_client=tenant_direct_client,
            jwks_store=JWKSKeyStore(static_keys={"auth-k1": auth_pub}),
            tenant_jwks_store=JWKSKeyStore(static_keys={settings.TENANT_JWT_KEY_ID: tenant_pub}),
        )
        rc = tenant_app.state.redis_manager.get_client()
        assert rc is not None

        async with (
            gw_app.router.lifespan_context(gw_app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_app), base_url="http://gateway-test") as gw_client,
        ):
            await _clear_gateway_ip_rate_limits(rc)
            svc_tok = mint_service_token(
                caller_service="gateway",
                target_service="tenant",
                private_key=gw_priv,
                kid="gw-k1",
            )
            owner_id, owner_sid = uuid4(), uuid4()
            staff_id, staff_sid = uuid4(), uuid4()
            owner_jwt = _mint_user_jwt(owner_id, owner_sid)
            staff_jwt = _mint_user_jwt(staff_id, staff_sid)

            # 1. Negative internal-service authentication tests
            assert (
                await tenant_direct_client.post(
                    "/internal/v1/tenant/context/verify",
                    json={"user_id": str(owner_id), "tenant_id": str(uuid4())},
                )
            ).status_code == 401
            wrong_aud_tok = mint_service_token(
                caller_service="gateway",
                target_service="base",
                private_key=gw_priv,
                kid="gw-k1",
            )
            assert (
                await tenant_direct_client.post(
                    "/internal/v1/tenant/context/verify",
                    headers={"X-Service-Authorization": f"Bearer {wrong_aud_tok}"},
                    json={"user_id": str(owner_id), "tenant_id": str(uuid4())},
                )
            ).status_code == 401

            # Verify get_internal_db_session itself declares require_service_identity
            dep_calls = [
                p.default.dependency
                for p in inspect.signature(get_internal_db_session).parameters.values()
                if p.default is not None and hasattr(p.default, "dependency")
            ]
            assert require_service_identity in dep_calls

            # Onboard Hospital A and Hospital B
            r_a = await tenant_direct_client.post(
                "/internal/v1/tenant/hospitals",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": f"loss-a-{uuid4().hex[:8]}"},
                json={
                    "code": f"RLA{uuid4().hex[:6].upper()}",
                    "name": "Redis Recovery Hospital A",
                    "legal_name": "Redis Recovery A Ltd",
                    "bootstrap_owner_user_id": str(owner_id),
                },
            )
            assert r_a.status_code == 201
            tenant_a = UUID(r_a.json()["data"]["hospital"]["id"])
            branch_a = UUID(r_a.json()["data"]["primary_branch"]["id"])

            r_b = await tenant_direct_client.post(
                "/internal/v1/tenant/hospitals",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": f"loss-b-{uuid4().hex[:8]}"},
                json={
                    "code": f"RLB{uuid4().hex[:6].upper()}",
                    "name": "Redis Recovery Hospital B",
                    "legal_name": "Redis Recovery B Ltd",
                    "bootstrap_owner_user_id": str(uuid4()),
                },
            )
            assert r_b.status_code == 201
            tenant_b = UUID(r_b.json()["data"]["hospital"]["id"])

            # Select active branch context for owner
            r_sel_a = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_a), "branch_id": str(branch_a)},
            )
            assert r_sel_a.status_code == 200
            tok_valid = r_sel_a.json()["data"]["tenant_context_token"]

            # Scenario A: Redis empty restart (`FLUSHDB`) -> valid active token STILL succeeds via PG verification & warms Redis!
            await rc.flushdb()
            assert await rc.dbsize() == 0
            r_recover = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_valid},
            )
            assert r_recover.status_code == 200
            # Verify positive keys were reconstructed in Redis
            assert await rc.get(f"tctx:tenant_gate:{tenant_a}") == "min_ver:1"
            assert await rc.get(f"tctx:gate:{tenant_a}:{owner_id}") == "min_ver:1"
            assert await rc.get(f"tctx:branch_gate:{branch_a}") == "min_ver:1"

            # Scenario B: /context/clear persisted to PG -> remains invalid even after Redis FLUSHDB!
            r_clear = await gw_client.post(
                "/api/v1/tenant/context/clear",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_valid},
            )
            assert r_clear.status_code == 200
            await rc.flushdb()
            r_replay_cleared = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_valid},
            )
            assert r_replay_cleared.status_code == 403
            assert r_replay_cleared.json()["error"]["code"] == "TENANT_CONTEXT_REVOKED"

            # Select fresh tenant-wide context before testing hospital/branch/member lifecycle
            r_sel2 = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_a)},
            )
            tok_owner_pre_susp = r_sel2.json()["data"]["tenant_context_token"]

            # Add staff membership & select branch-specific context
            assert (
                await gw_client.post(
                    "/api/v1/tenant/memberships",
                    headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
                    json={"user_id": str(staff_id), "all_branches": False, "branch_ids": [str(branch_a)], "default_branch_id": str(branch_a)},
                )
            ).status_code == 201
            r_staff_sel = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {staff_jwt}"},
                json={"tenant_id": str(tenant_a), "branch_id": str(branch_a)},
            )
            tok_staff_v1 = r_staff_sel.json()["data"]["tenant_context_token"]

            # Scenario C: Membership suspended + reactivated -> Redis FLUSHDB -> old ver=1 STILL rejected!
            assert (
                await gw_client.patch(
                    f"/api/v1/tenant/memberships/{staff_id}",
                    headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
                    json={"status": "suspended"},
                )
            ).status_code == 200
            await rc.flushdb()
            r_staff_while_susp = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {staff_jwt}", "X-Tenant-Context": tok_staff_v1},
            )
            assert r_staff_while_susp.status_code == 403
            assert r_staff_while_susp.json()["error"]["code"] == "MEMBERSHIP_REVOKED"

            assert (
                await gw_client.patch(
                    f"/api/v1/tenant/memberships/{staff_id}",
                    headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
                    json={"status": "active"},
                )
            ).status_code == 200
            await rc.flushdb()
            r_staff_old_after_react = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {staff_jwt}", "X-Tenant-Context": tok_staff_v1},
            )
            assert r_staff_old_after_react.status_code == 403
            assert r_staff_old_after_react.json()["error"]["code"] == "TENANT_CONTEXT_STALE"

            # Scenario D: Create satellite branch -> get token -> deactivate + reactivate branch -> Redis FLUSHDB -> old b_ver=1 rejected!
            r_br2 = await gw_client.post(
                "/api/v1/tenant/branches",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
                json={"code": "SAT1", "name": "Satellite One"},
            )
            assert r_br2.status_code == 201
            branch_sat = UUID(r_br2.json()["data"]["id"])
            r_sel_sat = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_a), "branch_id": str(branch_sat)},
            )
            tok_sat_b1 = r_sel_sat.json()["data"]["tenant_context_token"]
            assert (
                await gw_client.patch(
                    f"/api/v1/tenant/branches/{branch_sat}",
                    headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
                    json={"status": "inactive"},
                )
            ).status_code == 200
            await rc.flushdb()
            r_sat_inactive = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_sat_b1},
            )
            assert r_sat_inactive.status_code == 403
            assert r_sat_inactive.json()["error"]["code"] == "BRANCH_INACTIVE"

            assert (
                await gw_client.patch(
                    f"/api/v1/tenant/branches/{branch_sat}",
                    headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
                    json={"status": "active"},
                )
            ).status_code == 200
            await rc.flushdb()
            r_sat_old = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_sat_b1},
            )
            assert r_sat_old.status_code == 403
            assert r_sat_old.json()["error"]["code"] == "TENANT_CONTEXT_STALE"

            # Scenario E: Hospital suspended + reactivated -> Redis FLUSHDB -> pre-suspension h_ver=1 STILL rejected!
            assert (
                await tenant_direct_client.patch(
                    f"/internal/v1/tenant/hospitals/{tenant_a}/lifecycle",
                    headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                    json={"status": "suspended", "reason": "Audit suspend"},
                )
            ).status_code == 200
            await rc.flushdb()
            r_hosp_susp = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
            )
            assert r_hosp_susp.status_code == 403
            assert r_hosp_susp.json()["error"]["code"] == "TENANT_INACTIVE_OR_SUSPENDED"

            assert (
                await tenant_direct_client.patch(
                    f"/internal/v1/tenant/hospitals/{tenant_a}/lifecycle",
                    headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                    json={"status": "active", "reason": "Audit reactivate"},
                )
            ).status_code == 200
            await rc.flushdb()
            r_hosp_old = await gw_client.get(
                "/api/v1/tenant/current",
                headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_owner_pre_susp},
            )
            assert r_hosp_old.status_code == 403
            assert r_hosp_old.json()["error"]["code"] == "TENANT_CONTEXT_STALE"

            # Fresh selection post-reactivation works seamlessly even right after FLUSHDB
            r_fresh = await gw_client.post(
                "/api/v1/tenant/context/select",
                headers={"Authorization": f"Bearer {owner_jwt}"},
                json={"tenant_id": str(tenant_a), "branch_id": str(branch_a)},
            )
            assert r_fresh.status_code == 200
            tok_fresh = r_fresh.json()["data"]["tenant_context_token"]
            await rc.flushdb()
            assert (
                await gw_client.get(
                    "/api/v1/tenant/current",
                    headers={"Authorization": f"Bearer {owner_jwt}", "X-Tenant-Context": tok_fresh},
                )
            ).status_code == 200

            # Scenario F: Dual-role RLS isolation check (`svc_tenant_runtime` cannot escalate via app.internal_service)
            from services.tenant.models import OnboardingIdempotency, RevokedContextToken

            async with tenant_app.state.db_manager.session(
                tenant_id=tenant_a, user_id=owner_id, internal_service=False
            ) as scoped_a:
                assert await scoped_a.scalar(text("SELECT current_user")) == "svc_tenant_runtime"
                await scoped_a.execute(text("SELECT set_config('app.internal_service', 'true', true)"))
                assert await scoped_a.scalar(select(Hospital).where(Hospital.id == tenant_b)) is None
                assert await scoped_a.scalar(select(Branch).where(Branch.tenant_id == tenant_b)) is None
                assert await scoped_a.scalar(select(TenantMembership).where(TenantMembership.tenant_id == tenant_b)) is None
                with pytest.raises(ProgrammingError):
                    await scoped_a.scalar(select(OnboardingIdempotency))
                await scoped_a.rollback()

            async with tenant_app.state.db_manager.session(
                tenant_id=tenant_a, user_id=owner_id, internal_service=False
            ) as scoped_a2:
                # User A cannot insert a revocation record for another user_id under RLS
                scoped_a2.add(
                    RevokedContextToken(
                        jti=uuid4(),
                        tenant_id=tenant_a,
                        user_id=staff_id,
                        expires_at=datetime.now(UTC) + timedelta(minutes=10),
                    )
                )
                with pytest.raises(DBAPIError):
                    await scoped_a2.flush()
                await scoped_a2.rollback()
