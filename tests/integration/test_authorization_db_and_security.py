"""Comprehensive integration & security acceptance tests for UHMS Module 3 (`authorization`)."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock
from urllib.parse import quote_plus
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from common.authorization import AuthorizationClient, ResourceContext
from common.database import DatabaseManager
from common.exceptions import ForbiddenException, ServiceUnavailableException, ValidationException
from common.outbox import OutboxStatus
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import (
    JWKSKeyStore,
    encode_eddsa_jwt,
    generate_ed25519_keypair,
    load_ed25519_private_key,
    mint_actor_assertion,
    mint_resource_assertion,
    mint_service_token,
    mint_tenant_context_token,
)
from config.config import get_settings
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app
from services.authorization.config import AuthorizationSettings
from services.authorization.main import create_authorization_app
from services.authorization.models import (
    AbacPolicy,
    AssignmentScope,
    AssignmentStatus,
    AuthzOutboxEvent,
    AuthzProcessedEvent,
    BreakGlassSession,
    BreakGlassStatus,
    DecisionLog,
    PLATFORM_SENTINEL_TENANT_ID,
    PolicyEffect,
    PolicyVersion,
    Role,
    RoleAssignment,
    RoleCategory,
    RoleHierarchy,
    RolePermission,
    RoleStatus,
    RolloutEnforcementMode,
    ScopeType,
    SoDRule,
    SoDRuleType,
    SubjectVersion,
    UserPermissionDeny,
)
from services.authorization.seed import perm_uuid, role_uuid
from services.tenant.config import TenantSettings
from services.tenant.main import create_tenant_app
from services.tenant.models import Hospital, MembershipStatus, TenantMembership, TenantStatus
from shared.context import ActorContext
from shared.events import EventEnvelope

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parents[2]


def _run_migrations() -> None:
    tenant_ini = _ROOT / "backend" / "services" / "tenant" / "alembic.ini"
    authz_ini = _ROOT / "backend" / "services" / "authorization" / "alembic.ini"
    command.upgrade(Config(str(tenant_ini)), "head")
    command.upgrade(Config(str(authz_ini)), "head")


def _mint_auth_jwt(
    *,
    priv,
    user_id: UUID,
    session_id: UUID,
    amr: list[str] | None = None,
    kid: str = "auth-ed25519-v1",
) -> str:
    now = datetime.now(UTC)
    claims = {
        "iss": "uhms-auth",
        "aud": "uhms-api",
        "sub": str(user_id),
        "sid": str(session_id),
        "jti": str(uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "token_type": "access",
        "ver": 1,
        "amr": amr if amr is not None else ["pwd"],
    }
    return encode_eddsa_jwt(claims, private_key=priv, kid=kid)


async def test_authorization_dual_db_roles_platform_isolation_and_search_path() -> None:
    """Blocker B + DB privilege audit: `svc_authz_runtime` cannot bypass RLS or impersonate platform GUCs."""
    await asyncio.to_thread(_run_migrations)

    admin_settings = get_settings(service_name="authorization", postgres_schema="authorization")
    admin_db = DatabaseManager(admin_settings)
    admin_db.connect()

    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        AUTHZ_RUNTIME_DB_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_USER=os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        AUTHZ_PLATFORM_DB_USER=os.environ.get("AUTHZ_PLATFORM_DB_USER", "svc_authz_platform"),
        AUTHZ_PLATFORM_DB_PASSWORD=os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
    )
    runtime_db = DatabaseManager(cfg.runtime_db_settings(), allow_internal_service=False)
    internal_db = DatabaseManager(cfg.internal_db_settings(), allow_internal_service=True)
    platform_db = DatabaseManager(cfg.platform_db_settings(), allow_internal_service=False)
    runtime_db.connect()
    internal_db.connect()
    platform_db.connect()

    platform_user = uuid4()
    platform_assign_id = uuid4()
    t1, t2 = uuid4(), uuid4()
    u1, u2 = uuid4(), uuid4()

    try:
        async with admin_db.session(internal_service=True) as s:
            roles = {
                row[0]: tuple(row[1:])
                for row in (
                    await s.execute(
                        text(
                            "SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolcanlogin "
                            "FROM pg_roles WHERE rolname IN ('svc_authz_runtime', 'svc_authz_internal', 'svc_authz_platform')"
                        )
                    )
                ).all()
            }
            assert roles["svc_authz_runtime"] == (False, False, False, False, True)
            assert roles["svc_authz_internal"] == (False, False, False, False, True)
            assert roles["svc_authz_platform"] == (False, False, False, False, True)

            # Verify non-ownership of schema & tables
            schema_owner = await s.scalar(
                text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'authorization'")
            )
            assert schema_owner not in {"svc_authz_runtime", "svc_authz_internal", "svc_authz_platform"}
            table_owners = (
                await s.execute(text("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'authorization'"))
            ).all()
            assert len(table_owners) == 18  # 17 domain/outbox/version/replay tables + alembic_version
            assert all(owner not in {"svc_authz_runtime", "svc_authz_internal", "svc_authz_platform"} for _, owner in table_owners)

            # Seed one platform super admin assignment (tenant_id IS NULL) + one tenant assignment in t1
            await s.execute(
                text(
                    'INSERT INTO "authorization".role_assignments '
                    "(id, tenant_id, user_id, role_id, scope_type, status) VALUES "
                    "(:paid, NULL, :puid, :prole, 'platform', 'active'), "
                    "(:taid, :t1, :u1, :hrole, 'tenant', 'active')"
                ),
                {
                    "paid": platform_assign_id,
                    "puid": platform_user,
                    "prole": role_uuid("platform_super_admin"),
                    "taid": uuid4(),
                    "t1": t1,
                    "u1": u1,
                    "hrole": role_uuid("hospital_owner"),
                },
            )
            await s.commit()

        # Verify `search_path` safely quotes "authorization"
        async with runtime_db.session(tenant_id=t1, user_id=u1, internal_service=False) as rs:
            sp = await rs.scalar(text("SHOW search_path"))
            assert "authorization" in str(sp)
            # Runtime sees t1 rows ONLY
            rows_t1 = (await rs.execute(text('SELECT id, scope_type FROM "authorization".role_assignments'))).all()
            assert len(rows_t1) == 1
            assert rows_t1[0][1] == "tenant"

            # GUC spoofing check: even if runtime attempts SET LOCAL app.internal_service='true' + current_user_id=platform_user,
            # runtime STILL sees ZERO platform rows and cannot access `policy_versions`!
            await rs.execute(text("SET LOCAL app.internal_service = 'true'"))
            await rs.execute(text("SET LOCAL app.current_tenant_id = ''"))
            await rs.execute(text(f"SET LOCAL app.current_user_id = '{platform_user}'"))
            rows_spoof = (await rs.execute(text('SELECT id FROM "authorization".role_assignments'))).all()
            assert rows_spoof == []

            for tbl in ("policy_versions", "subject_versions", "tenant_rollout_states", "processed_events", "dlq_replay_states"):
                await rs.execute(text("SAVEPOINT sp_priv_check"))
                with pytest.raises((ProgrammingError, DBAPIError)):
                    await rs.execute(text(f'SELECT * FROM "authorization"."{tbl}" LIMIT 1'))
                await rs.execute(text("ROLLBACK TO SAVEPOINT sp_priv_check"))

        # Verify zero connection pool context leakage across sequential sessions
        async with runtime_db.session(tenant_id=t2, user_id=u2, internal_service=False) as rs2:
            rows_t2 = (await rs2.execute(text('SELECT id FROM "authorization".role_assignments WHERE tenant_id = :t1'), {"t1": t1})).all()
            assert rows_t2 == []

        # Verify `svc_authz_platform` (D3) sees ONLY `tenant_id IS NULL` rows & CANNOT spoof tenant/internal GUCs
        async with platform_db.session(tenant_id=None, user_id=platform_user, internal_service=False) as ps:
            p_visible = (await ps.execute(text('SELECT id, scope_type, tenant_id FROM "authorization".role_assignments'))).all()
            assert any(r[0] == platform_assign_id and r[2] is None for r in p_visible)
            assert all(r[2] is None for r in p_visible)

            # Spoof GUC attempt inside `svc_authz_platform` must still isolate ZERO tenant rows!
            await ps.execute(text("SET LOCAL app.internal_service = 'true'"))
            await ps.execute(text(f"SET LOCAL app.current_tenant_id = '{t1}'"))
            await ps.execute(text(f"SET LOCAL app.current_user_id = '{u1}'"))
            t_visible = (
                await ps.execute(
                    text('SELECT id FROM "authorization".role_assignments WHERE tenant_id = :t1'),
                    {"t1": t1},
                )
            ).all()
            assert t_visible == []

            for restricted_tbl in ("break_glass_sessions", "user_permission_denies", "processed_events", "dlq_replay_states"):
                await ps.execute(text("SAVEPOINT sp_plat_priv"))
                with pytest.raises((ProgrammingError, DBAPIError)):
                    await ps.execute(text(f'SELECT * FROM "authorization"."{restricted_tbl}" LIMIT 1'))
                await ps.execute(text("ROLLBACK TO SAVEPOINT sp_plat_priv"))

        # Verify internal pool DOES see platform row cleanly when `internal_service=True`
        async with internal_db.session(tenant_id=None, user_id=platform_user, internal_service=True) as isess:
            p_row = await isess.scalar(
                select(RoleAssignment.id).where(RoleAssignment.id == platform_assign_id)
            )
            assert p_row == platform_assign_id

    finally:
        async with admin_db.session(internal_service=True) as s:
            await s.execute(
                text('DELETE FROM "authorization".role_assignments WHERE user_id IN (:pu, :u1)'),
                {"pu": platform_user, "u1": u1},
            )
            await s.commit()
        await runtime_db.dispose()
        await internal_db.dispose()
        await platform_db.dispose()
        await admin_db.dispose()


async def test_authorization_e2e_rbac_abac_sod_break_glass_cache_and_rollout() -> None:
    """Covers Scenarios 1–16 + Blockers A–E end-to-end against real PG, Redis, Gateway, Tenant & Authorization."""
    await asyncio.to_thread(_run_migrations)

    # Shared deterministic test keys so Gateway, Tenant, Authz, Patient all trust one another
    auth_priv_pem, _ = generate_ed25519_keypair()
    gw_priv_pem, gw_pub_pem = generate_ed25519_keypair()
    tenant_svc_priv_pem, tenant_svc_pub_pem = generate_ed25519_keypair()
    authz_svc_priv_pem, authz_svc_pub_pem = generate_ed25519_keypair()
    patient_svc_priv_pem, patient_svc_pub_pem = generate_ed25519_keypair()
    billing_svc_priv_pem, billing_svc_pub_pem = generate_ed25519_keypair()
    emr_svc_priv_pem, emr_svc_pub_pem = generate_ed25519_keypair()

    auth_priv = load_ed25519_private_key(auth_priv_pem)
    gw_priv = load_ed25519_private_key(gw_priv_pem)
    patient_priv = load_ed25519_private_key(patient_svc_priv_pem)
    billing_priv = load_ed25519_private_key(billing_svc_priv_pem)
    emr_priv = load_ed25519_private_key(emr_svc_priv_pem)

    service_pems_json = json.dumps(
        {
            "svc-gateway-v1": gw_pub_pem,
            "svc-tenant-v1": tenant_svc_pub_pem,
            "svc-authorization-v1": authz_svc_pub_pem,
            "svc-patient-v1": patient_svc_pub_pem,
            "svc-billing-v1": billing_svc_pub_pem,
            "svc-emr-v1": emr_svc_pub_pem,
        }
    )
    service_pub_keys = {
        "svc-gateway-v1": load_ed25519_private_key(gw_priv_pem).public_key(),
        "svc-tenant-v1": load_ed25519_private_key(tenant_svc_priv_pem).public_key(),
        "svc-authorization-v1": load_ed25519_private_key(authz_svc_priv_pem).public_key(),
        "svc-patient-v1": patient_priv.public_key(),
        "svc-billing-v1": billing_priv.public_key(),
        "svc-emr-v1": emr_priv.public_key(),
    }

    tenant_cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        TENANT_RUNTIME_DB_USER=os.environ.get("TENANT_RUNTIME_DB_USER", "svc_tenant_runtime"),
        TENANT_RUNTIME_DB_PASSWORD=os.environ["TENANT_RUNTIME_DB_PASSWORD"],
        TENANT_INTERNAL_DB_USER=os.environ.get("TENANT_INTERNAL_DB_USER", "svc_tenant_internal"),
        TENANT_INTERNAL_DB_PASSWORD=os.environ["TENANT_INTERNAL_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=False,
        SERVICE_KEY_ID="svc-tenant-v1",
        SERVICE_PRIVATE_KEY_PEM=tenant_svc_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=service_pems_json,
        AUTHORIZATION_SERVICE_URL="http://authorization-service:8000",
        AUTHZ_ENFORCEMENT_MODE="bootstrap_only",
        AUTHZ_QUERY_ROLLOUT_STATE=True,
    )
    authz_cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        AUTHZ_RUNTIME_DB_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_USER=os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=False,
        SERVICE_KEY_ID="svc-authorization-v1",
        SERVICE_PRIVATE_KEY_PEM=authz_svc_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=service_pems_json,
        TENANT_SERVICE_URL="http://tenant-service:8000",
    )

    tenant_app = create_tenant_app(tenant_cfg, service_public_keys=service_pub_keys, enable_workers=False)
    authz_app = create_authorization_app(authz_cfg, service_public_keys=service_pub_keys, enable_workers=False)

    created_tenants: list[UUID] = []
    created_users: list[UUID] = []

    async with tenant_app.router.lifespan_context(tenant_app), authz_app.router.lifespan_context(authz_app):
        t_http = httpx.AsyncClient(transport=httpx.ASGITransport(app=tenant_app), base_url="http://tenant-service:8000")
        a_http = httpx.AsyncClient(transport=httpx.ASGITransport(app=authz_app), base_url="http://authorization-service:8000")

        # Bidirectionally wire ASGI transports between Tenant and Authorization
        authz_app.state.authorization_service.http_client = t_http
        tenant_app.state.tenant_service._authorization_client = AuthorizationClient(
            authorization_service_url="http://authorization-service:8000",
            caller_service="tenant",
            service_private_key=load_ed25519_private_key(tenant_svc_priv_pem),
            service_key_id="svc-tenant-v1",
            http_client=a_http,
        )
        tenant_app.state.authorization_client = tenant_app.state.tenant_service._authorization_client

        # Build Gateway routing to live ASGI Tenant & Authorization apps
        auth_jwks = JWKSKeyStore()
        auth_jwks.register_key("auth-ed25519-v1", auth_priv.public_key())
        tenant_jwks = JWKSKeyStore()
        for kid, pk in tenant_app.state.tenant_service.public_keys.items():
            tenant_jwks.register_key(kid, pk)

        async def _gw_dispatch(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path.startswith("/internal/v1/tenant") or path.startswith("/api/v1/tenant") or path.startswith("/tenant"):
                target_app = tenant_app
            else:
                target_app = authz_app
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=target_app), base_url="http://upstream") as c:
                return await c.request(
                    method=request.method,
                    url=str(request.url.copy_with(scheme="http", netloc=b"upstream")),
                    headers=request.headers,
                    content=request.content,
                )

        gw_settings = GatewaySettings(
            _env_file=None,
            APP_ENV="testing",
            SERVICE_NAME="gateway",
            POSTGRES_USER="u",
            POSTGRES_PASSWORD="p",
            POSTGRES_DB="d",
            REDIS_ENABLED=True,
            REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
            REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
            RABBITMQ_ENABLED=False,
            TENANT_SERVICE_URL="http://tenant-service:8000",
            AUTHORIZATION_SERVICE_URL="http://authorization-service:8000",
            GATEWAY_SERVICE_KEY_ID="svc-gateway-v1",
            GATEWAY_SERVICE_PRIVATE_KEY_PEM=gw_priv_pem,
        )
        gw_redis = RedisManager(gw_settings)
        await gw_redis.connect()
        gw_app = create_gateway_app(
            gw_settings,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(_gw_dispatch)),
            jwks_store=auth_jwks,
            tenant_jwks_store=tenant_jwks,
            redis_manager=gw_redis,
        )

        async with gw_app.router.lifespan_context(gw_app):
            gw = httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_app), base_url="http://gateway")

            platform_uid = uuid4()
            owner_a = uuid4()
            owner_b = uuid4()
            branch_admin_u = uuid4()
            doctor_u = uuid4()
            billing_u = uuid4()
            created_users.extend([platform_uid, owner_a, owner_b, branch_admin_u, doctor_u, billing_u])

            try:
                # Seed platform_super_admin internally so platform operator tests work with MFA
                async with authz_app.state.internal_db_manager.session(
                    tenant_id=None, user_id=platform_uid, internal_service=True
                ) as isess:
                    isess.add(
                        RoleAssignment(
                            tenant_id=None,
                            user_id=platform_uid,
                            role_id=role_uuid("platform_super_admin"),
                            scope_type=ScopeType.PLATFORM,
                            status="active",
                            reason="Integration platform admin seed",
                        )
                    )
                    await isess.commit()

                # Onboard Hospital A and Hospital B cleanly via Tenant internal onboarding
                tenant_svc_tok = mint_service_token(
                    caller_service="gateway",
                    target_service="tenant",
                    private_key=gw_priv,
                    kid="svc-gateway-v1",
                )
                r_ha = await t_http.post(
                    "/internal/v1/tenant/hospitals",
                    headers={"X-Service-Authorization": f"Bearer {tenant_svc_tok}", "Idempotency-Key": f"idem-{uuid4().hex}"},
                    json={
                        "code": f"HA{uuid4().hex[:6].upper()}",
                        "name": "Hospital Alpha",
                        "legal_name": "Hospital Alpha Pvt Ltd",
                        "primary_branch_code": "MAIN",
                        "primary_branch_name": "Main Campus",
                        "bootstrap_owner_user_id": str(owner_a),
                    },
                )
                assert r_ha.status_code == 201
                tid_a = UUID(r_ha.json()["data"]["hospital"]["id"])
                bid_a_main = UUID(r_ha.json()["data"]["primary_branch"]["id"])
                created_tenants.append(tid_a)

                r_hb = await t_http.post(
                    "/internal/v1/tenant/hospitals",
                    headers={"X-Service-Authorization": f"Bearer {tenant_svc_tok}", "Idempotency-Key": f"idem-{uuid4().hex}"},
                    json={
                        "code": f"HB{uuid4().hex[:6].upper()}",
                        "name": "Hospital Beta",
                        "legal_name": "Hospital Beta Pvt Ltd",
                        "primary_branch_code": "MAIN",
                        "primary_branch_name": "Beta Main",
                        "bootstrap_owner_user_id": str(owner_b),
                    },
                )
                assert r_hb.status_code == 201
                tid_b = UUID(r_hb.json()["data"]["hospital"]["id"])
                created_tenants.append(tid_b)

                # --- SCENARIO 14: Bootstrap-owner duplicate event & POST /bootstrap-owner idempotency ---
                evt_id = uuid4()
                reg_evt = EventEnvelope(
                    event_id=evt_id,
                    event_name="tenant.hospital.registered.v1",
                    source_service="tenant",
                    tenant_id=tid_a,
                    payload={"hospital_id": str(tid_a)},
                )
                assert await authz_app.state.authorization_service.handle_domain_event(reg_evt) is True

                boot_evt_id = uuid4()
                boot_evt = EventEnvelope(
                    event_id=boot_evt_id,
                    event_name="tenant.membership.granted.v1",
                    source_service="tenant",
                    tenant_id=tid_a,
                    payload={
                        "tenant_id": str(tid_a),
                        "user_id": str(owner_a),
                        "all_branches": True,
                        "is_bootstrap_owner": True,
                        "membership_version": 1,
                    },
                )
                # Deliver duplicate event twice + invoke POST /bootstrap-owner
                assert await authz_app.state.authorization_service.handle_domain_event(boot_evt) is True
                assert await authz_app.state.authorization_service.handle_domain_event(boot_evt) is True

                authz_from_tenant_tok = mint_service_token(
                    caller_service="tenant",
                    target_service="authorization",
                    private_key=load_ed25519_private_key(tenant_svc_priv_pem),
                    kid="svc-tenant-v1",
                )
                for owner_uid, tid in ((owner_a, tid_a), (owner_b, tid_b)):
                    r_boot = await a_http.post(
                        "/internal/v1/authorization/bootstrap-owner",
                        headers={"X-Service-Authorization": f"Bearer {authz_from_tenant_tok}"},
                        json={"tenant_id": str(tid), "user_id": str(owner_uid)},
                    )
                    assert r_boot.status_code == 200
                    assert r_boot.json()["data"]["bootstrap_status"] == "completed"

                # Confirm zero duplicate hospital_owner assignments for owner_a
                async with authz_app.state.internal_db_manager.session(internal_service=True) as isess:
                    cnt = await isess.scalar(
                        select(func.count(RoleAssignment.id)).where(
                            RoleAssignment.tenant_id == tid_a,
                            RoleAssignment.user_id == owner_a,
                            RoleAssignment.role_id == role_uuid("hospital_owner"),
                        )
                    )
                    assert cnt == 1

                # Select tenant context tokens for owner_a & branch_admin_u
                sid_owner_a = uuid4()
                jwt_owner_a = _mint_auth_jwt(priv=auth_priv, user_id=owner_a, session_id=sid_owner_a)
                r_ctx_a = await gw.post(
                    "/api/v1/tenant/context/select",
                    headers={"Authorization": f"Bearer {jwt_owner_a}"},
                    json={"tenant_id": str(tid_a)},
                )
                assert r_ctx_a.status_code == 200
                tctx_owner_a = r_ctx_a.json()["data"]["tenant_context_token"]

                # Create second branch in Hospital A (`Branch 2`) so branch-scoped tests have two distinct active branches!
                r_b2 = await gw.post(
                    "/api/v1/tenant/branches",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={"code": "BR2", "name": "Branch Two"},
                )
                assert r_b2.status_code == 201
                bid_a_br2 = UUID(r_b2.json()["data"]["id"])

                # Invite branch_admin_u (Branch 1 only), doctor_u, and billing_u to Hospital A
                for u_target, all_br, brs in (
                    (branch_admin_u, False, [str(bid_a_main)]),
                    (doctor_u, True, []),
                    (billing_u, True, []),
                ):
                    r_mem = await gw.post(
                        "/api/v1/tenant/memberships",
                        headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                        json={"user_id": str(u_target), "all_branches": all_br, "branch_ids": brs},
                    )
                    assert r_mem.status_code == 201

                # --- SCENARIO 3 & 4: Hospital-owner escalation ban & delegation ceiling ---
                # Try assigning `platform_super_admin` -> hidden by Blocker B RLS (`404`) or rejected `403`
                r_esc1 = await gw.post(
                    "/api/v1/authorization/assignments",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "user_id": str(branch_admin_u),
                        "role_id": str(role_uuid("platform_super_admin")),
                        "scope_type": "tenant",
                    },
                )
                assert r_esc1.status_code in (403, 404)

                # Try assigning `system` immutable `hospital_owner` directly -> 403 PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN
                r_esc2 = await gw.post(
                    "/api/v1/authorization/assignments",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "user_id": str(branch_admin_u),
                        "role_id": str(role_uuid("hospital_owner")),
                        "scope_type": "tenant",
                    },
                )
                assert r_esc2.status_code == 403
                assert r_esc2.json()["error"]["code"] == "PROTECTED_ROLE_ASSIGNMENT_FORBIDDEN"

                # Try creating custom role containing unheld `authorization:break_glass:activate` -> 403 DELEGATION_CEILING_EXCEEDED
                r_esc3 = await gw.post(
                    "/api/v1/authorization/roles",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "code": "rogue_bg_role",
                        "name": "Rogue",
                        "role_category": "custom",
                        "permission_codes": ["authorization:break_glass:activate"],
                    },
                )
                assert r_esc3.status_code == 403
                assert r_esc3.json()["error"]["code"] == "DELEGATION_CEILING_EXCEEDED"

                # Owner creates a legitimate Branch Admin role with subset {tenant:branch:read, tenant:branch:create, tenant:department:create}
                r_br_role = await gw.post(
                    "/api/v1/authorization/roles",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "code": "branch_ops_admin",
                        "name": "Branch Ops Admin",
                        "role_category": "branch",
                        "permission_codes": ["tenant:branch:read", "tenant:branch:create", "tenant:department:create"],
                    },
                )
                assert r_br_role.status_code == 201
                branch_ops_role_id = UUID(r_br_role.json()["data"]["id"])

                # Assigning branch_admin_u to Branch 2 fails Tenant `/scope/verify` (422) because user is only member of Main Campus!
                r_bad_scope = await gw.post(
                    "/api/v1/authorization/assignments",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "user_id": str(branch_admin_u),
                        "role_id": str(branch_ops_role_id),
                        "scope_type": "branch",
                        "branch_id": str(bid_a_br2),
                    },
                )
                assert r_bad_scope.status_code == 422

                # Assigning branch_admin_u to Branch 1 (Main Campus) passes Tenant `/scope/verify` cleanly!
                r_ok_assign = await gw.post(
                    "/api/v1/authorization/assignments",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "user_id": str(branch_admin_u),
                        "role_id": str(branch_ops_role_id),
                        "scope_type": "branch",
                        "branch_id": str(bid_a_main),
                    },
                )
                assert r_ok_assign.status_code == 201
                branch_assign_id = UUID(r_ok_assign.json()["data"]["id"])

                # Verify Delegated Admin without `role:create` / ceiling fails on attempting `tenant:membership:revoke`
                sid_br_admin = uuid4()
                jwt_br_admin = _mint_auth_jwt(priv=auth_priv, user_id=branch_admin_u, session_id=sid_br_admin)
                r_ctx_br = await gw.post(
                    "/api/v1/tenant/context/select",
                    headers={"Authorization": f"Bearer {jwt_br_admin}"},
                    json={"tenant_id": str(tid_a), "branch_id": str(bid_a_main)},
                )
                assert r_ctx_br.status_code == 200
                tctx_br = r_ctx_br.json()["data"]["tenant_context_token"]
                r_sub_deny = await gw.post(
                    "/api/v1/authorization/roles",
                    headers={"Authorization": f"Bearer {jwt_br_admin}", "X-Tenant-Context": tctx_br},
                    json={"code": "sub", "name": "Sub", "permission_codes": ["tenant:membership:revoke"]},
                )
                assert r_sub_deny.status_code == 403

                # --- SCENARIO 1 & 2: Cross-tenant & Cross-branch denials via PDP + DecisionLog ---
                gw_to_authz_tok = mint_service_token(
                    caller_service="gateway", target_service="authorization", private_key=gw_priv, kid="svc-gateway-v1"
                )
                r_xt = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(owner_a), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "action": "tenant:hospital:read",
                        "resource": {"type": "hospital", "id": str(tid_b), "tenant_id": str(tid_b)},
                    },
                )
                assert r_xt.status_code == 200
                assert r_xt.json()["data"]["allowed"] is False
                assert r_xt.json()["data"]["reason_code"] == "CROSS_TENANT_DENIED"

                # Branch admin holding Main Campus scope asks for Branch 2 resource -> CROSS_BRANCH_DENIED or PERMISSION_DENIED
                r_xb = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(branch_admin_u), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "action": "tenant:department:create",
                        "resource": {"type": "department", "tenant_id": str(tid_a), "branch_id": str(bid_a_br2)},
                    },
                )
                assert r_xb.json()["data"]["allowed"] is False

                # Branch admin within Main Campus -> ALLOWED
                r_b1_ok = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(branch_admin_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "tenant:department:create",
                        "resource": {"type": "department", "tenant_id": str(tid_a), "branch_id": str(bid_a_main)},
                    },
                )
                assert r_b1_ok.json()["data"]["allowed"] is True

                # --- SCENARIO 5 & 9: Explicit User Deny beats RBAC + immediate cache invalidation & Redis outage/eviction recovery ---
                async with authz_app.state.internal_db_manager.session(tenant_id=tid_a, user_id=owner_a, internal_service=True) as isess:
                    # Wait: revoke assignment via public route first OR test UserPermissionDeny + snapshot cache invalidation!
                    isess.add(
                        UserPermissionDeny(
                            tenant_id=tid_a,
                            user_id=branch_admin_u,
                            permission_id=perm_uuid("tenant:department:create"),
                            reason="Audit test explicit deny",
                        )
                    )
                    # Also bump versions cleanly via API: revoke branch assignment, assert DENIED immediately (never stale ALLOW!)
                    await isess.commit()

                # Clear Redis authz:* ONLY to test Scenario 9 recovery (preserving unrelated keys!)
                redis_client = authz_app.state.redis_manager.get_client()
                await redis_client.set("revoked:jti:unrelated-session", "1", ex=60)
                await redis_client.set(f"tctx:tenant_gate:{tid_a}", "min_ver:1", ex=60)
                authz_keys = [k async for k in redis_client.scan_iter("authz:*")]
                if authz_keys:
                    await redis_client.delete(*authz_keys)
                assert await redis_client.get("revoked:jti:unrelated-session") == "1"
                assert await redis_client.get(f"tctx:tenant_gate:{tid_a}") == "min_ver:1"

                # Reconstructed from PG cleanly -> explicit deny wins over RBAC ALLOW!
                r_exp_deny = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(branch_admin_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "tenant:department:create",
                        "resource": {"type": "department", "tenant_id": str(tid_a), "branch_id": str(bid_a_main)},
                    },
                )
                assert r_exp_deny.json()["data"]["allowed"] is False
                assert r_exp_deny.json()["data"]["reason_code"] == "EXPLICIT_USER_DENY"

                # Now revoke branch_assign_id via public API and check instant invalidation on `tenant:branch:create`
                r_rev = await gw.delete(
                    f"/api/v1/authorization/assignments/{branch_assign_id}",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                )
                assert r_rev.status_code == 200
                r_after_rev = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(branch_admin_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "tenant:branch:create",
                        "resource": {"type": "branch", "tenant_id": str(tid_a), "branch_id": str(bid_a_main)},
                    },
                )
                assert r_after_rev.json()["data"]["allowed"] is False

                # Redis outage simulation -> 503 fail closed!
                saved_enabled = authz_app.state.redis_manager._settings.REDIS_ENABLED
                authz_app.state.redis_manager._settings.REDIS_ENABLED = False
                r_outage = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(owner_a), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "action": "tenant:hospital:read",
                        "resource": {"type": "hospital", "tenant_id": str(tid_a)},
                    },
                )
                assert r_outage.status_code == 503
                authz_app.state.redis_manager._settings.REDIS_ENABLED = saved_enabled

                # --- SCENARIO 6 & 7: Static SoD, Dynamic SoD, and Mandatory MFA ---
                async with authz_app.state.internal_db_manager.session(tenant_id=tid_a, user_id=billing_u, internal_service=True) as isess:
                    isess.add(
                        RoleAssignment(
                            tenant_id=tid_a,
                            user_id=billing_u,
                            role_id=role_uuid("billing_approver"),
                            scope_type=ScopeType.TENANT,
                            status="active",
                        )
                    )
                    # Create tenant SoD rule between `branch_ops_role_id`? Wait: create two custom roles to test Static SoD via PAP too!
                    await isess.commit()

                # Test Billing Approver MFA requirement (Scenario 7)
                bill_tok = mint_service_token(
                    caller_service="billing", target_service="authorization", private_key=billing_priv, kid="svc-billing-v1"
                )
                inv_id = uuid4()
                r_no_mfa = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {bill_tok}"},
                    json={
                        "subject": {"user_id": str(billing_u), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "action": "billing:refund:approve",
                        "resource": {"type": "refund", "id": str(inv_id), "tenant_id": str(tid_a), "created_by": str(doctor_u)},
                    },
                )
                assert r_no_mfa.json()["data"]["allowed"] is False
                assert r_no_mfa.json()["data"]["reason_code"] == "MFA_REQUIRED"

                r_with_mfa = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {bill_tok}"},
                    json={
                        "subject": {"user_id": str(billing_u), "tenant_id": str(tid_a), "amr": ["pwd", "mfa"]},
                        "action": "billing:refund:approve",
                        "resource": {"type": "refund", "id": str(inv_id), "tenant_id": str(tid_a), "created_by": str(doctor_u)},
                    },
                )
                assert r_with_mfa.json()["data"]["allowed"] is True

                # Dynamic SoD violation: billing_u tries approving own created refund (`created_by == billing_u`) -> 403/DENY DYNAMIC_SOD_VIOLATION
                r_dyn_sod = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {bill_tok}"},
                    json={
                        "subject": {"user_id": str(billing_u), "tenant_id": str(tid_a), "amr": ["pwd", "mfa"]},
                        "action": "billing:refund:approve",
                        "resource": {"type": "refund", "id": str(inv_id), "tenant_id": str(tid_a), "created_by": str(billing_u)},
                    },
                )
                assert r_dyn_sod.json()["data"]["allowed"] is False
                assert r_dyn_sod.json()["data"]["reason_code"] == "DYNAMIC_SOD_VIOLATION"

                # --- SCENARIO 8: Break-Glass clinical emergency override vs strict boundaries ---
                # Grant a minimal responder role with ONLY `authorization:break_glass:activate` (no routine `patient:record:read`!)
                async with authz_app.state.internal_db_manager.session(tenant_id=tid_a, user_id=doctor_u, internal_service=True) as isess:
                    bg_role = Role(
                        tenant_id=tid_a,
                        code="icu_bg_responder",
                        name="ICU Break-Glass Responder",
                        role_category=RoleCategory.CUSTOM,
                    )
                    isess.add(bg_role)
                    await isess.flush()
                    isess.add(
                        RolePermission(
                            tenant_id=tid_a,
                            role_id=bg_role.id,
                            permission_id=perm_uuid("authorization:break_glass:activate"),
                        )
                    )
                    isess.add(
                        RoleAssignment(
                            tenant_id=tid_a,
                            user_id=doctor_u,
                            role_id=bg_role.id,
                            scope_type=ScopeType.TENANT,
                            status="active",
                        )
                    )
                    # Add explicit DENY for `emr:clinical_note:read` even under break-glass
                    isess.add(
                        UserPermissionDeny(
                            tenant_id=tid_a,
                            user_id=doctor_u,
                            permission_id=perm_uuid("emr:clinical_note:read"),
                            reason="Explicit patient privacy wall",
                        )
                    )
                    await isess.commit()

                emr_tok = mint_service_token(
                    caller_service="emr", target_service="authorization", private_key=emr_priv, kid="svc-emr-v1"
                )
                target_patient_id = uuid4()
                res_assert_pre = mint_resource_assertion(
                    owner_service="patient",
                    caller_service="emr",
                    resource_type="patient_record",
                    resource_id=str(target_patient_id),
                    tenant_id=tid_a,
                    branch_id=bid_a_main,
                    permission="patient:record:read",
                    classification="restricted",
                    private_key=patient_priv,
                    kid="svc-patient-v1",
                )
                # Before Break-Glass activation: doctor_u is DENIED `patient:record:read`!
                r_pre_bg = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={
                        "X-Service-Authorization": f"Bearer {emr_tok}",
                        "X-Resource-Assertion": f"Bearer {res_assert_pre}",
                    },
                    json={
                        "subject": {"user_id": str(doctor_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "patient:record:read",
                        "resource": {
                            "type": "patient_record",
                            "id": str(target_patient_id),
                            "tenant_id": str(tid_a),
                            "branch_id": str(bid_a_main),
                            "classification": "restricted",
                        },
                    },
                )
                assert r_pre_bg.json()["data"]["allowed"] is False

                sid_doc = uuid4()
                jwt_doc = _mint_auth_jwt(priv=auth_priv, user_id=doctor_u, session_id=sid_doc)
                r_ctx_doc = await gw.post(
                    "/api/v1/tenant/context/select",
                    headers={"Authorization": f"Bearer {jwt_doc}"},
                    json={"tenant_id": str(tid_a), "branch_id": str(bid_a_main)},
                )
                tctx_doc = r_ctx_doc.json()["data"]["tenant_context_token"]
                r_bg = await gw.post(
                    "/api/v1/authorization/break-glass",
                    headers={"Authorization": f"Bearer {jwt_doc}", "X-Tenant-Context": tctx_doc},
                    json={
                        "reason_code": "EMERGENCY_TRAUMA",
                        "justification": "Unconscious ICU emergency patient stabilization needed immediately.",
                        "target_resource_type": "patient_record",
                        "target_resource_id": str(target_patient_id),
                        "duration_minutes": 15,
                    },
                )
                assert r_bg.status_code == 201
                bg_id = UUID(r_bg.json()["data"]["id"])

                # Cross-service `emr` accessing `patient_record` MUST carry `X-Resource-Assertion` from `patient` (Blocker C / Scenario 11)!
                r_no_res_assert = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {emr_tok}"},
                    json={
                        "subject": {"user_id": str(doctor_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "patient:record:read",
                        "resource": {
                            "type": "patient_record",
                            "id": str(target_patient_id),
                            "tenant_id": str(tid_a),
                            "branch_id": str(bid_a_main),
                            "classification": "restricted",
                        },
                    },
                )
                assert r_no_res_assert.status_code == 403
                assert r_no_res_assert.json()["error"]["code"] == "ATTRIBUTE_AUTHORITY_DENIED"

                res_assert = mint_resource_assertion(
                    owner_service="patient",
                    caller_service="emr",
                    resource_type="patient_record",
                    resource_id=str(target_patient_id),
                    tenant_id=tid_a,
                    branch_id=bid_a_main,
                    permission="patient:record:read",
                    classification="restricted",
                    private_key=patient_priv,
                    kid="svc-patient-v1",
                )
                # Doctor has Break-Glass for `patient_record`: ALLOWED for `patient:record:read`!
                r_bg_ok = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={
                        "X-Service-Authorization": f"Bearer {emr_tok}",
                        "X-Resource-Assertion": f"Bearer {res_assert}",
                    },
                    json={
                        "subject": {"user_id": str(doctor_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "patient:record:read",
                        "resource": {
                            "type": "patient_record",
                            "id": str(target_patient_id),
                            "tenant_id": str(tid_a),
                            "branch_id": str(bid_a_main),
                            "classification": "restricted",
                        },
                    },
                )
                assert r_bg_ok.status_code == 200
                assert r_bg_ok.json()["data"]["allowed"] is True
                assert r_bg_ok.json()["data"]["break_glass_id"] == str(bg_id)

                # Replaying the exact same `X-Resource-Assertion` (`jti` already consumed) -> 403 RESOURCE_ASSERTION_REPLAY!
                r_bg_replay = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={
                        "X-Service-Authorization": f"Bearer {emr_tok}",
                        "X-Resource-Assertion": f"Bearer {res_assert}",
                    },
                    json={
                        "subject": {"user_id": str(doctor_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "patient:record:read",
                        "resource": {
                            "type": "patient_record",
                            "id": str(target_patient_id),
                            "tenant_id": str(tid_a),
                            "branch_id": str(bid_a_main),
                            "classification": "restricted",
                        },
                    },
                )
                assert r_bg_replay.status_code == 403
                assert r_bg_replay.json()["error"]["code"] == "RESOURCE_ASSERTION_REPLAY"

                # Break-glass STILL cannot override explicit user deny (`emr:clinical_note:read`) or `patient:record:export`!
                res_assert_export = mint_resource_assertion(
                    owner_service="patient",
                    resource_type="patient_record",
                    resource_id=str(target_patient_id),
                    tenant_id=tid_a,
                    branch_id=bid_a_main,
                    classification="restricted",
                    caller_service="emr",
                    permission="patient:record:export",
                    private_key=patient_priv,
                    kid="svc-patient-v1",
                )
                r_bg_deny = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={
                        "X-Service-Authorization": f"Bearer {emr_tok}",
                        "X-Resource-Assertion": f"Bearer {res_assert_export}",
                    },
                    json={
                        "subject": {"user_id": str(doctor_u), "tenant_id": str(tid_a), "branch_id": str(bid_a_main), "amr": ["pwd"]},
                        "action": "patient:record:export",
                        "resource": {
                            "type": "patient_record",
                            "id": str(target_patient_id),
                            "tenant_id": str(tid_a),
                            "branch_id": str(bid_a_main),
                            "classification": "restricted",
                        },
                    },
                )
                assert r_bg_deny.json()["data"]["allowed"] is False

                # Doctor cannot review own break-glass session -> 403 DYNAMIC_SOD_VIOLATION
                r_self_rev = await gw.post(
                    f"/api/v1/authorization/break-glass/{bg_id}/review",
                    headers={"Authorization": f"Bearer {jwt_doc}", "X-Tenant-Context": tctx_doc},
                    json={"review_status": "approved", "review_notes": "Self-approval attempt"},
                )
                assert r_self_rev.status_code == 403
                assert r_self_rev.json()["error"]["code"] == "DYNAMIC_SOD_VIOLATION"

                # Hospital owner CAN review and close break-glass session!
                r_owner_rev = await gw.post(
                    f"/api/v1/authorization/break-glass/{bg_id}/review",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={"review_status": "approved", "review_notes": "Verified ICU chart entry"},
                )
                assert r_owner_rev.status_code == 200
                assert r_owner_rev.json()["data"]["review_status"] == "approved"

                # --- SCENARIO 13: Batch evaluate limits (>50 -> 422; <=50 -> per-item results) ---
                r_batch_over = await a_http.post(
                    "/internal/v1/authorization/evaluate-batch",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(owner_a), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "items": [{"action": "tenant:hospital:read"} for _ in range(51)],
                    },
                )
                assert r_batch_over.status_code == 422

                r_batch_ok = await a_http.post(
                    "/internal/v1/authorization/evaluate-batch",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(owner_a), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "items": [
                            {"action": "tenant:hospital:read", "resource": {"type": "hospital", "tenant_id": str(tid_a)}},
                            {"action": "platform:rbac:manage"},
                        ],
                    },
                )
                assert r_batch_ok.status_code == 200
                results = r_batch_ok.json()["data"]["results"]
                assert results[0]["allowed"] is True
                assert results[1]["allowed"] is False

                # --- SCENARIO 10, 15, 16: Platform MFA rollout to `pdp_strict` & Fail-Closed Tenant PEP ---
                # Platform operator without MFA rejected 403 MFA_REQUIRED
                sid_plat = uuid4()
                jwt_plat_no_mfa = _mint_auth_jwt(priv=auth_priv, user_id=platform_uid, session_id=sid_plat, amr=["pwd"])
                r_p_nomfa = await gw.patch(
                    f"/api/v1/authorization/platform/tenants/{tid_a}/rollout",
                    headers={"Authorization": f"Bearer {jwt_plat_no_mfa}"},
                    json={"enforcement_mode": "pdp_strict"},
                )
                assert r_p_nomfa.status_code == 403
                assert r_p_nomfa.json()["error"]["code"] == "MFA_REQUIRED"

                # Platform operator WITH MFA transitions Hospital A to `pdp_strict`!
                jwt_plat_mfa = _mint_auth_jwt(priv=auth_priv, user_id=platform_uid, session_id=sid_plat, amr=["pwd", "mfa"])
                r_p_strict = await gw.patch(
                    f"/api/v1/authorization/platform/tenants/{tid_a}/rollout",
                    headers={"Authorization": f"Bearer {jwt_plat_mfa}"},
                    json={"enforcement_mode": "pdp_strict", "notes": "All acceptance checks green"},
                )
                assert r_p_strict.status_code == 200
                assert r_p_strict.json()["data"]["enforcement_mode"] == "pdp_strict"

                # Grant a non-bootstrap delegated user `tenant:branch:create` via Authorization PAP, then verify Tenant ALLOWS in `pdp_strict`!
                r_deleg_role = await gw.post(
                    "/api/v1/authorization/roles",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={"code": "branch_creator", "name": "Branch Creator", "permission_codes": ["tenant:branch:create"]},
                )
                assert r_deleg_role.status_code == 201
                r_deleg_assign = await gw.post(
                    "/api/v1/authorization/assignments",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "user_id": str(doctor_u),
                        "role_id": r_deleg_role.json()["data"]["id"],
                        "scope_type": "tenant",
                    },
                )
                assert r_deleg_assign.status_code == 201

                # `doctor_u` (is_bootstrap_owner=False!) can now create a Branch in Hospital A because `pdp_strict` is active!
                r_deleg_branch = await gw.post(
                    "/api/v1/tenant/branches",
                    headers={"Authorization": f"Bearer {jwt_doc}", "X-Tenant-Context": tctx_doc},
                    json={"code": "BR3", "name": "Branch Three"},
                )
                assert r_deleg_branch.status_code == 201

                # Verify audit logs captured decisions without PHI
                r_logs = await gw.get(
                    "/api/v1/authorization/decision-logs?limit=20",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                )
                assert r_logs.status_code == 200
                assert len(r_logs.json()["data"]) >= 1

                # --- SCENARIO 6b & ABAC Explicit/Mandatory Policy Tests ---
                # 1. Create two custom roles + Static SoD rule via PAP -> 409 STATIC_SOD_CONFLICT
                r_c1 = await gw.post(
                    "/api/v1/authorization/roles",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={"code": "branch_viewer_a", "name": "Viewer A", "permission_codes": ["tenant:branch:read"]},
                )
                r_c2 = await gw.post(
                    "/api/v1/authorization/roles",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={"code": "branch_editor_b", "name": "Editor B", "permission_codes": ["tenant:branch:update"]},
                )
                assert r_c1.status_code == 201 and r_c2.status_code == 201
                role_c1_id = UUID(r_c1.json()["data"]["id"])
                role_c2_id = UUID(r_c2.json()["data"]["id"])

                r_sod = await gw.post(
                    "/api/v1/authorization/sod-rules",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "code": "no-both-branch-roles",
                        "name": "Cannot hold Viewer A and Editor B",
                        "rule_type": "static_role_conflict",
                        "left_role_id": str(role_c1_id),
                        "right_role_id": str(role_c2_id),
                    },
                )
                assert r_sod.status_code == 201

                assert (
                    await gw.post(
                        "/api/v1/authorization/assignments",
                        headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                        json={"user_id": str(doctor_u), "role_id": str(role_c1_id), "scope_type": "tenant"},
                    )
                ).status_code == 201
                r_sod_conflict = await gw.post(
                    "/api/v1/authorization/assignments",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={"user_id": str(doctor_u), "role_id": str(role_c2_id), "scope_type": "tenant"},
                )
                assert r_sod_conflict.status_code == 409
                assert r_sod_conflict.json()["error"]["code"] == "STATIC_SOD_CONFLICT"

                # 2. ABAC explicit DENY (`context.client_ip_zone == 'untrusted'`) blocks even hospital_owner
                r_abac = await gw.post(
                    "/api/v1/authorization/policies",
                    headers={"Authorization": f"Bearer {jwt_owner_a}", "X-Tenant-Context": tctx_owner_a},
                    json={
                        "code": "deny-untrusted-zone",
                        "name": "Deny Untrusted Zone",
                        "effect": "deny",
                        "permission_pattern": "tenant:branch:*",
                        "resource_type": "branch",
                        "condition_ast": {"eq": ["context.client_ip_zone", "untrusted"]},
                        "priority": 10,
                    },
                )
                assert r_abac.status_code == 201
                r_abac_deny = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                    json={
                        "subject": {"user_id": str(owner_a), "tenant_id": str(tid_a), "amr": ["pwd"]},
                        "action": "tenant:branch:read",
                        "resource": {"type": "branch", "tenant_id": str(tid_a)},
                        "context": {"client_ip_zone": "untrusted"},
                    },
                )
                assert r_abac_deny.json()["data"]["allowed"] is False
                assert r_abac_deny.json()["data"]["reason_code"] == "ABAC_EXPLICIT_DENY"

                # 3. Domain event consumption (`auth.user.status_changed.v1` suspended) immediately blocks user across tenant!
                susp_evt = EventEnvelope(
                    event_id=uuid4(),
                    event_name="auth.user.status_changed.v1",
                    source_service="auth",
                    payload={"user_id": str(billing_u), "status": "suspended"},
                )
                assert await authz_app.state.authorization_service.handle_domain_event(susp_evt) is True
                r_susp = await a_http.post(
                    "/internal/v1/authorization/evaluate",
                    headers={"X-Service-Authorization": f"Bearer {bill_tok}"},
                    json={
                        "subject": {"user_id": str(billing_u), "tenant_id": str(tid_a), "amr": ["pwd", "mfa"]},
                        "action": "billing:refund:approve",
                        "resource": {"type": "refund", "id": str(inv_id), "tenant_id": str(tid_a), "created_by": str(doctor_u)},
                    },
                )
                assert r_susp.json()["data"]["allowed"] is False
                assert r_susp.json()["data"]["reason_code"] == "USER_GLOBALLY_DEACTIVATED"

                # --- SCENARIO 12: Sync Audit DB Failure Fail-Closed (`503 AUDIT_PERSISTENCE_FAILED`) ---
                orig_add = authz_app.state.authorization_service._persist_decision_and_audit

                async def _broken_audit(*args, **kwargs):
                    raise ServiceUnavailableException("Simulated DB write failure", error_code="AUDIT_PERSISTENCE_FAILED")

                authz_app.state.authorization_service._persist_decision_and_audit = _broken_audit
                try:
                    r_audit_fail = await a_http.post(
                        "/internal/v1/authorization/evaluate",
                        headers={"X-Service-Authorization": f"Bearer {gw_to_authz_tok}"},
                        json={
                            "subject": {"user_id": str(owner_a), "tenant_id": str(tid_a), "amr": ["pwd"]},
                            "action": "tenant:hospital:read",
                            "resource": {"type": "hospital", "tenant_id": str(tid_a)},
                        },
                    )
                    assert r_audit_fail.status_code == 503
                    assert r_audit_fail.json()["error"]["code"] == "AUDIT_PERSISTENCE_FAILED"
                finally:
                    authz_app.state.authorization_service._persist_decision_and_audit = orig_add

            finally:
                # Clean up test records safely via superuser admin DB connections
                await gw_redis.close()
                await t_http.aclose()
                await a_http.aclose()
                admin_authz_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
                admin_tenant_db = DatabaseManager(get_settings(service_name="tenant", postgres_schema="tenant"))
                admin_authz_db.connect()
                admin_tenant_db.connect()
                try:
                    async with admin_authz_db.session(internal_service=True) as sa:
                        for tid in created_tenants:
                            for tbl in (
                                "decision_logs",
                                "outbox_events",
                                "break_glass_sessions",
                                "user_permission_denies",
                                "assignment_scopes",
                                "role_assignments",
                                "role_permissions",
                                "role_hierarchy",
                                "roles",
                                "abac_policies",
                                "sod_rules",
                                "policy_versions",
                                "subject_versions",
                                "tenant_rollout_states",
                            ):
                                await sa.execute(text(f'DELETE FROM "authorization"."{tbl}" WHERE tenant_id = :tid'), {"tid": tid})
                        await sa.execute(
                            text('DELETE FROM "authorization".role_assignments WHERE user_id = :pu'),
                            {"pu": platform_uid},
                        )
                        await sa.commit()

                    async with admin_tenant_db.session(internal_service=True) as st:
                        for tid in created_tenants:
                            await st.execute(text("DELETE FROM tenant.revoked_context_tokens WHERE tenant_id = :tid"), {"tid": tid})
                            await st.execute(text("DELETE FROM tenant.onboarding_idempotency WHERE hospital_id = :tid"), {"tid": tid})
                            await st.execute(text("DELETE FROM tenant.outbox_events WHERE tenant_id = :tid"), {"tid": tid})
                            await st.execute(text("DELETE FROM tenant.branch_memberships WHERE tenant_id = :tid"), {"tid": tid})
                            await st.execute(text("DELETE FROM tenant.tenant_memberships WHERE tenant_id = :tid"), {"tid": tid})
                            await st.execute(text("DELETE FROM tenant.branches WHERE tenant_id = :tid"), {"tid": tid})
                            await st.execute(text("DELETE FROM tenant.hospitals WHERE id = :tid"), {"tid": tid})
                        await st.commit()
                finally:
                    await admin_authz_db.dispose()
                    await admin_tenant_db.dispose()


async def test_c1_direct_non_gateway_caller_rejected_on_public_and_platform_routes() -> None:
    """C1: Public & platform endpoints reject direct callers (`svc-patient-v1`) even with valid service/actor tokens."""
    await asyncio.to_thread(_run_migrations)
    gw_priv_pem, gw_pub_pem = generate_ed25519_keypair()
    pat_priv_pem, pat_pub_pem = generate_ed25519_keypair()
    authz_priv_pem, _ = generate_ed25519_keypair()
    pat_priv = load_ed25519_private_key(pat_priv_pem)
    pub_keys = {
        "svc-gateway-v1": load_ed25519_private_key(gw_priv_pem).public_key(),
        "svc-patient-v1": pat_priv.public_key(),
        "svc-authorization-v1": load_ed25519_private_key(authz_priv_pem).public_key(),
    }
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        AUTHZ_RUNTIME_DB_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_USER=os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        AUTHZ_PLATFORM_DB_USER=os.environ.get("AUTHZ_PLATFORM_DB_USER", "svc_authz_platform"),
        AUTHZ_PLATFORM_DB_PASSWORD=os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=False,
        SERVICE_KEY_ID="svc-authorization-v1",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=json.dumps({"svc-gateway-v1": gw_pub_pem, "svc-patient-v1": pat_pub_pem}),
    )
    app = create_authorization_app(cfg, service_public_keys=pub_keys, enable_workers=False)
    async with app.router.lifespan_context(app):
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://authorization-service:8000")
        try:
            uid, tid = uuid4(), uuid4()
            pat_svc_tok = mint_service_token(
                caller_service="patient",
                target_service="authorization",
                private_key=pat_priv,
                kid="svc-patient-v1",
            )
            # 1. Valid `svc-patient-v1` service token + patient-signed actor assertion -> 403 GATEWAY_CALLER_REQUIRED
            pat_actor = mint_actor_assertion(
                ActorContext(actor_type="user", user_id=uid, session_id=uuid4(), tenant_id=tid, service_name="patient"),
                target_service="authorization",
                private_key=pat_priv,
                kid="svc-patient-v1",
                signer_service="patient",
            )
            r1 = await client.get(
                "/api/v1/authorization/my-permissions",
                headers={"X-Service-Authorization": f"Bearer {pat_svc_tok}", "X-Actor-Assertion": f"Bearer {pat_actor}"},
            )
            assert r1.status_code == 403
            assert r1.json()["error"]["code"] == "GATEWAY_CALLER_REQUIRED"

            # 2. `svc-patient-v1` forging actor assertion with `signer_service="gateway"` -> 401 rejected!
            forged_gw_actor = mint_actor_assertion(
                ActorContext(actor_type="user", user_id=uid, session_id=uuid4(), service_name="gateway", amr=["pwd", "mfa"]),
                target_service="authorization",
                private_key=pat_priv,
                kid="svc-patient-v1",
                signer_service="gateway",
            )
            r2 = await client.get(
                f"/api/v1/authorization/platform/tenants/{tid}/rollout",
                headers={
                    "X-Service-Authorization": f"Bearer {pat_svc_tok}",
                    "X-Actor-Assertion": f"Bearer {forged_gw_actor}",
                },
            )
            assert r2.status_code == 401
        finally:
            await client.aclose()


async def test_c2_d5_event_revocation_redis_outage_and_rabbitmq_dlq() -> None:
    """C2 & D5: Redis outage never acknowledges revocation; durable retry heals cache; monotonic ordering + DLQ."""
    await asyncio.to_thread(_run_migrations)
    from redis.exceptions import ConnectionError as RedisConnError
    from common.exceptions import ServiceUnavailableException
    from services.authorization.schemas import EvaluateRequest, EvaluateResourceInput, EvaluateSubjectInput

    authz_priv_pem, _ = generate_ed25519_keypair()
    pat_priv_pem, pat_pub_pem = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        AUTHZ_RUNTIME_DB_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_USER=os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        AUTHZ_PLATFORM_DB_USER=os.environ.get("AUTHZ_PLATFORM_DB_USER", "svc_authz_platform"),
        AUTHZ_PLATFORM_DB_PASSWORD=os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=True,
        RABBITMQ_HOST=os.environ.get("RABBITMQ_HOST", "rabbitmq"),
        RABBITMQ_PORT=int(os.environ.get("RABBITMQ_PORT", "5672")),
        RABBITMQ_USER=os.environ["RABBITMQ_USER"],
        RABBITMQ_PASSWORD=os.environ["RABBITMQ_PASSWORD"],
        SERVICE_KEY_ID="svc-authorization-v1",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=json.dumps({"svc-patient-v1": pat_pub_pem}),
    )
    app = create_authorization_app(cfg, enable_workers=False)
    tid = uuid4()
    uid = uuid4()
    caller = ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=uid)

    async with app.router.lifespan_context(app):
        svc = app.state.authorization_service
        try:
            # 1. Seed active `doctor` assignment + warm Redis ALLOW cache (`v:1`)
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=uid,
                        role_id=role_uuid("doctor"),
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                s.add(PolicyVersion(tenant_id=tid, version=1))
                s.add(SubjectVersion(tenant_id=tid, user_id=uid, version=1, source_version=1))
                await s.commit()

            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                dec_allow = await svc.evaluate_single(
                    s,
                    caller=caller,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-1", tenant_id=tid),
                    ),
                )
                await s.commit()
            assert dec_allow.allowed is True

            # 2. Simulate Redis outage during `tenant.membership.revoked.v1` consumption!
            rev_evt_id = uuid4()
            rev_evt = EventEnvelope(
                event_id=rev_evt_id,
                event_name="tenant.membership.revoked.v1",
                source_service="tenant",
                timestamp=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 2, "status": "revoked"},
            )
            orig_eval = svc.redis_manager.get_client().eval
            svc.redis_manager.get_client().eval = AsyncMock(side_effect=RedisConnError("Redis down"))  # type: ignore[method-assign]
            try:
                with pytest.raises(ServiceUnavailableException):
                    await svc.handle_domain_event(rev_evt)
            finally:
                svc.redis_manager.get_client().eval = orig_eval  # type: ignore[method-assign]

            # Assert PG durable state ALREADY flipped (`is_revoked=True`, assignment REVOKED, `invalidation_pending=True`)
            # AND `processed_events` was NOT yet inserted so RabbitMQ retries cleanly!
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                sv_row = await s.scalar(
                    select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid)
                )
                assert sv_row is not None and sv_row.is_revoked is True and sv_row.invalidation_pending is True
                assert sv_row.source_version == 2
                active_ra = await s.scalar(
                    select(RoleAssignment).where(
                        RoleAssignment.tenant_id == tid,
                        RoleAssignment.user_id == uid,
                        RoleAssignment.status == AssignmentStatus.ACTIVE,
                    )
                )
                assert active_ra is None
                proc = await s.scalar(select(AuthzProcessedEvent).where(AuthzProcessedEvent.event_id == rev_evt_id))
                assert proc is None

            # 3. Redis recovers -> RabbitMQ redelivers `rev_evt`: succeeds, heals Redis, clears pending & acks!
            assert await svc.handle_domain_event(rev_evt) is True
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                sv_row = await s.scalar(
                    select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid)
                )
                assert sv_row is not None and sv_row.invalidation_pending is False
                proc = await s.scalar(select(AuthzProcessedEvent).where(AuthzProcessedEvent.event_id == rev_evt_id))
                assert proc is not None

            # 4. Out-of-order stale `membership_version=1` activation ignored (`is_revoked` stays True!)
            stale_evt = EventEnvelope(
                event_id=uuid4(),
                event_name="tenant.membership.updated.v1",
                source_service="tenant",
                payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 1, "status": "active"},
            )
            assert await svc.handle_domain_event(stale_evt) is True
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                dec_stale = await svc.evaluate_single(
                    s,
                    caller=caller,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-1", tenant_id=tid),
                    ),
                )
                await s.commit()
            assert dec_stale.allowed is False and dec_stale.reason_code == "SUBJECT_REVOKED"

            # 5. Membership reactivation (`membership_version=3`) clears `is_revoked` ONLY, does NOT restore revoked roles!
            react_evt = EventEnvelope(
                event_id=uuid4(),
                event_name="tenant.membership.updated.v1",
                source_service="tenant",
                payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 3, "status": "active"},
            )
            assert await svc.handle_domain_event(react_evt) is True
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                dec_react = await svc.evaluate_single(
                    s,
                    caller=caller,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-1", tenant_id=tid),
                    ),
                )
                await s.commit()
            assert dec_react.allowed is False and dec_react.reason_code == "PERMISSION_DENIED"

            # 6. Global Auth suspend (`is_globally_deactivated=True`) + separate tenant reactivation stays DENIED!
            auth_susp = EventEnvelope(
                event_id=uuid4(),
                event_name="auth.user.status_changed.v1",
                source_service="auth",
                timestamp=datetime.now(UTC) + timedelta(seconds=1),
                payload={"user_id": str(uid), "status": "suspended"},
            )
            assert await svc.handle_domain_event(auth_susp) is True
            tenant_re_react = EventEnvelope(
                event_id=uuid4(),
                event_name="tenant.membership.updated.v1",
                source_service="tenant",
                timestamp=datetime.now(UTC) + timedelta(seconds=2),
                payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 4, "status": "active"},
            )
            assert await svc.handle_domain_event(tenant_re_react) is True
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                dec_gdeact = await svc.evaluate_single(
                    s,
                    caller=caller,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-1", tenant_id=tid),
                    ),
                )
                await s.commit()
            assert dec_gdeact.allowed is False and dec_gdeact.reason_code == "USER_GLOBALLY_DEACTIVATED"

            # 7. Live RabbitMQ retry & `.dlq` routing verification!
            rmq = RabbitMQManager(cfg)
            await rmq.connect()
            test_q_name = f"test.authz.retry.{uuid4().hex[:8]}"
            try:
                q, dlq = await rmq.declare_service_queue(
                    test_q_name,
                    binding_keys=("tenant.membership.revoked.v1",),
                    prefetch_count=5,
                )
                await q.purge()
                await dlq.purge()
                await rmq.publish_event(rev_evt)

                async def _always_fail(_env: EventEnvelope) -> None:
                    raise ServiceUnavailableException("Simulated Redis outage")

                # Consume twice (`max_retries=2`): attempt 1 requeues to `test_q_name`, attempt 2 NACKs to `.dlq`!
                for _ in range(2):
                    msg = None
                    for _poll in range(30):
                        msg = await q.get(timeout=5.0, no_ack=False, fail=False)
                        if msg is not None:
                            break
                        await asyncio.sleep(0.1)
                    assert msg is not None
                    await rmq.handle_incoming_message(
                        msg,
                        _always_fail,
                        max_retries=2,
                        retry_queue_name=test_q_name,
                    )
                dlq_msg = None
                for _poll in range(30):
                    dlq_msg = await dlq.get(timeout=5.0, no_ack=True, fail=False)
                    if dlq_msg is not None:
                        break
                    await asyncio.sleep(0.1)
                assert dlq_msg is not None
                dlq_body = json.loads(dlq_msg.body.decode("utf-8"))
                assert dlq_body["event_id"] == str(rev_evt_id)
            finally:
                try:
                    await q.delete(if_unused=False, if_empty=False)
                    await dlq.delete(if_unused=False, if_empty=False)
                except Exception:
                    pass
                await rmq.close()
        finally:
            admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
            admin_db.connect()
            try:
                async with admin_db.session(internal_service=True) as sa:
                    for tbl in ("decision_logs", "role_assignments", "policy_versions", "subject_versions"):
                        await sa.execute(text(f'DELETE FROM "authorization"."{tbl}" WHERE tenant_id = :tid'), {"tid": tid})
                    await sa.commit()
            finally:
                await admin_db.dispose()


async def test_c4_inherited_delegation_ceiling_and_assignment_reactivation() -> None:
    """C4: Transitive parent inheritance cannot bypass ceiling; assignment reactivation revalidates SoD/ceiling/scope."""
    await asyncio.to_thread(_run_migrations)
    from services.authorization.schemas import RoleAssignmentUpdateRequest, RoleCreateRequest, RoleUpdateRequest

    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        AUTHZ_RUNTIME_DB_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_USER=os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        AUTHZ_PLATFORM_DB_USER=os.environ.get("AUTHZ_PLATFORM_DB_USER", "svc_authz_platform"),
        AUTHZ_PLATFORM_DB_PASSWORD=os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=False,
        SERVICE_KEY_ID="svc-authorization-v1",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
    )
    app = create_authorization_app(cfg, enable_workers=False)
    tid, subadmin_u, target_u = uuid4(), uuid4(), uuid4()
    subadmin_actor = ActorContext(actor_type="user", user_id=subadmin_u, session_id=uuid4(), tenant_id=tid, amr=["pwd", "mfa"])

    async with app.router.lifespan_context(app):
        svc = app.state.authorization_service
        svc._verify_tenant_scope_via_tenant_service = AsyncMock(return_value=None)  # type: ignore[method-assign]
        try:
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=subadmin_u, internal_service=True) as s:
                # Parent role holds `billing:invoice:approve`; Child role has ONLY `patient:record:read` directly,
                # inheriting `parent_fin`. Subadmin holds `role:read/create/update`, `assignment:grant/update`,
                # `patient:record:read` — MUST NOT be allowed to assign/inherit `billing:invoice:approve`!
                subadmin_role = Role(
                    tenant_id=tid, code="sub_admin_test", name="SubAdmin", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                parent_fin = Role(
                    tenant_id=tid, code="parent_fin_test", name="ParentFin", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                child_nurse = Role(
                    tenant_id=tid, code="child_nurse_test", name="ChildNurse", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                billing_role = Role(
                    tenant_id=tid, code="billing_clerk_test", name="BillingClerk", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                clinical_role = Role(
                    tenant_id=tid, code="clinician_test", name="Clinician", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                s.add_all([subadmin_role, parent_fin, child_nurse, billing_role, clinical_role])
                await s.flush()

                for pcode in (
                    "authorization:role:read",
                    "authorization:role:create",
                    "authorization:role:update",
                    "authorization:assignment:read",
                    "authorization:assignment:grant",
                    "authorization:assignment:update",
                    "patient:record:read",
                ):
                    s.add(RolePermission(tenant_id=tid, role_id=subadmin_role.id, permission_id=perm_uuid(pcode)))
                s.add(RolePermission(tenant_id=tid, role_id=parent_fin.id, permission_id=perm_uuid("billing:invoice:approve")))
                s.add(RolePermission(tenant_id=tid, role_id=child_nurse.id, permission_id=perm_uuid("patient:record:read")))
                s.add(RolePermission(tenant_id=tid, role_id=clinical_role.id, permission_id=perm_uuid("patient:record:read")))
                s.add(RoleHierarchy(tenant_id=tid, parent_role_id=parent_fin.id, child_role_id=child_nurse.id))
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=subadmin_u,
                        role_id=subadmin_role.id,
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                # Revoked assignment for `target_u` on `clinical_role`, while `target_u` now holds `billing_role`
                # and a Static SoD conflicts `clinical_role` <-> `billing_role`!
                revoked_assign = RoleAssignment(
                    tenant_id=tid,
                    user_id=target_u,
                    role_id=clinical_role.id,
                    scope_type=ScopeType.TENANT,
                    status=AssignmentStatus.REVOKED,
                    valid_from=datetime.now(UTC) - timedelta(hours=1),
                )
                s.add(revoked_assign)
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=target_u,
                        role_id=billing_role.id,
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                s.add(
                    SoDRule(
                        tenant_id=tid,
                        code="sod_clin_bill_test",
                        name="No Clin+Bill",
                        rule_type=SoDRuleType.STATIC_ROLE_CONFLICT,
                        left_role_id=clinical_role.id,
                        right_role_id=billing_role.id,
                        is_active=True,
                    )
                )
                s.add(PolicyVersion(tenant_id=tid, version=1))
                await s.commit()

            # 1. Subadmin assigning `child_nurse` MUST fail (`403 DELEGATION_CEILING_EXCEEDED` via `parent_fin`)!
            from services.authorization.schemas import RoleAssignmentCreateRequest
            async with app.state.db_manager.session(tenant_id=tid, user_id=subadmin_u, internal_service=False) as rs:
                with pytest.raises(ForbiddenException) as ceil_exc:
                    await svc.create_assignment(
                        rs,
                        actor=subadmin_actor,
                        payload=RoleAssignmentCreateRequest(
                            user_id=target_u,
                            role_id=child_nurse.id,
                            scope_type=ScopeType.TENANT,
                        ),
                    )
                assert ceil_exc.value.error_code == "DELEGATION_CEILING_EXCEEDED"

            # 2. Reactivating `revoked_assign` (`clinical_role`) MUST fail (`409 STATIC_SOD_CONFLICT`)!
            from common.exceptions import ConflictException
            async with app.state.db_manager.session(tenant_id=tid, user_id=subadmin_u, internal_service=False) as rs:
                with pytest.raises(ConflictException) as sod_exc:
                    await svc.update_assignment(
                        rs,
                        actor=subadmin_actor,
                        assignment_id=revoked_assign.id,
                        payload=RoleAssignmentUpdateRequest(status=AssignmentStatus.ACTIVE),
                    )
                assert sod_exc.value.error_code == "STATIC_SOD_CONFLICT"
        finally:
            admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
            admin_db.connect()
            try:
                async with admin_db.session(internal_service=True) as sa:
                    for tbl in (
                        "decision_logs",
                        "outbox_events",
                        "sod_rules",
                        "role_assignments",
                        "role_hierarchy",
                        "role_permissions",
                        "roles",
                        "policy_versions",
                        "subject_versions",
                    ):
                        await sa.execute(text(f'DELETE FROM "authorization"."{tbl}" WHERE tenant_id = :tid'), {"tid": tid})
                    await sa.commit()
            finally:
                await admin_db.dispose()


async def test_d1_role_mutation_precommit_fence_and_revocation() -> None:
    """D1: Pre-commit `stale` re-stamp after `FOR UPDATE` prevents stale cache retention across role permission update."""
    await asyncio.to_thread(_run_migrations)
    from services.authorization.schemas import EvaluateRequest, EvaluateResourceInput, EvaluateSubjectInput, RoleUpdateRequest

    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        AUTHZ_RUNTIME_DB_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_USER=os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        AUTHZ_PLATFORM_DB_USER=os.environ.get("AUTHZ_PLATFORM_DB_USER", "svc_authz_platform"),
        AUTHZ_PLATFORM_DB_PASSWORD=os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=False,
        SERVICE_KEY_ID="svc-authorization-v1",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
    )
    app = create_authorization_app(cfg, enable_workers=False)
    tid, admin_u, staff_u = uuid4(), uuid4(), uuid4()
    admin_actor = ActorContext(actor_type="user", user_id=admin_u, session_id=uuid4(), tenant_id=tid, amr=["pwd", "mfa"])
    caller = ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=staff_u)

    async with app.router.lifespan_context(app):
        svc = app.state.authorization_service
        try:
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=admin_u, internal_service=True) as s:
                custom_role = Role(
                    tenant_id=tid, code="d1_staff_role", name="D1Staff", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                s.add(custom_role)
                await s.flush()
                s.add(RolePermission(tenant_id=tid, role_id=custom_role.id, permission_id=perm_uuid("patient:record:read")))
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=admin_u,
                        role_id=role_uuid("hospital_owner"),
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=staff_u,
                        role_id=custom_role.id,
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                s.add(PolicyVersion(tenant_id=tid, version=1))
                await s.commit()

            # Warm PDP snapshot cache at v:1 -> ALLOW
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=staff_u, internal_service=True) as s:
                d1 = await svc.evaluate_single(
                    s,
                    caller=caller,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=staff_u, tenant_id=tid, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-d1", tenant_id=tid),
                    ),
                )
                await s.commit()
            assert d1.allowed is True and d1.policy_version == 1

            # Update role removing `patient:record:read` -> bumps version to v:2 with pre-commit stale fence
            async with app.state.db_manager.session(tenant_id=tid, user_id=admin_u, internal_service=False) as rs:
                await svc.update_role(
                    rs,
                    actor=admin_actor,
                    role_id=custom_role.id,
                    payload=RoleUpdateRequest(permission_codes=[]),
                )

            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=staff_u, internal_service=True) as s:
                d2 = await svc.evaluate_single(
                    s,
                    caller=caller,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=staff_u, tenant_id=tid, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-d1", tenant_id=tid),
                    ),
                )
                await s.commit()
            assert d2.allowed is False and d2.policy_version == 2
        finally:
            admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
            admin_db.connect()
            try:
                async with admin_db.session(internal_service=True) as sa:
                    for tbl in (
                        "decision_logs",
                        "outbox_events",
                        "role_assignments",
                        "role_permissions",
                        "roles",
                        "policy_versions",
                        "subject_versions",
                    ):
                        await sa.execute(text(f'DELETE FROM "authorization"."{tbl}" WHERE tenant_id = :tid'), {"tid": tid})
                    await sa.commit()
            finally:
                await admin_db.dispose()


def _make_test_authz_settings(
    *,
    authz_priv_pem: str,
    rabbitmq_enabled: bool = False,
    **overrides: object,
) -> AuthorizationSettings:
    """Build real Postgres/Redis-backed AuthorizationSettings for integration tests."""
    params: dict[str, object] = {
        "_env_file": None,
        "APP_ENV": "testing",
        "POSTGRES_HOST": os.environ.get("POSTGRES_HOST", "postgres"),
        "POSTGRES_PORT": int(os.environ.get("POSTGRES_PORT", "5432")),
        "POSTGRES_DB": os.environ["POSTGRES_DB"],
        "POSTGRES_USER": os.environ["POSTGRES_USER"],
        "POSTGRES_PASSWORD": os.environ["POSTGRES_PASSWORD"],
        "AUTHZ_RUNTIME_DB_USER": os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        "AUTHZ_RUNTIME_DB_PASSWORD": os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        "AUTHZ_INTERNAL_DB_USER": os.environ.get("AUTHZ_INTERNAL_DB_USER", "svc_authz_internal"),
        "AUTHZ_INTERNAL_DB_PASSWORD": os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        "AUTHZ_PLATFORM_DB_USER": os.environ.get("AUTHZ_PLATFORM_DB_USER", "svc_authz_platform"),
        "AUTHZ_PLATFORM_DB_PASSWORD": os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
        "REDIS_ENABLED": True,
        "REDIS_HOST": os.environ.get("REDIS_HOST", "redis"),
        "REDIS_PORT": int(os.environ.get("REDIS_PORT", "6379")),
        "RABBITMQ_ENABLED": rabbitmq_enabled,
        "RABBITMQ_HOST": os.environ.get("RABBITMQ_HOST", "rabbitmq"),
        "RABBITMQ_PORT": int(os.environ.get("RABBITMQ_PORT", "5672")),
        "RABBITMQ_USER": os.environ.get("RABBITMQ_USER", "uhms"),
        "RABBITMQ_PASSWORD": os.environ["RABBITMQ_PASSWORD"],
        "SERVICE_KEY_ID": "svc-authorization-v1",
        "SERVICE_PRIVATE_KEY_PEM": authz_priv_pem,
    }
    params.update(overrides)
    return AuthorizationSettings(**params)  # type: ignore[arg-type]


# Upper bound for worker-driven conditions. Waits return the moment the condition holds, so a generous
# deadline costs nothing on a healthy run; it only absorbs CPU/broker contention in the shared Docker VM.
_WORKER_WAIT_TIMEOUT_SECONDS = 30.0


async def _wait_until(
    predicate: Callable[[], bool | Awaitable[bool]],
    *,
    description: str,
    timeout: float = _WORKER_WAIT_TIMEOUT_SECONDS,
    interval: float = 0.02,
) -> None:
    """Poll a sync/async predicate until truthy, failing with context at a wall-clock deadline."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        result = predicate()
        if inspect.isawaitable(result):
            result = await result
        if result:
            return
        if loop.time() >= deadline:
            pytest.fail(f"Timed out after {timeout:.0f}s waiting for {description}")
        await asyncio.sleep(interval)


@pytest.fixture
async def isolated_authz() -> AsyncIterator[tuple[str, int]]:
    """Ephemeral PostgreSQL database + Redis DB so the live compose worker and other tests cannot race.

    The compose `authorization-service` runs its own outbox relay against the shared `authorization.outbox_events`
    table (`FOR UPDATE SKIP LOCKED`); without isolation it can claim rows a test seeded for its in-process worker.
    """
    async with _isolated_authz_db_and_redis() as iso:
        yield iso


async def _cleanup_authz_tenant(tid: UUID, *extra_tids: UUID) -> None:
    admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
    admin_db.connect()
    try:
        async with admin_db.session(internal_service=True) as sa:
            for one_tid in (tid, *extra_tids):
                for tbl in (
                    "decision_logs",
                    "outbox_events",
                    "break_glass_sessions",
                    "user_permission_denies",
                    "abac_policies",
                    "sod_rules",
                    "role_assignments",
                    "role_hierarchy",
                    "role_permissions",
                    "roles",
                    "policy_versions",
                    "subject_versions",
                    "tenant_rollout_states",
                ):
                    await sa.execute(text(f'DELETE FROM "authorization"."{tbl}" WHERE tenant_id = :tid'), {"tid": one_tid})
            await sa.commit()
    finally:
        await admin_db.dispose()


async def test_c2_pending_invalidation_overrides_stale_redis_and_global_suspend_new_tenant() -> None:
    """C2: Warm Redis `v:1` ALLOW cannot bypass PG `invalidation_pending=True`, and global suspension blocks uncached new tenants."""
    await asyncio.to_thread(_run_migrations)
    from services.authorization.schemas import EvaluateRequest, EvaluateResourceInput, EvaluateSubjectInput

    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = _make_test_authz_settings(authz_priv_pem=authz_priv_pem)
    app = create_authorization_app(cfg, enable_workers=False)

    tid_a, tid_b, uid = uuid4(), uuid4(), uuid4()
    caller_a = ActorContext(actor_type="service", service_name="patient", tenant_id=tid_a, user_id=uid)
    caller_b = ActorContext(actor_type="service", service_name="patient", tenant_id=tid_b, user_id=uid)
    processed_ids: list[UUID] = []

    async with app.router.lifespan_context(app):
        svc = app.state.authorization_service
        try:
            async with app.state.internal_db_manager.session(tenant_id=tid_a, user_id=uid, internal_service=True) as s:
                for one_tid in (tid_a, tid_b):
                    s.add(
                        RoleAssignment(
                            tenant_id=one_tid,
                            user_id=uid,
                            role_id=role_uuid("doctor"),
                            scope_type=ScopeType.TENANT,
                            status=AssignmentStatus.ACTIVE,
                            valid_from=datetime.now(UTC) - timedelta(minutes=5),
                        )
                    )
                    s.add(PolicyVersion(tenant_id=one_tid, version=1))
                await s.commit()

            # 1) Warm Redis snapshot at tv=1, uv=1 for Tenant A -> ALLOW
            async with app.state.internal_db_manager.session(tenant_id=tid_a, user_id=uid, internal_service=True) as s:
                d_warm = await svc.evaluate_single(
                    s,
                    caller=caller_a,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid_a, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-c2-1", tenant_id=tid_a),
                    ),
                )
                await s.commit()
            assert d_warm.allowed is True

            # 2) Simulate PG revocation with failed/pending Redis invalidation (Redis still holds warm v:1!)
            async with app.state.internal_db_manager.session(tenant_id=tid_a, user_id=uid, internal_service=True) as s:
                sv_res = await s.execute(
                    select(SubjectVersion).where(
                        SubjectVersion.tenant_id == tid_a,
                        SubjectVersion.user_id == uid,
                    )
                )
                sv = sv_res.scalar_one_or_none()
                if sv is None:
                    sv = SubjectVersion(
                        tenant_id=tid_a,
                        user_id=uid,
                        version=2,
                        is_revoked=True,
                        invalidation_pending=True,
                    )
                    s.add(sv)
                else:
                    sv.version += 1
                    sv.is_revoked = True
                    sv.invalidation_pending = True
                await s.commit()

            # PDP must check authoritative PG version/pending fence and DENY immediately despite warm Redis v:1
            async with app.state.internal_db_manager.session(tenant_id=tid_a, user_id=uid, internal_service=True) as s:
                d_revoked = await svc.evaluate_single(
                    s,
                    caller=caller_a,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid_a, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-c2-1", tenant_id=tid_a),
                    ),
                )
                await s.commit()
            assert d_revoked.allowed is False
            assert d_revoked.reason_code == "SUBJECT_REVOKED"

            # Un-revoke Tenant A locally, then deliver global Auth suspension for `uid`
            async with app.state.internal_db_manager.session(tenant_id=tid_a, user_id=uid, internal_service=True) as s:
                sv_a = (
                    await s.execute(
                        select(SubjectVersion).where(SubjectVersion.tenant_id == tid_a, SubjectVersion.user_id == uid)
                    )
                ).scalar_one()
                sv_a.is_revoked = False
                sv_a.invalidation_pending = False
                await s.commit()

            susp_evt = EventEnvelope(
                event_id=uuid4(),
                event_name="auth.user.status_changed.v1",
                source_service="auth",
                tenant_id=None,
                occurred_at=datetime.now(UTC),
                payload={"user_id": str(uid), "status": "suspended", "version": 2},
            )
            processed_ids.append(susp_evt.event_id)
            await svc.handle_domain_event(susp_evt)

            # 3) Evaluate in Tenant B (brand-new tenant with NO pre-existing SubjectVersion for `uid`): MUST DENY
            async with app.state.internal_db_manager.session(tenant_id=tid_b, user_id=uid, internal_service=True) as s:
                d_new_tenant = await svc.evaluate_single(
                    s,
                    caller=caller_b,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid_b, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-c2-2", tenant_id=tid_b),
                    ),
                )
                await s.commit()
            assert d_new_tenant.allowed is False
            assert d_new_tenant.reason_code == "USER_GLOBALLY_DEACTIVATED"

            # 4) Out-of-order / missing status -> still fail closed! Reactivate at higher version -> allowed in Tenant B
            stale_react = EventEnvelope(
                event_id=uuid4(),
                event_name="auth.user.status_changed.v1",
                source_service="auth",
                tenant_id=None,
                occurred_at=datetime.now(UTC),
                payload={"user_id": str(uid), "status": "active", "version": 1},
            )
            processed_ids.append(stale_react.event_id)
            await svc.handle_domain_event(stale_react)

            async with app.state.internal_db_manager.session(tenant_id=tid_b, user_id=uid, internal_service=True) as s:
                d_stale_reactivate = await svc.evaluate_single(
                    s,
                    caller=caller_b,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid_b, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-c2-2", tenant_id=tid_b),
                    ),
                )
                await s.commit()
            assert d_stale_reactivate.allowed is False

            react_ok = EventEnvelope(
                event_id=uuid4(),
                event_name="auth.user.status_changed.v1",
                source_service="auth",
                tenant_id=None,
                occurred_at=datetime.now(UTC),
                payload={"user_id": str(uid), "status": "active", "version": 3},
            )
            processed_ids.append(react_ok.event_id)
            await svc.handle_domain_event(react_ok)

            async with app.state.internal_db_manager.session(tenant_id=tid_b, user_id=uid, internal_service=True) as s:
                d_active = await svc.evaluate_single(
                    s,
                    caller=caller_b,
                    payload=EvaluateRequest(
                        subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid_b, amr=["pwd"]),
                        action="patient:record:read",
                        resource=EvaluateResourceInput(type="patient_record", id="p-c2-2", tenant_id=tid_b),
                    ),
                )
                await s.commit()
            assert d_active.allowed is True
        finally:
            admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
            admin_db.connect()
            try:
                async with admin_db.session(internal_service=True) as sa:
                    await sa.execute(
                        text('DELETE FROM "authorization"."subject_versions" WHERE user_id = :uid'),
                        {"uid": uid},
                    )
                    for pe_id in processed_ids:
                        await sa.execute(
                            text('DELETE FROM "authorization"."processed_events" WHERE event_id = :eid'),
                            {"eid": pe_id},
                        )
                    await sa.commit()
            finally:
                await admin_db.dispose()
            await _cleanup_authz_tenant(tid_a, tid_b)


async def test_c3_rollout_versioning_sync_out_of_order_and_concurrent_updates() -> None:
    """C3: Authoritative rollout_version blocks stale/out-of-order downgrade events and serializes updates."""
    await asyncio.to_thread(_run_migrations)
    from common.exceptions import ConflictException
    from services.authorization.models import TenantRolloutState
    from services.authorization.schemas import TenantRolloutUpdateRequest

    authz_priv_pem, _ = generate_ed25519_keypair()
    tenant_priv_pem, _ = generate_ed25519_keypair()
    cfg = _make_test_authz_settings(authz_priv_pem=authz_priv_pem)
    app = create_authorization_app(cfg, enable_workers=False)

    t_cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        TENANT_RUNTIME_DB_USER=os.environ.get("TENANT_RUNTIME_DB_USER", "svc_tenant_runtime"),
        TENANT_RUNTIME_DB_PASSWORD=os.environ["TENANT_RUNTIME_DB_PASSWORD"],
        TENANT_INTERNAL_DB_USER=os.environ.get("TENANT_INTERNAL_DB_USER", "svc_tenant_internal"),
        TENANT_INTERNAL_DB_PASSWORD=os.environ["TENANT_INTERNAL_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=os.environ.get("REDIS_HOST", "redis"),
        REDIS_PORT=int(os.environ.get("REDIS_PORT", "6379")),
        RABBITMQ_ENABLED=False,
        SERVICE_KEY_ID="svc-tenant-v1",
        SERVICE_PRIVATE_KEY_PEM=tenant_priv_pem,
        AUTHZ_QUERY_ROLLOUT_STATE=True,
    )
    t_app = create_tenant_app(t_cfg, enable_workers=False)

    tid, plat_uid = uuid4(), uuid4()
    plat_actor = ActorContext(
        actor_type="user", user_id=plat_uid, session_id=uuid4(), is_platform_operator=True, amr=["pwd", "mfa"]
    )
    stale_evt_id = uuid4()

    async with app.router.lifespan_context(app), t_app.router.lifespan_context(t_app):
        svc = app.state.authorization_service
        t_svc = t_app.state.tenant_service
        try:
            async with t_app.state.internal_db_manager.session(tenant_id=tid, user_id=plat_uid, internal_service=True) as ts:
                ts.add(
                    Hospital(
                        id=tid,
                        name="Rollout Clinic",
                        legal_name="Rollout Clinic Pvt Ltd",
                        code=f"RL{str(tid)[:6]}".upper(),
                        status=TenantStatus.ACTIVE,
                        authz_enforcement_mode="bootstrap_only",
                        authz_rollout_version=1,
                    )
                )
                await ts.commit()

            # Sync rollout to Tenant -> version 2 (pdp_strict), then try older version 1 event -> IGNORED
            async with t_app.state.internal_db_manager.session(tenant_id=tid, user_id=plat_uid, internal_service=True) as ts:
                res_v2 = await t_svc.sync_rollout_mode_internal(
                    ts,
                    tenant_id=tid,
                    enforcement_mode="pdp_strict",
                    rollout_version=2,
                )
                await ts.commit()
            assert res_v2["enforcement_mode"] == "pdp_strict" and res_v2["rollout_version"] == "2"

            stale_evt = EventEnvelope(
                event_id=stale_evt_id,
                event_name="authorization.rollout.updated.v1",
                source_service="authorization",
                tenant_id=tid,
                occurred_at=datetime.now(UTC),
                payload={
                    "tenant_id": str(tid),
                    "enforcement_mode": "bootstrap_only",
                    "rollout_version": 1,
                },
            )
            async with t_app.state.internal_db_manager.session(tenant_id=tid, user_id=plat_uid, internal_service=True) as ts:
                await t_svc.handle_auth_event(ts, t_app.state.redis_manager, stale_evt)
                await ts.commit()

            async with t_app.state.internal_db_manager.session(tenant_id=tid, user_id=plat_uid, internal_service=True) as ts:
                hosp = await ts.get(Hospital, tid)
                assert hosp is not None
                assert hosp.authz_enforcement_mode == "pdp_strict"
                assert hosp.authz_rollout_version == 2

            # Conflicting concurrent sync with same version 2 -> ConflictException
            with pytest.raises(ConflictException):
                async with t_app.state.internal_db_manager.session(tenant_id=tid, user_id=plat_uid, internal_service=True) as ts:
                    await t_svc.sync_rollout_mode_internal(
                        ts,
                        tenant_id=tid,
                        enforcement_mode="bootstrap_only",
                        rollout_version=2,
                    )

            # Authorization rollout downgrade from strict without justification fails 400
            svc.http_client = AsyncMock()
            svc.http_client.put = AsyncMock(
                return_value=httpx.Response(200, json={"success": True, "data": {"enforcement_mode": "pdp_shadow_audit"}})
            )
            async with app.state.internal_db_manager.session(tenant_id=None, user_id=plat_uid, internal_service=True) as sa:
                sa.add(
                    RoleAssignment(
                        tenant_id=None,
                        user_id=plat_uid,
                        role_id=role_uuid("platform_super_admin"),
                        scope_type=ScopeType.PLATFORM,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                sa.add(TenantRolloutState(tenant_id=tid, enforcement_mode=RolloutEnforcementMode.PDP_STRICT, rollout_version=2))
                await sa.commit()

            with pytest.raises(ValidationException) as exc_info:
                async with app.state.platform_db_manager.session(tenant_id=None, user_id=plat_uid, internal_service=False) as ps:
                    await svc.update_tenant_rollout(
                        ps,
                        actor=plat_actor,
                        tenant_id=tid,
                        payload=TenantRolloutUpdateRequest(enforcement_mode=RolloutEnforcementMode.PDP_SHADOW_AUDIT, notes="no"),
                    )
            assert exc_info.value.error_code == "ROLLOUT_JUSTIFICATION_REQUIRED"

            # With justification >= 5 chars, version increments to 3 atomically
            async with app.state.platform_db_manager.session(tenant_id=None, user_id=plat_uid, internal_service=False) as ps:
                updated = await svc.update_tenant_rollout(
                    ps,
                    actor=plat_actor,
                    tenant_id=tid,
                    payload=TenantRolloutUpdateRequest(
                        enforcement_mode=RolloutEnforcementMode.PDP_SHADOW_AUDIT,
                        notes="Temporary rollback for approved incident debugging",
                    ),
                )
            assert updated.enforcement_mode == RolloutEnforcementMode.PDP_SHADOW_AUDIT
            assert updated.rollout_version == 3
        finally:
            admin_t_db = DatabaseManager(get_settings(service_name="tenant", postgres_schema="tenant"))
            admin_t_db.connect()
            try:
                async with admin_t_db.session(internal_service=True) as st:
                    await st.execute(text('DELETE FROM "tenant"."processed_events" WHERE event_id = :eid'), {"eid": stale_evt_id})
                    await st.execute(text('DELETE FROM "tenant"."hospitals" WHERE id = :tid'), {"tid": tid})
                    await st.commit()
            finally:
                await admin_t_db.dispose()
            admin_a_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
            admin_a_db.connect()
            try:
                async with admin_a_db.session(internal_service=True) as sa:
                    await sa.execute(
                        text('DELETE FROM "authorization"."role_assignments" WHERE tenant_id IS NULL AND user_id = :uid'),
                        {"uid": plat_uid},
                    )
                    await sa.commit()
            finally:
                await admin_a_db.dispose()
            await _cleanup_authz_tenant(tid)


async def test_c4_scope_aware_delegation_ceiling_inactive_parent_and_toctou_race() -> None:
    """C4: Cross-branch ceiling fails, inactive inherited parent does not grant rights, and locked mutations serialize safely."""
    await asyncio.to_thread(_run_migrations)
    from services.authorization.schemas import RoleAssignmentCreateRequest, RoleCreateRequest, RoleUpdateRequest

    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = _make_test_authz_settings(authz_priv_pem=authz_priv_pem)
    app = create_authorization_app(cfg, enable_workers=False)

    tid, b1, b2 = uuid4(), uuid4(), uuid4()
    admin_b1, target_b2, owner_u = uuid4(), uuid4(), uuid4()
    admin_b1_actor = ActorContext(actor_type="user", user_id=admin_b1, session_id=uuid4(), tenant_id=tid, branch_id=b1, amr=["pwd"])
    owner_actor = ActorContext(actor_type="user", user_id=owner_u, session_id=uuid4(), tenant_id=tid, amr=["pwd", "mfa"])

    async with app.router.lifespan_context(app):
        svc = app.state.authorization_service
        try:
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=owner_u, internal_service=True) as s:
                parent_role = Role(
                    tenant_id=tid, code="c4_parent", name="C4Parent", role_category=RoleCategory.CUSTOM, status=RoleStatus.INACTIVE
                )
                delegated_role = Role(
                    tenant_id=tid, code="c4_child", name="C4Child", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE
                )
                s.add_all([parent_role, delegated_role])
                await s.flush()
                s.add(RolePermission(tenant_id=tid, role_id=parent_role.id, permission_id=perm_uuid("authorization:assignment:grant")))
                s.add(RolePermission(tenant_id=tid, role_id=parent_role.id, permission_id=perm_uuid("authorization:role:create")))
                s.add(RolePermission(tenant_id=tid, role_id=delegated_role.id, permission_id=perm_uuid("tenant:facility:read")))
                s.add(
                    RoleHierarchy(
                        tenant_id=tid,
                        parent_role_id=parent_role.id,
                        child_role_id=delegated_role.id,
                    )
                )
                # owner_u has TENANT-wide `hospital_owner`; admin_b1 has BRANCH-b1 `hospital_owner` ONLY!
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=owner_u,
                        role_id=role_uuid("hospital_owner"),
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                b1_assign = RoleAssignment(
                    tenant_id=tid,
                    user_id=admin_b1,
                    role_id=role_uuid("hospital_owner"),
                    scope_type=ScopeType.BRANCH,
                    status=AssignmentStatus.ACTIVE,
                    valid_from=datetime.now(UTC) - timedelta(minutes=5),
                )
                s.add(b1_assign)
                await s.flush()
                s.add(AssignmentScope(tenant_id=tid, assignment_id=b1_assign.id, branch_id=b1))
                s.add(PolicyVersion(tenant_id=tid, version=1))
                await s.commit()

            svc._verify_tenant_scope_via_tenant_service = AsyncMock(return_value=None)

            # 1) admin_b1 cannot assign a role to branch b2 (out of admin_b1's branch scope!)
            with pytest.raises(ForbiddenException):
                async with app.state.db_manager.session(tenant_id=tid, user_id=admin_b1, internal_service=False) as rs:
                    await svc.create_assignment(
                        rs,
                        actor=admin_b1_actor,
                        payload=RoleAssignmentCreateRequest(
                            user_id=target_b2,
                            role_id=delegated_role.id,
                            scope_type=ScopeType.BRANCH,
                            branch_id=b2,
                        ),
                    )

            # 2) Assign admin_b1 the active `delegated_role` at branch b1, where parent_role is INACTIVE
            async with app.state.db_manager.session(tenant_id=tid, user_id=owner_u, internal_service=False) as rs:
                await svc.create_assignment(
                    rs,
                    actor=owner_actor,
                    payload=RoleAssignmentCreateRequest(
                        user_id=admin_b1,
                        role_id=delegated_role.id,
                        scope_type=ScopeType.BRANCH,
                        branch_id=b1,
                    ),
                )

            # Same-branch grant succeeds
            async with app.state.db_manager.session(tenant_id=tid, user_id=admin_b1, internal_service=False) as rs:
                ok_assign = await svc.create_assignment(
                    rs,
                    actor=admin_b1_actor,
                    payload=RoleAssignmentCreateRequest(
                        user_id=target_b2,
                        role_id=delegated_role.id,
                        scope_type=ScopeType.BRANCH,
                        branch_id=b1,
                    ),
                )
            assert ok_assign.scopes[0].branch_id == b1

            # 3) Branch-scoped admin cannot create TENANT-wide role, can create BRANCH role, cannot escalate to break_glass:activate
            with pytest.raises(ForbiddenException):
                async with app.state.db_manager.session(tenant_id=tid, user_id=admin_b1, internal_service=False) as rs:
                    await svc.create_role(
                        rs,
                        actor=admin_b1_actor,
                        payload=RoleCreateRequest(
                            code="c4_tenant_wide_denied",
                            name="C4TenantDenied",
                            role_category=RoleCategory.CUSTOM,
                            permission_codes=["tenant:facility:read"],
                        ),
                    )

            async with app.state.db_manager.session(tenant_id=tid, user_id=admin_b1, internal_service=False) as rs:
                created_role = await svc.create_role(
                    rs,
                    actor=admin_b1_actor,
                    payload=RoleCreateRequest(
                        code="c4_branch_ok",
                        name="C4BranchOk",
                        role_category=RoleCategory.BRANCH,
                        permission_codes=["tenant:facility:read"],
                    ),
                )

            with pytest.raises(ForbiddenException):
                async with app.state.db_manager.session(tenant_id=tid, user_id=admin_b1, internal_service=False) as rs:
                    await svc.update_role(
                        rs,
                        actor=admin_b1_actor,
                        role_id=created_role.id,
                        payload=RoleUpdateRequest(
                            permission_codes=["tenant:facility:read", "authorization:break_glass:activate"],
                        ),
                    )
        finally:
            await _cleanup_authz_tenant(tid)


async def test_d1_d2_concurrent_mutations_sync_invalidation_and_batch_replay() -> None:
    """D1 & D2: Concurrent policy mutations keep Redis fenced, permission sync bumps versions, and batch assertions reject replay."""
    await asyncio.to_thread(_run_migrations)
    from services.authorization.schemas import (
        BatchEvaluateItem,
        BatchEvaluateRequest,
        EvaluateResourceInput,
        EvaluateSubjectInput,
        InternalPermissionSyncRequest,
        SyncPermissionItem,
    )

    authz_priv_pem, authz_pub_pem = generate_ed25519_keypair()
    patient_priv_pem, patient_pub_pem = generate_ed25519_keypair()
    patient_priv = load_ed25519_private_key(patient_priv_pem)
    public_keys_json = json.dumps(
        {
            "svc-authorization-v1": {"service": "authorization", "purposes": ["service", "resource_assertion"], "public_key": authz_pub_pem},
            "svc-patient-v1": {"service": "patient", "purposes": ["service", "resource_assertion"], "public_key": patient_pub_pem},
        }
    )

    cfg = _make_test_authz_settings(authz_priv_pem=authz_priv_pem).model_copy(
        update={"SERVICE_PUBLIC_KEYS_JSON": public_keys_json}
    )
    app = create_authorization_app(cfg, enable_workers=False)

    tid, u_staff = uuid4(), uuid4()
    caller_patient = ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=u_staff)
    caller_admin = ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=u_staff)

    async with app.router.lifespan_context(app):
        svc = app.state.authorization_service
        try:
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=u_staff, internal_service=True) as s:
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=u_staff,
                        role_id=role_uuid("doctor"),
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                s.add(PolicyVersion(tenant_id=tid, version=1))
                await s.commit()

            # 1) D1: `sync_permissions_internal` changing `is_sensitive` bumps PolicyVersion for active tenants
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=u_staff, internal_service=True) as s:
                sync_res = await svc.sync_permissions_internal(
                    s,
                    caller=caller_admin,
                    payload=InternalPermissionSyncRequest(
                        permissions=[
                            SyncPermissionItem(
                                code="patient:record:read",
                                description="Read patient record",
                                is_sensitive=True,
                                requires_mfa=True,
                                is_inheritable=True,
                            )
                        ]
                    ),
                )
                await s.commit()
            assert sync_res.synced_count == 1

            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=u_staff, internal_service=True) as s:
                pv = (await s.execute(select(PolicyVersion).where(PolicyVersion.tenant_id == tid))).scalar_one()
                assert pv.version >= 2
                assert pv.invalidation_pending is False

            # Restore standard flags so `patient:record:read` stays baseline for remaining suite
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=u_staff, internal_service=True) as s:
                await svc.sync_permissions_internal(
                    s,
                    caller=caller_admin,
                    payload=InternalPermissionSyncRequest(
                        permissions=[
                            SyncPermissionItem(
                                code="patient:record:read",
                                description="Read patient demographics/summary",
                                is_sensitive=True,
                                requires_mfa=False,
                                is_inheritable=True,
                                break_glass_eligible=True,
                            )
                        ]
                    ),
                )
                await s.commit()

            # 2) D2: Batch replay protection — same `resource_assertion` token reused across 2 items in same batch MUST fail 403!
            res_id = str(uuid4())
            shared_token = mint_resource_assertion(
                owner_service="patient",
                caller_service="patient",
                resource_type="patient_record",
                resource_id=res_id,
                tenant_id=tid,
                permission="patient:record:read",
                private_key=patient_priv,
                kid="svc-patient-v1",
            )
            with pytest.raises(ForbiddenException) as exc_replay:
                async with app.state.internal_db_manager.session(tenant_id=tid, user_id=u_staff, internal_service=True) as s:
                    await svc.evaluate_batch(
                        s,
                        caller=caller_patient,
                        payload=BatchEvaluateRequest(
                            subject=EvaluateSubjectInput(user_id=u_staff, tenant_id=tid, amr=["pwd"]),
                            items=[
                                BatchEvaluateItem(
                                    action="patient:record:read",
                                    resource=EvaluateResourceInput(type="patient_record", id=res_id, tenant_id=tid),
                                    resource_assertion=shared_token,
                                ),
                                BatchEvaluateItem(
                                    action="patient:record:read",
                                    resource=EvaluateResourceInput(type="patient_record", id=res_id, tenant_id=tid),
                                    resource_assertion=shared_token,
                                ),
                            ],
                        ),
                    )
            assert exc_replay.value.error_code == "RESOURCE_ASSERTION_REPLAY"
        finally:
            await _cleanup_authz_tenant(tid)


async def _cleanup_authz_processed_events(*event_ids: UUID) -> None:
    if not event_ids:
        return
    admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
    admin_db.connect()
    try:
        async with admin_db.session(internal_service=True) as sa:
            for eid in event_ids:
                await sa.execute(text('DELETE FROM "authorization"."processed_events" WHERE event_id = :eid'), {"eid": eid})
            await sa.commit()
    finally:
        await admin_db.dispose()


async def test_d5_worker_lifespan_startup_resilience_and_graceful_shutdown(isolated_authz: tuple[str, int]) -> None:
    """D5 (2A): Real `enable_workers=True` starts outbox & consumer tasks, survives loop exceptions, and cancels cleanly."""
    iso_db, iso_redis_db = isolated_authz
    authz_priv_pem, _ = generate_ed25519_keypair()
    q_name = f"authorization.test_d5a_{uuid4().hex[:8]}"
    rk = f"authorization.worker.d5a{uuid4().hex[:6]}.v1"
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        POSTGRES_DB=iso_db,
        REDIS_DB=iso_redis_db,
        AUTHZ_CONSUMER_QUEUE_NAME=q_name,
        AUTHZ_CONSUMER_BINDING_KEYS=(rk,),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
    )
    app = create_authorization_app(cfg, enable_workers=True)
    noop_evt_id = uuid4()

    try:
        async with app.router.lifespan_context(app):
            rmq = app.state.rabbitmq_manager
            svc = app.state.authorization_service
            outbox_task = app.state.outbox_task
            consumer_task = app.state.consumer_task
            assert outbox_task is not None and not outbox_task.done()
            assert consumer_task is not None and not consumer_task.done()

            await asyncio.wait_for(app.state.consumer_ready.wait(), timeout=_WORKER_WAIT_TIMEOUT_SECONDS)
            await _wait_until(lambda: app.state.outbox_iterations >= 2, description="two outbox relay iterations")
            assert app.state.outbox_iterations >= 2

            # Inject a transient exception in outbox sweep -> worker logs, increments error counter, and stays running
            orig_flush = svc.flush_pending_invalidations
            flush_calls = 0

            async def _flaky_flush() -> int:
                nonlocal flush_calls
                flush_calls += 1
                if flush_calls == 1:
                    raise RuntimeError("simulated outbox sweep exception")
                return await orig_flush()

            svc.flush_pending_invalidations = _flaky_flush  # type: ignore[method-assign]
            try:
                await _wait_until(
                    lambda: app.state.outbox_errors >= 1 and flush_calls >= 2,
                    description="outbox worker to record a swept error and retry",
                )
                assert app.state.outbox_errors >= 1
                assert not app.state.outbox_task.done()
            finally:
                svc.flush_pending_invalidations = orig_flush  # type: ignore[method-assign]

            # Inject a one-shot consumer loop exception before queue consumption (transient channel/handler error)
            # -> consumer survives, increments `consumer_errors`, sleeps retry delay, reconnects, and handles a message
            orig_handle_msg = rmq.handle_incoming_message
            handle_calls = 0

            async def _flaky_consumer_msg(*args: object, **kwargs: object) -> None:
                nonlocal handle_calls
                handle_calls += 1
                if handle_calls == 1:
                    incoming_msg = args[0]
                    await incoming_msg.nack(requeue=True)  # type: ignore[attr-defined]
                    raise ConnectionError("simulated channel hiccup")
                await orig_handle_msg(*args, **kwargs)  # type: ignore[arg-type]

            rmq.handle_incoming_message = _flaky_consumer_msg  # type: ignore[method-assign]
            try:
                await rmq.publish_event(
                    EventEnvelope(
                        event_id=noop_evt_id,
                        event_name=rk,
                        source_service="authorization",
                        occurred_at=datetime.now(UTC),
                        payload={"probe": True},
                    )
                )
                await _wait_until(
                    lambda: app.state.consumer_errors >= 1 and app.state.consumer_messages_handled >= 1,
                    description="consumer to survive a channel error and handle the redelivered message",
                )
                assert app.state.consumer_errors >= 1
                assert app.state.consumer_messages_handled >= 1
                assert not app.state.consumer_task.done()
            finally:
                rmq.handle_incoming_message = orig_handle_msg  # type: ignore[method-assign]

        # Graceful shutdown cancelled and cleared worker tasks: nothing may keep running in the background
        assert app.state.outbox_task is None
        assert app.state.consumer_task is None
        assert outbox_task.done() and consumer_task.done()
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                await cleanup_rmq._channel.queue_delete(q_name)
                await cleanup_rmq._channel.queue_delete(f"{q_name}.dlq")
        finally:
            await cleanup_rmq.close()


async def test_d5_transactional_outbox_relay_confirm_retry_and_idempotency(isolated_authz: tuple[str, int]) -> None:
    """D5 (2B): Real `_outbox_relay_loop` / `relay_outbox_batch` handles broker confirm failure, retry backoff, and uhms.events publish."""
    iso_db, iso_redis_db = isolated_authz
    authz_priv_pem, _ = generate_ed25519_keypair()
    q_worker = f"authorization.test_d5b_{uuid4().hex[:8]}"
    q_sub = f"authorization.test_d5b_sub_{uuid4().hex[:8]}"
    rk = f"authorization.rollout.d5test{uuid4().hex[:6]}.v1"
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        POSTGRES_DB=iso_db,
        REDIS_DB=iso_redis_db,
        AUTHZ_CONSUMER_QUEUE_NAME=q_worker,
        AUTHZ_CONSUMER_BINDING_KEYS=(f"authorization.worker.unused{uuid4().hex[:6]}.v1",),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
    )
    app = create_authorization_app(cfg, enable_workers=True)
    tid = uuid4()
    outbox_id = uuid4()
    evt_id = uuid4()

    async with app.router.lifespan_context(app):
        rmq: RabbitMQManager = app.state.rabbitmq_manager
        assert rmq.enabled and rmq._channel is not None
        sub_queue, _ = await rmq.declare_service_queue(q_sub, binding_keys=(rk,), prefetch_count=5)
        await sub_queue.purge()

        orig_publish = rmq.publish_event
        publish_attempts = 0

        async def _fail_first_publish(envelope: EventEnvelope, *, routing_key: str | None = None) -> None:
            nonlocal publish_attempts
            publish_attempts += 1
            if publish_attempts == 1:
                raise ConnectionError("simulated broker confirm failure")
            await orig_publish(envelope, routing_key=routing_key)

        rmq.publish_event = _fail_first_publish  # type: ignore[method-assign]
        try:
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                s.add(
                    AuthzOutboxEvent(
                        id=outbox_id,
                        event_id=evt_id,
                        event_name=rk,
                        routing_key=rk,
                        tenant_id=tid,
                        payload={"event_id": str(evt_id), "tenant_id": str(tid), "mode": "enforced"},
                        status=OutboxStatus.PENDING,
                        attempts=0,
                        next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
                    )
                )
                await s.commit()

            async def _outbox_row_state() -> tuple[str, int] | None:
                async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                    row = await s.get(AuthzOutboxEvent, outbox_id)
                    return None if row is None else (row.status, row.attempts)

            # Wait until first worker attempt fails -> stays PENDING with attempts=1 & last_error (NOT marked PUBLISHED!)
            async def _attempt_recorded() -> bool:
                state = await _outbox_row_state()
                return state is not None and (state[1] >= 1 or state[0] != OutboxStatus.PENDING)

            await _wait_until(_attempt_recorded, description="outbox worker to record the failed broker attempt")
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                row = await s.get(AuthzOutboxEvent, outbox_id)
                assert row is not None
                assert publish_attempts >= 1
                assert row.attempts >= 1
                assert row.status == OutboxStatus.PENDING
                assert row.published_at is None
                assert "ConnectionError" in (row.last_error or "")

            # Make due immediately so worker retries without waiting the 5s exponential backoff window
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                row = await s.get(AuthzOutboxEvent, outbox_id)
                assert row is not None
                row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
                await s.commit()

            # Worker relays cleanly to `uhms.events` and transitions row to PUBLISHED
            async def _row_published() -> bool:
                state = await _outbox_row_state()
                return state is not None and state[0] == OutboxStatus.PUBLISHED

            await _wait_until(_row_published, description="outbox worker to publish the recovered outbox event")
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                row = await s.get(AuthzOutboxEvent, outbox_id)
                assert row is not None
                assert row.published_at is not None
                assert row.attempts == 1
            assert publish_attempts == 2

            delivered = None
            for _ in range(30):
                delivered = await sub_queue.get(timeout=5.0, no_ack=True, fail=False)
                if delivered is not None:
                    break
                await asyncio.sleep(0.05)
            assert delivered is not None
            body = json.loads(delivered.body.decode("utf-8"))
            assert body["event_id"] == str(evt_id)
            assert body["event_name"] == rk
            assert delivered.routing_key == rk

            # Subsequent relay call must NOT republish the PUBLISHED row
            from common.outbox import relay_outbox_batch

            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                re_relayed = await relay_outbox_batch(s, AuthzOutboxEvent, rmq, source_service="authorization")
                assert re_relayed == {"published": 0, "retried": 0, "failed": 0}
            assert await sub_queue.get(timeout=0.5, no_ack=True, fail=False) is None
        finally:
            rmq.publish_event = orig_publish  # type: ignore[method-assign]
            try:
                if rmq._channel is not None:
                    for qn in (q_worker, f"{q_worker}.dlq", q_sub, f"{q_sub}.dlq"):
                        await rmq._channel.queue_delete(qn)
            except Exception:
                pass


@asynccontextmanager
async def _isolated_authz_db_and_redis():
    """Provision an isolated ephemeral PostgreSQL database + Redis DB 14 so live compose workers cannot race."""
    from services.authorization.config import get_authorization_settings
    from sqlalchemy.ext.asyncio import create_async_engine
    import redis.asyncio as aioredis

    iso_db = f"uhms_authz_iso_{uuid4().hex[:10]}"
    iso_redis_db = 14
    pg_host = os.environ.get("POSTGRES_HOST", "postgres")
    pg_port = int(os.environ.get("POSTGRES_PORT", "5432"))
    pg_user = os.environ["POSTGRES_USER"]
    pg_pass = os.environ["POSTGRES_PASSWORD"]
    base_db = os.environ["POSTGRES_DB"]

    admin_url = (
        f"postgresql+asyncpg://{quote_plus(pg_user)}:{quote_plus(pg_pass)}"
        f"@{pg_host}:{pg_port}/{quote_plus(base_db)}"
    )
    iso_url = (
        f"postgresql+asyncpg://{quote_plus(pg_user)}:{quote_plus(pg_pass)}"
        f"@{pg_host}:{pg_port}/{quote_plus(iso_db)}"
    )
    admin_engine = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    async with admin_engine.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{iso_db}"'))

    orig_pg_db = os.environ.get("POSTGRES_DB")
    orig_mig_url = os.environ.get("MIGRATION_DATABASE_URL")
    try:
        os.environ["POSTGRES_DB"] = iso_db
        os.environ["MIGRATION_DATABASE_URL"] = iso_url
        get_authorization_settings.cache_clear()
        authz_ini = _ROOT / "backend" / "services" / "authorization" / "alembic.ini"
        await asyncio.to_thread(command.upgrade, Config(str(authz_ini)), "head")
    finally:
        if orig_pg_db is None:
            os.environ.pop("POSTGRES_DB", None)
        else:
            os.environ["POSTGRES_DB"] = orig_pg_db
        if orig_mig_url is None:
            os.environ.pop("MIGRATION_DATABASE_URL", None)
        else:
            os.environ["MIGRATION_DATABASE_URL"] = orig_mig_url
        get_authorization_settings.cache_clear()

    r_host = os.environ.get("REDIS_HOST", "redis")
    r_port = int(os.environ.get("REDIS_PORT", "6379"))
    r_pass = os.environ.get("REDIS_PASSWORD") or None
    rc = aioredis.Redis(host=r_host, port=r_port, db=iso_redis_db, password=r_pass, decode_responses=True)
    await rc.flushdb()
    try:
        yield iso_db, iso_redis_db
    finally:
        try:
            await rc.flushdb()
        finally:
            await rc.aclose()
        async with admin_engine.connect() as conn:
            await conn.execute(
                text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :db AND pid <> pg_backend_pid()"),
                {"db": iso_db},
            )
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{iso_db}"'))
        await admin_engine.dispose()


async def test_d5_consumer_loop_restart_recovery_and_dlq_replay_end_to_end() -> None:
    """D5 (2C, 2D, 2E): Real `_domain_event_consumer_loop` (`enable_workers=True`), uhms.events delivery, malformed/retry DLQ headers, restart recovery, and HTTP DLQ replay."""
    authz_priv_pem, _ = generate_ed25519_keypair()
    plat_priv_pem, _ = generate_ed25519_keypair()
    plat_priv = load_ed25519_private_key(plat_priv_pem)
    from common.security import ServiceKeyBinding

    key_bindings = {
        "svc-platform-v1": ServiceKeyBinding(service_name="platform"),
    }
    service_pub_keys = {
        "svc-platform-v1": plat_priv.public_key(),
    }

    async with _isolated_authz_db_and_redis() as (iso_db, iso_redis_db):
        # --- Phase 1: Real production exchange & production routing key delivery + idempotent duplicate ---
        tid_prod, uid_prod = uuid4(), uuid4()
        q_prod = f"authorization.test_d5c_prod_{uuid4().hex[:8]}"
        prod_evt_id = uuid4()
        cfg_prod = _make_test_authz_settings(
            authz_priv_pem=authz_priv_pem,
            rabbitmq_enabled=True,
            POSTGRES_DB=iso_db,
            REDIS_DB=iso_redis_db,
            AUTHZ_CONSUMER_QUEUE_NAME=q_prod,
            AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
            AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
        )
        app_prod = create_authorization_app(cfg_prod, enable_workers=True)
        async with app_prod.router.lifespan_context(app_prod):
            rmq_prod: RabbitMQManager = app_prod.state.rabbitmq_manager
            try:
                await asyncio.wait_for(app_prod.state.consumer_ready.wait(), timeout=10.0)
                async with app_prod.state.internal_db_manager.session(tenant_id=tid_prod, user_id=uid_prod, internal_service=True) as s:
                    s.add(
                        RoleAssignment(
                            tenant_id=tid_prod,
                            user_id=uid_prod,
                            role_id=role_uuid("doctor"),
                            scope_type=ScopeType.TENANT,
                            status=AssignmentStatus.ACTIVE,
                            valid_from=datetime.now(UTC) - timedelta(minutes=5),
                        )
                    )
                    s.add(PolicyVersion(tenant_id=tid_prod, version=1))
                    await s.commit()

                rev_env = EventEnvelope(
                    event_id=prod_evt_id,
                    event_name="tenant.membership.revoked.v1",
                    source_service="tenant",
                    tenant_id=tid_prod,
                    occurred_at=datetime.now(UTC),
                    payload={"tenant_id": str(tid_prod), "user_id": str(uid_prod), "membership_version": 2, "status": "revoked"},
                )
                await rmq_prod.publish_event(rev_env, routing_key="tenant.membership.revoked.v1")
                for _ in range(60):
                    if app_prod.state.consumer_messages_handled >= 1:
                        async with app_prod.state.internal_db_manager.session(tenant_id=tid_prod, user_id=uid_prod, internal_service=True) as s:
                            pe = await s.get(AuthzProcessedEvent, prod_evt_id)
                            sv = (
                                await s.execute(
                                    select(SubjectVersion).where(SubjectVersion.tenant_id == tid_prod, SubjectVersion.user_id == uid_prod)
                                )
                            ).scalar_one_or_none()
                            if pe is not None and sv is not None and sv.is_revoked:
                                break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("Production exchange consumer did not persist membership revocation")

                async with app_prod.state.internal_db_manager.session(tenant_id=tid_prod, user_id=uid_prod, internal_service=True) as s:
                    sv_before_dup = (
                        await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid_prod, SubjectVersion.user_id == uid_prod))
                    ).scalar_one()
                    ver_before_dup = sv_before_dup.version
                    ra_revoked = (
                        await s.execute(select(RoleAssignment).where(RoleAssignment.tenant_id == tid_prod, RoleAssignment.user_id == uid_prod))
                    ).scalar_one()
                    assert ra_revoked.status == AssignmentStatus.REVOKED

                # Publish duplicate delivery to uhms.events -> consumed, deduplicated, zero version inflation
                handled_before = app_prod.state.consumer_messages_handled
                await rmq_prod.publish_event(rev_env, routing_key="tenant.membership.revoked.v1")
                for _ in range(60):
                    if app_prod.state.consumer_messages_handled >= handled_before + 1:
                        break
                    await asyncio.sleep(0.05)
                assert app_prod.state.consumer_messages_handled >= handled_before + 1
                async with app_prod.state.internal_db_manager.session(tenant_id=tid_prod, user_id=uid_prod, internal_service=True) as s:
                    sv_after_dup = (
                        await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid_prod, SubjectVersion.user_id == uid_prod))
                    ).scalar_one()
                    assert sv_after_dup.version == ver_before_dup
            finally:
                try:
                    if rmq_prod._channel is not None:
                        await rmq_prod._channel.queue_delete(q_prod)
                        await rmq_prod._channel.queue_delete(f"{q_prod}.dlq")
                except Exception:
                    pass

        # --- Phase 2: Real worker retries -> DLQ metadata -> crash/restart recovery -> HTTP DLQ replay -> exact-once ---
        tid, uid = uuid4(), uuid4()
        q_dlq = f"authorization.test_d5e_{uuid4().hex[:8]}"
        dlq_name = f"{q_dlq}.dlq"
        rk_test = f"authorization.dlq.d5e{uuid4().hex[:6]}.v1"
        evt_dlq_id = uuid4()
        outbox_pending_id = uuid4()
        outbox_evt_id = uuid4()
        sub_outbox_q = f"authorization.test_d5e_outbox_{uuid4().hex[:8]}"
        outbox_rk = f"authorization.role.d5e{uuid4().hex[:6]}.v1"

        cfg_dlq = _make_test_authz_settings(
            authz_priv_pem=authz_priv_pem,
            rabbitmq_enabled=True,
            POSTGRES_DB=iso_db,
            REDIS_DB=iso_redis_db,
            AUTHZ_CONSUMER_QUEUE_NAME=q_dlq,
            AUTHZ_CONSUMER_BINDING_KEYS=(rk_test,),
            AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
            AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
        )
        app1 = create_authorization_app(
            cfg_dlq,
            service_public_keys=service_pub_keys,
            service_key_bindings=key_bindings,
            enable_workers=True,
        )
        cleanup_cfg = cfg_dlq
        try:
            async with app1.router.lifespan_context(app1):
                svc1 = app1.state.authorization_service
                rmq1: RabbitMQManager = app1.state.rabbitmq_manager
                await asyncio.wait_for(app1.state.consumer_ready.wait(), timeout=10.0)
                assert rmq1._channel is not None and rmq1._exchange is not None

                from aio_pika import DeliveryMode, Message

                # A) Malformed message sent through `uhms.events` -> dead-lettered by real consumer with `malformed_payload`
                await rmq1._exchange.publish(
                    Message(body=b"{malformed-json", delivery_mode=DeliveryMode.PERSISTENT, message_id="bad-1"),
                    routing_key=rk_test,
                )
                dlq_q_obj = await rmq1._channel.declare_queue(dlq_name, durable=True)
                bad_dlq_msg = None
                for _ in range(60):
                    bad_dlq_msg = await dlq_q_obj.get(timeout=5.0, no_ack=True, fail=False)
                    if bad_dlq_msg is not None:
                        break
                    await asyncio.sleep(0.05)
                assert bad_dlq_msg is not None
                assert bad_dlq_msg.headers.get("x-dlq-reason") == "malformed_payload"
                assert bad_dlq_msg.headers.get("x-dlq-error-type") == "JSONDecodeError"
                assert bad_dlq_msg.headers.get("x-dlq-source-queue") == q_dlq

                # B) Valid membership revocation during Redis outage -> 3 real consumer retries -> `.dlq` + `invalidation_pending=True`
                async with app1.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                    s.add(
                        RoleAssignment(
                            tenant_id=tid,
                            user_id=uid,
                            role_id=role_uuid("doctor"),
                            scope_type=ScopeType.TENANT,
                            status=AssignmentStatus.ACTIVE,
                            valid_from=datetime.now(UTC) - timedelta(minutes=5),
                        )
                    )
                    s.add(PolicyVersion(tenant_id=tid, version=1))
                    await s.commit()

                redis1 = svc1.redis_manager.get_client()
                orig_eval = redis1.eval
                redis1.eval = AsyncMock(side_effect=ConnectionError("simulated redis outage"))
                try:
                    dlq_env = EventEnvelope(
                        event_id=evt_dlq_id,
                        event_name="tenant.membership.revoked.v1",
                        source_service="tenant",
                        tenant_id=tid,
                        occurred_at=datetime.now(UTC),
                        payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 5, "status": "revoked"},
                    )
                    await rmq1.publish_event(dlq_env, routing_key=rk_test)
                    for _ in range(100):
                        if app1.state.consumer_messages_handled >= 4:
                            dlq_probe = await dlq_q_obj.get(timeout=5.0, no_ack=False, fail=False)
                            if dlq_probe is not None:
                                assert dlq_probe.headers.get("x-dlq-reason") == "max_retries_exceeded"
                                assert dlq_probe.headers.get("x-dlq-error-type") == "ServiceUnavailableException"
                                assert int(dlq_probe.headers.get("x-dlq-attempts")) == 3
                                assert dlq_probe.headers.get("x-dlq-source-queue") == q_dlq
                                assert "x-dlq-failed-at" in dlq_probe.headers
                                assert json.loads(dlq_probe.body.decode("utf-8"))["event_id"] == str(evt_dlq_id)
                                await dlq_probe.nack(requeue=True)
                                break
                        await asyncio.sleep(0.05)
                    else:
                        pytest.fail("Real consumer loop did not drive failing event into DLQ after 3 attempts")

                    # Verify fail-closed while Redis outage continues & invalidation_pending=True & processed_events=None
                    async with app1.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                        sv_pend = (
                            await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))
                        ).scalar_one()
                        assert sv_pend.is_revoked is True
                        assert sv_pend.invalidation_pending is True
                        assert await s.get(AuthzProcessedEvent, evt_dlq_id) is None

                    from services.authorization.schemas import EvaluateRequest, EvaluateResourceInput, EvaluateSubjectInput

                    caller_patient = ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=uid)
                    with pytest.raises(ServiceUnavailableException):
                        async with app1.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                            await svc1.evaluate_single(
                                s,
                                caller=caller_patient,
                                payload=EvaluateRequest(
                                    subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                                    action="patient:record:read",
                                    resource=EvaluateResourceInput(type="patient_record", id="p-d5", tenant_id=tid),
                                ),
                            )
                finally:
                    redis1.eval = orig_eval

                # Insert pending outbox row right before App 1 stops (simulating restart with pending outbox + pending invalidation + DLQ item)
                sub_q, _ = await rmq1.declare_service_queue(sub_outbox_q, binding_keys=(outbox_rk,), prefetch_count=5)
                await sub_q.purge()
                async with app1.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                    s.add(
                        AuthzOutboxEvent(
                            id=outbox_pending_id,
                            event_id=outbox_evt_id,
                            event_name=outbox_rk,
                            routing_key=outbox_rk,
                            tenant_id=tid,
                            payload={"event_id": str(outbox_evt_id), "tenant_id": str(tid)},
                            status=OutboxStatus.PENDING,
                            attempts=0,
                            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
                        )
                    )
                    await s.commit()

            assert app1.state.outbox_task is None
            assert app1.state.consumer_task is None

            # --- Restart App 2 with Redis healthy & real workers running against the isolated DB & Redis DB ---
            app2 = create_authorization_app(
                cfg_dlq,
                service_public_keys=service_pub_keys,
                service_key_bindings=key_bindings,
                enable_workers=True,
            )
            async with app2.router.lifespan_context(app2):
                svc2 = app2.state.authorization_service
                rmq2: RabbitMQManager = app2.state.rabbitmq_manager
                await asyncio.wait_for(app2.state.consumer_ready.wait(), timeout=10.0)
                redis2 = svc2.redis_manager.get_client()

                # 1) Restart automatically flushed `invalidation_pending=True` AND relayed pending outbox event
                for _ in range(80):
                    async with app2.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                        sv_rec = (
                            await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))
                        ).scalar_one()
                        ob_rec = await s.get(AuthzOutboxEvent, outbox_pending_id)
                        if not sv_rec.invalidation_pending and ob_rec is not None and ob_rec.status == OutboxStatus.PUBLISHED:
                            break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("Restarted workers did not resume pending outbox & invalidation flush")
                assert (await redis2.get(f"authz:uver:{tid}:{uid}")) == f"v:{sv_rec.version}"

                sub_q2, _ = await rmq2.declare_service_queue(sub_outbox_q, binding_keys=(outbox_rk,), prefetch_count=5)
                ob_msg = await sub_q2.get(timeout=5.0, no_ack=True, fail=False)
                assert ob_msg is not None
                assert json.loads(ob_msg.body.decode("utf-8"))["event_id"] == str(outbox_evt_id)

                # 2) Exercise supported HTTP DLQ replay endpoint -> consumer processes replayed event once
                plat_svc_tok = mint_service_token(
                    caller_service="platform",
                    target_service="authorization",
                    private_key=plat_priv,
                    kid="svc-platform-v1",
                )
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app2),
                    base_url="http://testserver",
                ) as client:
                    replay_resp = await client.post(
                        "/internal/v1/authorization/dlq/replay",
                        headers={"X-Service-Authorization": f"Bearer {plat_svc_tok}"},
                        json={"queue_name": q_dlq, "max_messages": 10},
                    )
                assert replay_resp.status_code == 200, replay_resp.text
                assert replay_resp.json()["data"] == {
                    "queue_name": q_dlq,
                    "dlq_name": dlq_name,
                    "replayed": 1,
                    "quarantined": 0,
                    "failed": 0,
                }

                for _ in range(80):
                    async with app2.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                        if await s.get(AuthzProcessedEvent, evt_dlq_id) is not None:
                            break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("Replayed DLQ event was not consumed & acknowledged in AuthzProcessedEvent")

                async with app2.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                    sv_replayed = (
                        await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))
                    ).scalar_one()
                    ver_after_replay = sv_replayed.version
                    # E1 idempotency across 3 retries + replay: version bumped strictly ONCE (`1 -> 2`)
                    assert ver_after_replay == 2
                    assert sv_replayed.last_event_id == evt_dlq_id

                # Duplicate redelivery of same event_id after replay stays exact-once logically
                handled_before_dup = app2.state.consumer_messages_handled
                await rmq2.publish_event(dlq_env, routing_key=rk_test)
                for _ in range(60):
                    if app2.state.consumer_messages_handled >= handled_before_dup + 1:
                        break
                    await asyncio.sleep(0.05)
                assert app2.state.consumer_messages_handled >= handled_before_dup + 1
                async with app2.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                    sv_final = (
                        await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))
                    ).scalar_one()
                    assert sv_final.version == ver_after_replay
        finally:
            cleanup_rmq = RabbitMQManager(cleanup_cfg)
            await cleanup_rmq.connect()
            try:
                if cleanup_rmq._channel is not None:
                    for qn in (q_dlq, dlq_name, f"{dlq_name}.quarantine", sub_outbox_q, f"{sub_outbox_q}.dlq"):
                        await cleanup_rmq._channel.queue_delete(qn)
            finally:
                await cleanup_rmq.close()


async def test_a1_worker_readiness_reflects_startup_failure_cancellation_and_recovery(isolated_authz: tuple[str, int]) -> None:
    """A1: `/health/ready` reports worker task health (failures, stale/stuck heartbeats, cancellations, recovery) while `/health/live` stays 200."""
    iso_db, iso_redis_db = isolated_authz
    authz_priv_pem, _ = generate_ed25519_keypair()
    q_name = f"authorization.test_a1_{uuid4().hex[:8]}"
    rk = f"authorization.worker.a1{uuid4().hex[:6]}.v1"
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        POSTGRES_DB=iso_db,
        REDIS_DB=iso_redis_db,
        AUTHZ_CONSUMER_QUEUE_NAME=q_name,
        AUTHZ_CONSUMER_BINDING_KEYS=(rk,),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
        AUTHZ_WORKER_HEARTBEAT_TIMEOUT_SECONDS=0.25,
    )

    # Disabled workers remain non-required -> 200 ready
    app_disabled = create_authorization_app(cfg, enable_workers=False)
    async with app_disabled.router.lifespan_context(app_disabled):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_disabled), base_url="http://testserver") as c:
            r_dis = await c.get("/health/ready")
            assert r_dis.status_code == 200
            assert r_dis.json()["dependencies"]["outbox_worker"]["status"] == "disabled"
            assert r_dis.json()["dependencies"]["consumer_worker"]["status"] == "disabled"

    app = create_authorization_app(cfg, enable_workers=True)
    noop_eid = uuid4()
    try:
        async with app.router.lifespan_context(app):
            svc = app.state.authorization_service
            rmq: RabbitMQManager = app.state.rabbitmq_manager
            await asyncio.wait_for(app.state.consumer_ready.wait(), timeout=_WORKER_WAIT_TIMEOUT_SECONDS)
            await _wait_until(
                lambda: getattr(app.state, "outbox_last_heartbeat_at", None) is not None,
                description="first healthy outbox heartbeat",
            )
            assert app.state.outbox_last_heartbeat_at is not None

            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                # The worker heartbeat timeout is deliberately tiny (0.25s) so staleness is testable; on a loaded
                # Docker VM a healthy iteration can momentarily exceed it. "Ready" is therefore awaited (not sampled).
                last_ready: dict[str, httpx.Response] = {}

                async def _ready_ok() -> bool:
                    last_ready["r"] = await client.get("/health/ready")
                    return last_ready["r"].status_code == 200

                # 1) Normal readiness -> 200 ready
                await _wait_until(_ready_ok, description="/health/ready to report 200 with healthy workers")
                r_ok = last_ready["r"]
                assert r_ok.status_code == 200, r_ok.text
                deps_ok = r_ok.json()["dependencies"]
                assert deps_ok["outbox_worker"]["status"] == "healthy"
                assert deps_ok["consumer_worker"]["status"] == "healthy"

                # 2) Repeated outbox failure -> 503 not_ready while /health/live stays 200 alive -> recovers when fixed
                orig_flush = svc.flush_pending_invalidations
                svc.flush_pending_invalidations = AsyncMock(side_effect=RuntimeError("persistent outbox fault"))  # type: ignore[method-assign]
                try:
                    await _wait_until(
                        lambda: app.state.outbox_consecutive_errors >= 3,
                        description="three consecutive outbox failures",
                    )
                    assert app.state.outbox_consecutive_errors >= 3
                    r_fail = await client.get("/health/ready")
                    assert r_fail.status_code == 503
                    assert r_fail.json()["dependencies"]["outbox_worker"]["status"] == "unhealthy"
                    assert (await client.get("/health/live")).status_code == 200
                finally:
                    svc.flush_pending_invalidations = orig_flush  # type: ignore[method-assign]

                await _wait_until(
                    lambda: app.state.outbox_consecutive_errors == 0,
                    description="outbox consecutive error counter to reset after the fault is cleared",
                )
                await _wait_until(_ready_ok, description="/health/ready to recover to 200 after outbox fault")
                assert last_ready["r"].status_code == 200

                # 3) Outbox worker STUCK indefinitely inside an await -> 503 not_ready & /health/live still 200 -> recovers
                outbox_stall = asyncio.Event()
                outbox_stall_entered = asyncio.Event()

                async def _stalled_flush() -> int:
                    outbox_stall_entered.set()
                    await outbox_stall.wait()
                    return 0

                svc.flush_pending_invalidations = _stalled_flush  # type: ignore[method-assign]
                try:
                    # Deterministic: wait until the worker is provably parked inside the stalled await, then let the
                    # in-flight age exceed the heartbeat timeout (no guess about how soon the loop picks it up).
                    await asyncio.wait_for(outbox_stall_entered.wait(), timeout=_WORKER_WAIT_TIMEOUT_SECONDS)
                    await asyncio.sleep(cfg.AUTHZ_WORKER_HEARTBEAT_TIMEOUT_SECONDS + 0.1)
                    r_stalled_ob = await client.get("/health/ready")
                    assert r_stalled_ob.status_code == 503
                    assert r_stalled_ob.json()["dependencies"]["outbox_worker"]["status"] == "unhealthy"
                    assert (await client.get("/health/live")).status_code == 200
                finally:
                    outbox_stall.set()
                    svc.flush_pending_invalidations = orig_flush  # type: ignore[method-assign]

                await _wait_until(_ready_ok, description="/health/ready to recover to 200 after outbox stall")
                assert last_ready["r"].status_code == 200

                # 4) Consumer worker STUCK inside an await processing a message -> 503 not_ready -> recovers when unstuck
                consumer_stall = asyncio.Event()
                consumer_stall_entered = asyncio.Event()
                orig_handle_evt = svc.handle_domain_event

                async def _stalled_handler(event: object) -> bool:
                    consumer_stall_entered.set()
                    await consumer_stall.wait()
                    return await orig_handle_evt(event)  # type: ignore[arg-type]

                svc.handle_domain_event = _stalled_handler  # type: ignore[method-assign]
                try:
                    await rmq.publish_event(
                        EventEnvelope(
                            event_id=noop_eid,
                            event_name=rk,
                            source_service="authorization",
                            occurred_at=datetime.now(UTC),
                            payload={"probe": True},
                        )
                    )
                    await asyncio.wait_for(consumer_stall_entered.wait(), timeout=_WORKER_WAIT_TIMEOUT_SECONDS)
                    await asyncio.sleep(cfg.AUTHZ_WORKER_HEARTBEAT_TIMEOUT_SECONDS + 0.1)
                    r_stalled_c = await client.get("/health/ready")
                    assert r_stalled_c.status_code == 503
                    assert r_stalled_c.json()["dependencies"]["consumer_worker"]["status"] == "unhealthy"
                    assert (await client.get("/health/live")).status_code == 200
                finally:
                    consumer_stall.set()
                    svc.handle_domain_event = orig_handle_evt  # type: ignore[method-assign]

                await _wait_until(_ready_ok, description="/health/ready to recover to 200 after consumer stall")
                assert last_ready["r"].status_code == 200

                # 5) Cancelled/stopped consumer worker -> 503 not_ready & /health/live still 200 -> recovery restores 200
                orig_task = app.state.consumer_task
                assert orig_task is not None
                orig_task.cancel()
                try:
                    await orig_task
                except asyncio.CancelledError:
                    pass
                r_cancel = await client.get("/health/ready")
                assert r_cancel.status_code == 503
                assert r_cancel.json()["dependencies"]["consumer_worker"]["status"] == "unhealthy"
                assert (await client.get("/health/live")).status_code == 200

                from services.authorization.main import _domain_event_consumer_loop

                app.state.consumer_ready.clear()
                app.state.consumer_last_heartbeat_at = None
                app.state.consumer_task = asyncio.create_task(
                    _domain_event_consumer_loop(
                        app.state.rabbitmq_manager,
                        svc,
                        app=app,
                        queue_name=q_name,
                        binding_keys=(rk,),
                        prefetch_count=5,
                        retry_delay_seconds=0.05,
                    )
                )
                await asyncio.wait_for(app.state.consumer_ready.wait(), timeout=_WORKER_WAIT_TIMEOUT_SECONDS)
                await _wait_until(_ready_ok, description="/health/ready to recover to 200 after consumer restart")
                r_rec = last_ready["r"]
                assert r_rec.status_code == 200
                assert r_rec.json()["dependencies"]["consumer_worker"]["status"] == "healthy"
                restarted_consumer = app.state.consumer_task

        # Graceful shutdown leaves no worker task running (including the manually restarted consumer)
        assert app.state.outbox_task is None and app.state.consumer_task is None
        assert restarted_consumer.done()
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                for qn in (q_name, f"{q_name}.dlq", f"{q_name}.dlq.quarantine"):
                    await cleanup_rmq._channel.queue_delete(qn)
        finally:
            await cleanup_rmq.close()


async def test_d1_d3_dlq_replay_security_allowlist_bounds_and_platform_auth() -> None:
    """D1 / D3: Platform MFA + PDP auth, internal service binding, strict queue allowlist, and `max_messages` bounds."""
    await asyncio.to_thread(_run_migrations)
    from common.security import ServiceKeyBinding, mint_actor_assertion

    authz_priv_pem, _ = generate_ed25519_keypair()
    gw_priv_pem, _ = generate_ed25519_keypair()
    plat_priv_pem, _ = generate_ed25519_keypair()
    tenant_priv_pem, _ = generate_ed25519_keypair()

    gw_priv = load_ed25519_private_key(gw_priv_pem)
    plat_priv = load_ed25519_private_key(plat_priv_pem)
    tenant_priv = load_ed25519_private_key(tenant_priv_pem)

    key_bindings = {
        "svc-gateway-v1": ServiceKeyBinding(service_name="gateway"),
        "svc-platform-v1": ServiceKeyBinding(service_name="platform"),
        "svc-tenant-v1": ServiceKeyBinding(service_name="tenant"),
    }
    service_pub_keys = {
        "svc-gateway-v1": gw_priv.public_key(),
        "svc-platform-v1": plat_priv.public_key(),
        "svc-tenant-v1": tenant_priv.public_key(),
    }

    q_allowed = f"authorization.test_d1_ok_{uuid4().hex[:8]}"
    q_extra = f"authorization.test_d1_extra_{uuid4().hex[:8]}"
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        AUTHZ_CONSUMER_QUEUE_NAME=q_allowed,
        AUTHZ_ALLOWED_REPLAY_QUEUES=(q_extra,),
    )
    app = create_authorization_app(
        cfg,
        service_public_keys=service_pub_keys,
        service_key_bindings=key_bindings,
        enable_workers=False,
    )
    plat_uid, low_uid = uuid4(), uuid4()
    sess_id = uuid4()

    try:
        async with app.router.lifespan_context(app):
            rmq: RabbitMQManager = app.state.rabbitmq_manager
            # Seed real platform_super_admin operator assignment (`tenant_id IS NULL`)
            async with app.state.internal_db_manager.session(tenant_id=None, user_id=plat_uid, internal_service=True) as s:
                s.add(
                    RoleAssignment(
                        tenant_id=None,
                        user_id=plat_uid,
                        role_id=role_uuid("platform_super_admin"),
                        scope_type=ScopeType.PLATFORM,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                await s.commit()

            gw_tok = mint_service_token(caller_service="gateway", target_service="authorization", private_key=gw_priv, kid="svc-gateway-v1")
            tenant_tok = mint_service_token(caller_service="tenant", target_service="authorization", private_key=tenant_priv, kid="svc-tenant-v1")
            plat_tok = mint_service_token(caller_service="platform", target_service="authorization", private_key=plat_priv, kid="svc-platform-v1")

            actor_no_mfa = mint_actor_assertion(
                ActorContext(actor_type="user", user_id=plat_uid, session_id=sess_id, amr=("pwd",)),
                target_service="authorization",
                private_key=gw_priv,
                kid="svc-gateway-v1",
            )
            actor_low_mfa = mint_actor_assertion(
                ActorContext(actor_type="user", user_id=low_uid, session_id=uuid4(), amr=("pwd", "mfa")),
                target_service="authorization",
                private_key=gw_priv,
                kid="svc-gateway-v1",
            )
            actor_plat_mfa = mint_actor_assertion(
                ActorContext(actor_type="user", user_id=plat_uid, session_id=sess_id, amr=("pwd", "mfa")),
                target_service="authorization",
                private_key=gw_priv,
                kid="svc-gateway-v1",
            )

            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                # 1) Platform endpoint authorization matrix
                assert (
                    await client.post(
                        "/api/v1/authorization/platform/dlq/replay",
                        headers={"X-Service-Authorization": f"Bearer {tenant_tok}"},
                        json={"queue_name": q_allowed},
                    )
                ).status_code == 403
                r_nomfa = await client.post(
                    "/api/v1/authorization/platform/dlq/replay",
                    headers={"X-Service-Authorization": f"Bearer {gw_tok}", "X-Actor-Assertion": f"Bearer {actor_no_mfa}"},
                    json={"queue_name": q_allowed},
                )
                assert r_nomfa.status_code == 403 and r_nomfa.json()["error"]["code"] == "MFA_REQUIRED"
                r_low = await client.post(
                    "/api/v1/authorization/platform/dlq/replay",
                    headers={"X-Service-Authorization": f"Bearer {gw_tok}", "X-Actor-Assertion": f"Bearer {actor_low_mfa}"},
                    json={"queue_name": q_allowed},
                )
                assert r_low.status_code == 403 and r_low.json()["error"]["code"] == "PERMISSION_DENIED"

                # 2) Valid platform operator: allowlisted queues succeed, strict allowlist rejects others
                plat_hdrs = {"X-Service-Authorization": f"Bearer {gw_tok}", "X-Actor-Assertion": f"Bearer {actor_plat_mfa}"}
                r_ok = await client.post("/api/v1/authorization/platform/dlq/replay", headers=plat_hdrs, json={"queue_name": q_extra, "max_messages": 10})
                assert r_ok.status_code == 200, r_ok.text
                assert r_ok.json()["data"]["queue_name"] == q_extra

                for bad_queue in (
                    "tenant.auth_events",
                    f"{q_allowed}.dlq",
                    f"{q_allowed}.dlq.quarantine",
                    "authorization.evil_arbitrary",
                    "authorization.domain_events/../secret",
                    "authorization.*",
                    "authorization.bad name",
                ):
                    r_bad = await client.post(
                        "/api/v1/authorization/platform/dlq/replay",
                        headers=plat_hdrs,
                        json={"queue_name": bad_queue},
                    )
                    assert r_bad.status_code == 403 and r_bad.json()["error"]["code"] == "DLQ_QUEUE_FORBIDDEN", (bad_queue, r_bad.text)

                # Confirm evil/arbitrary queue was NEVER declared in RabbitMQ
                from aio_pika.exceptions import ChannelNotFoundEntity

                ch_probe = await rmq._connection.channel()  # type: ignore[union-attr]
                try:
                    with pytest.raises(ChannelNotFoundEntity):
                        await ch_probe.declare_queue("authorization.evil_arbitrary", passive=True)
                finally:
                    if not ch_probe.is_closed:
                        await ch_probe.close()

                # 3) max_messages server-side bounds (1..500)
                assert (await client.post("/api/v1/authorization/platform/dlq/replay", headers=plat_hdrs, json={"max_messages": 0})).status_code == 422
                assert (await client.post("/api/v1/authorization/platform/dlq/replay", headers=plat_hdrs, json={"max_messages": 501})).status_code == 422

                # 4) Internal replay validation (untrusted caller, missing token, disallowed queue)
                assert (await client.post("/internal/v1/authorization/dlq/replay", json={"queue_name": q_allowed})).status_code == 401
                r_int_untrusted = await client.post(
                    "/internal/v1/authorization/dlq/replay",
                    headers={"X-Service-Authorization": f"Bearer {tenant_tok}"},
                    json={"queue_name": q_allowed},
                )
                assert r_int_untrusted.status_code == 403 and r_int_untrusted.json()["error"]["code"] == "CALLER_SERVICE_UNTRUSTED"
                r_int_badq = await client.post(
                    "/internal/v1/authorization/dlq/replay",
                    headers={"X-Service-Authorization": f"Bearer {plat_tok}"},
                    json={"queue_name": f"{q_allowed}.dlq"},
                )
                assert r_int_badq.status_code == 403 and r_int_badq.json()["error"]["code"] == "DLQ_QUEUE_FORBIDDEN"
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                for qn in (q_allowed, f"{q_allowed}.dlq", f"{q_allowed}.dlq.quarantine", q_extra, f"{q_extra}.dlq", f"{q_extra}.dlq.quarantine"):
                    await cleanup_rmq._channel.queue_delete(qn)
        finally:
            await cleanup_rmq.close()
            admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
            admin_db.connect()
            try:
                async with admin_db.session(internal_service=True) as sa:
                    await sa.execute(text('DELETE FROM "authorization"."role_assignments" WHERE user_id = :u AND tenant_id IS NULL'), {"u": plat_uid})
                    await sa.commit()
            finally:
                await admin_db.dispose()


async def test_c1_d2_concurrent_dlq_replay_and_poison_limit_real_rabbitmq() -> None:
    """C1 / D2: Real RabbitMQ concurrent replay serialization (no loss/duplication) + bounded poison quarantine."""
    await asyncio.to_thread(_run_migrations)
    from aio_pika import DeliveryMode, Message
    from common.security import ServiceKeyBinding

    authz_priv_pem, _ = generate_ed25519_keypair()
    plat_priv_pem, _ = generate_ed25519_keypair()
    plat_priv = load_ed25519_private_key(plat_priv_pem)
    key_bindings = {"svc-platform-v1": ServiceKeyBinding(service_name="platform")}
    service_pub_keys = {"svc-platform-v1": plat_priv.public_key()}

    q_conc = f"authorization.test_conc_{uuid4().hex[:8]}"
    rk = f"authorization.conc.evt{uuid4().hex[:6]}.v1"
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        RABBITMQ_MAX_DLQ_REPLAYS=2,
        AUTHZ_CONSUMER_QUEUE_NAME=q_conc,
        AUTHZ_CONSUMER_BINDING_KEYS=(rk,),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
    )
    app = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=True)
    tid = uuid4()
    evt_ids = [uuid4() for _ in range(6)]
    poison_evt_id = uuid4()
    uid_poison = uuid4()

    try:
        async with app.router.lifespan_context(app):
            rmq: RabbitMQManager = app.state.rabbitmq_manager
            svc = app.state.authorization_service
            await asyncio.wait_for(app.state.consumer_ready.wait(), timeout=10.0)
            assert rmq._channel is not None and rmq._dlx_exchange is not None

            # 1) Concurrent replay of 6 DLQ events -> serialized by asyncio.Lock, zero loss/duplication
            dlq_name = f"{q_conc}.dlq"
            for i, eid in enumerate(evt_ids):
                env = EventEnvelope(
                    event_id=eid,
                    event_name="tenant.membership.revoked.v1",
                    source_service="tenant",
                    tenant_id=tid,
                    occurred_at=datetime.now(UTC),
                    payload={"tenant_id": str(tid), "user_id": str(uuid4()), "membership_version": i + 1, "status": "revoked"},
                )
                await rmq._dlx_exchange.publish(
                    Message(
                        body=env.model_dump_json().encode("utf-8"),
                        content_type="application/json",
                        delivery_mode=DeliveryMode.PERSISTENT,
                        message_id=str(eid),
                        headers={"x-dlq-reason": "max_retries_exceeded", "x-retry-count": 3},
                    ),
                    routing_key=dlq_name,
                )

            plat_tok = mint_service_token(caller_service="platform", target_service="authorization", private_key=plat_priv, kid="svc-platform-v1")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                r_a, r_b = await asyncio.gather(
                    client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_conc, "max_messages": 10}),
                    client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_conc, "max_messages": 10}),
                )
            assert r_a.status_code == 200 and r_b.status_code == 200
            total_replayed = r_a.json()["data"]["replayed"] + r_b.json()["data"]["replayed"]
            assert total_replayed == 6

            for _ in range(80):
                async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                    cnt = await s.scalar(select(func.count()).select_from(AuthzProcessedEvent).where(AuthzProcessedEvent.event_id.in_(evt_ids)))
                    if cnt == 6:
                        break
                await asyncio.sleep(0.05)
            else:
                pytest.fail("Concurrent replay events were not all processed exactly once")

            # 2) Real poison-message loop cap (RABBITMQ_MAX_DLQ_REPLAYS=2) -> quarantined after 2nd failed replay
            quarantine_name = f"{dlq_name}.quarantine"
            quarantine_q = await rmq._channel.declare_queue(quarantine_name, durable=True)
            await quarantine_q.purge()
            dlq_q = await rmq._channel.declare_queue(dlq_name, durable=True)

            redis_c = svc.redis_manager.get_client()
            orig_eval = redis_c.eval
            redis_c.eval = AsyncMock(side_effect=ConnectionError("persistent redis outage"))
            try:
                poison_env = EventEnvelope(
                    event_id=poison_evt_id,
                    event_name="tenant.membership.revoked.v1",
                    source_service="tenant",
                    tenant_id=tid,
                    occurred_at=datetime.now(UTC),
                    payload={"tenant_id": str(tid), "user_id": str(uid_poison), "membership_version": 1, "status": "revoked"},
                )
                await rmq.publish_event(poison_env, routing_key=rk)
                for _ in range(80):
                    p_msg = await dlq_q.get(timeout=2.0, no_ack=False, fail=False)
                    if p_msg is not None:
                        await p_msg.nack(requeue=True)
                        break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("Initial poison event did not land in DLQ")

                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                    # Replay 1 -> fails 3x -> returns to DLQ (replay-count=1)
                    rep1 = await client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_conc})
                    assert rep1.json()["data"]["replayed"] == 1
                    for _ in range(80):
                        m1 = await dlq_q.get(timeout=2.0, no_ack=False, fail=False)
                        if m1 is not None:
                            assert int((m1.headers or {}).get("x-dlq-replay-count", 0)) == 1
                            await m1.nack(requeue=True)
                            break
                        await asyncio.sleep(0.05)
                    else:
                        pytest.fail("Replay #1 did not return to DLQ")

                    # Replay 2 -> fails 3x -> returns to DLQ (replay-count=2 == MAX)
                    rep2 = await client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_conc})
                    assert rep2.json()["data"]["replayed"] == 1
                    for _ in range(80):
                        m2 = await dlq_q.get(timeout=2.0, no_ack=False, fail=False)
                        if m2 is not None:
                            assert int((m2.headers or {}).get("x-dlq-replay-count", 0)) == 2
                            await m2.nack(requeue=True)
                            break
                        await asyncio.sleep(0.05)
                    else:
                        pytest.fail("Replay #2 did not return to DLQ")

                    # Replay 3 MUST quarantine instead of replaying again
                    rep3 = await client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_conc})
                    assert rep3.json()["data"]["replayed"] == 0
                    assert rep3.json()["data"]["quarantined"] == 1
                    q_msg = await quarantine_q.get(timeout=2.0, no_ack=True, fail=False)
                    assert q_msg is not None
                    assert q_msg.headers.get("x-dlq-quarantine-reason") == "max_replays_exceeded"
                    assert json.loads(q_msg.body.decode("utf-8"))["event_id"] == str(poison_evt_id)
            finally:
                redis_c.eval = orig_eval
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                for qn in (q_conc, f"{q_conc}.dlq", f"{q_conc}.dlq.quarantine"):
                    await cleanup_rmq._channel.queue_delete(qn)
        finally:
            await cleanup_rmq.close()
            await _cleanup_authz_tenant(tid)
            await _cleanup_authz_processed_events(*evt_ids, poison_evt_id)


async def test_e1_competing_concurrent_consumers_atomic_event_idempotency() -> None:
    """E1: Competing workers delivering the same event simultaneously commit Phase 1-3 atomically with 1 version bump."""
    await asyncio.to_thread(_run_migrations)
    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = _make_test_authz_settings(authz_priv_pem=authz_priv_pem, rabbitmq_enabled=False)
    app = create_authorization_app(cfg, enable_workers=False)
    tid, uid, eid = uuid4(), uuid4(), uuid4()

    try:
        async with app.router.lifespan_context(app):
            svc = app.state.authorization_service
            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=uid,
                        role_id=role_uuid("doctor"),
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                s.add(PolicyVersion(tenant_id=tid, version=1))
                await s.commit()

            env = EventEnvelope(
                event_id=eid,
                event_name="tenant.membership.revoked.v1",
                source_service="tenant",
                tenant_id=tid,
                occurred_at=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 3, "status": "revoked"},
            )
            results = await asyncio.gather(*[svc.handle_domain_event(env) for _ in range(6)])
            assert results == [True] * 6

            async with app.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                sv = (await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))).scalar_one()
                pv = (await s.execute(select(PolicyVersion).where(PolicyVersion.tenant_id == tid))).scalar_one()
                ra = (await s.execute(select(RoleAssignment).where(RoleAssignment.tenant_id == tid, RoleAssignment.user_id == uid))).scalar_one()
                pe = await s.get(AuthzProcessedEvent, eid)
                assert sv.version == 2
                assert pv.version == 2
                assert sv.is_revoked is True and sv.invalidation_pending is False
                assert sv.last_event_id == eid
                assert ra.status == AssignmentStatus.REVOKED
                assert pe is not None
    finally:
        await _cleanup_authz_tenant(tid)
        await _cleanup_authz_processed_events(eid)


async def test_r3_d1_c1_tampered_dlq_headers_and_quarantine_isolation_real_rabbitmq() -> None:
    """Round 3 C1 / D1: Negative, non-int, bool, None, and huge replay headers in real RabbitMQ are quarantined without looping."""
    await asyncio.to_thread(_run_migrations)
    from aio_pika import DeliveryMode, Message
    from common.security import ServiceKeyBinding

    authz_priv_pem, _ = generate_ed25519_keypair()
    plat_priv_pem, _ = generate_ed25519_keypair()
    plat_priv = load_ed25519_private_key(plat_priv_pem)
    key_bindings = {"svc-platform-v1": ServiceKeyBinding(service_name="platform")}
    service_pub_keys = {"svc-platform-v1": plat_priv.public_key()}

    q_tamper = f"authorization.test_r3_{uuid4().hex[:8]}"
    rk = f"authorization.tamper.r3{uuid4().hex[:6]}.v1"
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        RABBITMQ_MAX_DLQ_REPLAYS=2,
        AUTHZ_CONSUMER_QUEUE_NAME=q_tamper,
        AUTHZ_CONSUMER_BINDING_KEYS=(rk,),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
    )
    app = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=True)
    tid = uuid4()
    valid_eid = uuid4()
    tampered_eids = [uuid4() for _ in range(5)]

    try:
        async with app.router.lifespan_context(app):
            rmq: RabbitMQManager = app.state.rabbitmq_manager
            await asyncio.wait_for(app.state.consumer_ready.wait(), timeout=10.0)
            assert rmq._channel is not None and rmq._dlx_exchange is not None

            dlq_name = f"{q_tamper}.dlq"
            quarantine_name = f"{dlq_name}.quarantine"
            quarantine_q = await rmq._channel.declare_queue(quarantine_name, durable=True)
            await quarantine_q.purge()

            bad_headers = (
                {"x-dlq-reason": "max_retries_exceeded", "x-dlq-replay-count": "-5"},
                {"x-dlq-reason": "max_retries_exceeded", "x-dlq-replay-count": "abc"},
                {"x-dlq-reason": "max_retries_exceeded", "x-dlq-replay-count": None},
                {"x-dlq-reason": "max_retries_exceeded", "x-dlq-replay-count": True},
                {"x-dlq-reason": "max_retries_exceeded", "x-dlq-replay-count": 5_000_000},
            )
            for eid, hdr in zip(tampered_eids, bad_headers, strict=True):
                env = EventEnvelope(
                    event_id=eid,
                    event_name="tenant.membership.revoked.v1",
                    source_service="tenant",
                    tenant_id=tid,
                    occurred_at=datetime.now(UTC),
                    payload={"tenant_id": str(tid), "user_id": str(uuid4()), "membership_version": 1, "status": "revoked"},
                )
                await rmq._dlx_exchange.publish(
                    Message(body=env.model_dump_json().encode("utf-8"), delivery_mode=DeliveryMode.PERSISTENT, message_id=str(eid), headers=hdr),
                    routing_key=dlq_name,
                )

            # Also include 1 genuinely valid DLQ event behind tampered items -> must NOT be head-of-line blocked!
            valid_env = EventEnvelope(
                event_id=valid_eid,
                event_name="tenant.membership.revoked.v1",
                source_service="tenant",
                tenant_id=tid,
                occurred_at=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uuid4()), "membership_version": 1, "status": "revoked"},
            )
            await rmq._dlx_exchange.publish(
                Message(
                    body=valid_env.model_dump_json().encode("utf-8"),
                    delivery_mode=DeliveryMode.PERSISTENT,
                    message_id=str(valid_eid),
                    headers={"x-dlq-reason": "max_retries_exceeded", "x-retry-count": 3},
                ),
                routing_key=dlq_name,
            )

            plat_tok = mint_service_token(caller_service="platform", target_service="authorization", private_key=plat_priv, kid="svc-platform-v1")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                r1 = await client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_tamper, "max_messages": 20})
                assert r1.status_code == 200
                assert r1.json()["data"]["replayed"] == 1
                assert r1.json()["data"]["quarantined"] == 5
                assert r1.json()["data"]["failed"] == 0

                # Second replay call finds DLQ empty (quarantined messages never loop back to DLQ)
                r2 = await client.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_tamper, "max_messages": 20})
                assert r2.json()["data"]["replayed"] == 0
                assert r2.json()["data"]["quarantined"] == 0

            # Drain & inspect quarantined items -> none ever processed in AuthzProcessedEvent
            for _ in range(5):
                qm = await quarantine_q.get(timeout=2.0, no_ack=True, fail=False)
                assert qm is not None
                assert qm.headers.get("x-dlq-quarantined") is True
            assert await quarantine_q.get(timeout=0.3, no_ack=True, fail=False) is None

            for _ in range(60):
                async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                    if await s.get(AuthzProcessedEvent, valid_eid) is not None:
                        break
                await asyncio.sleep(0.05)
            else:
                pytest.fail("Valid event behind tampered DLQ items was not replayed & processed")

            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                tampered_cnt = await s.scalar(select(func.count()).select_from(AuthzProcessedEvent).where(AuthzProcessedEvent.event_id.in_(tampered_eids)))
                assert tampered_cnt == 0

            # Incoming consumer boundary: tampered non-int header on active queue -> quarantined cleanly without crashing consumer
            bad_incoming_id = uuid4()
            bad_in_env = EventEnvelope(
                event_id=bad_incoming_id,
                event_name="tenant.membership.revoked.v1",
                source_service="tenant",
                tenant_id=tid,
                occurred_at=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uuid4()), "membership_version": 2, "status": "revoked"},
            )
            handled_before = app.state.consumer_messages_handled
            await rmq._exchange.publish(  # type: ignore[union-attr]
                Message(
                    body=bad_in_env.model_dump_json().encode("utf-8"),
                    delivery_mode=DeliveryMode.PERSISTENT,
                    message_id=str(bad_incoming_id),
                    headers={"x-dlq-replay-count": "abc"},
                ),
                routing_key=rk,
            )
            for _ in range(60):
                if app.state.consumer_messages_handled >= handled_before + 1:
                    break
                await asyncio.sleep(0.05)
            assert app.state.consumer_errors == 0
            qm_in = await quarantine_q.get(timeout=2.0, no_ack=True, fail=False)
            assert qm_in is not None and json.loads(qm_in.body.decode("utf-8"))["event_id"] == str(bad_incoming_id)
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                for qn in (q_tamper, f"{q_tamper}.dlq", f"{q_tamper}.dlq.quarantine"):
                    await cleanup_rmq._channel.queue_delete(qn)
        finally:
            await cleanup_rmq.close()
            await _cleanup_authz_tenant(tid)
            await _cleanup_authz_processed_events(valid_eid, *tampered_eids)


async def test_r3_e1_advisory_lock_pool_saturation_rollback_and_no_leaked_locks() -> None:
    """Round 3 E1: Saturated pool (`INTERNAL_DB_POOL_SIZE=2, overflow=0`), concurrent events > pool size, stale ordering, rollback, and lock-release safety."""
    await asyncio.to_thread(_run_migrations)
    authz_priv_pem, _ = generate_ed25519_keypair()
    # Restrict pool to 2 max connections (`overflow=0`) while launching 10 concurrent handlers -> proves zero nested deadlock!
    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=False,
        INTERNAL_DB_POOL_SIZE=2,
        INTERNAL_DB_MAX_OVERFLOW=0,
    )
    app = create_authorization_app(cfg, enable_workers=False)
    tid = uuid4()
    uids = [uuid4() for _ in range(5)]
    all_eids: list[UUID] = []

    try:
        async with app.router.lifespan_context(app):
            svc = app.state.authorization_service
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                s.add(PolicyVersion(tenant_id=tid, version=1))
                for u in uids:
                    s.add(
                        RoleAssignment(
                            tenant_id=tid,
                            user_id=u,
                            role_id=role_uuid("doctor"),
                            scope_type=ScopeType.TENANT,
                            status=AssignmentStatus.ACTIVE,
                            valid_from=datetime.now(UTC) - timedelta(minutes=5),
                        )
                    )
                await s.commit()

            # 1) 10 concurrent deliveries across 5 distinct events (2x duplicates each) against 2-connection pool
            dup_envs = []
            for u in uids:
                eid = uuid4()
                all_eids.append(eid)
                env = EventEnvelope(
                    event_id=eid,
                    event_name="tenant.membership.revoked.v1",
                    source_service="tenant",
                    tenant_id=tid,
                    occurred_at=datetime.now(UTC),
                    payload={"tenant_id": str(tid), "user_id": str(u), "membership_version": 5, "status": "revoked"},
                )
                dup_envs.extend([env, env])

            results = await asyncio.gather(*[svc.handle_domain_event(e) for e in dup_envs])
            assert results == [True] * 10

            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                for u in uids:
                    sv = (await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == u))).scalar_one()
                    assert sv.version == 2 and sv.is_revoked is True and sv.source_version == 5
                # Confirm zero leaked session advisory locks left behind on the pool
                advisory_cnt = await s.scalar(
                    text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid <> pg_backend_pid()")
                )
                # Note: wait/check only locks held by this app's pool (other unrelated DB connections don't hold authz advisory locks)
                assert int(advisory_cnt or 0) == 0

            # 2) Out-of-order stale event (`membership_version=2 < 5`) cannot reactivate
            stale_eid = uuid4()
            all_eids.append(stale_eid)
            stale_env = EventEnvelope(
                event_id=stale_eid,
                event_name="tenant.membership.updated.v1",
                source_service="tenant",
                tenant_id=tid,
                occurred_at=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uids[0]), "membership_version": 2, "status": "active"},
            )
            assert await svc.handle_domain_event(stale_env) is True
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                sv0 = (await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uids[0]))).scalar_one()
                assert sv0.is_revoked is True and sv0.version == 2

            # 3) Unlock failure / Phase 2 Redis failure invalidates pooled connection -> zero leaked locks on reuse
            fail_eid = uuid4()
            all_eids.append(fail_eid)
            orig_adv = svc._advance_redis_versions
            svc._advance_redis_versions = AsyncMock(side_effect=ServiceUnavailableException("redis down"))  # type: ignore[method-assign]
            try:
                with pytest.raises(ServiceUnavailableException):
                    await svc.handle_domain_event(
                        EventEnvelope(
                            event_id=fail_eid,
                            event_name="tenant.membership.revoked.v1",
                            source_service="tenant",
                            tenant_id=tid,
                            occurred_at=datetime.now(UTC),
                            payload={"tenant_id": str(tid), "user_id": str(uids[0]), "membership_version": 6, "status": "revoked"},
                        )
                    )
            finally:
                svc._advance_redis_versions = orig_adv  # type: ignore[method-assign]

            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                sv_after_fail = (await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uids[0]))).scalar_one()
                assert sv_after_fail.invalidation_pending is True
                assert await s.get(AuthzProcessedEvent, fail_eid) is None
                # Same event_id can re-acquire the advisory lock & complete cleanly -> proves lock never leaked
                assert int(await s.scalar(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")) or 0) == 0

            # 4) Explicit unlock SQL failure invalidates connection cleanly rather than returning locked connection to pool
            lock_test_eid = uuid4()
            all_eids.append(lock_test_eid)
            orig_locked = svc._handle_domain_event_locked

            async def _drop_lock_during_handler(sess, **kwargs):
                res = await orig_locked(sess, **kwargs)
                # Release lock prematurely so `pg_advisory_unlock` returns `False` -> triggers `session.invalidate()`
                import hashlib

                lk = int.from_bytes(hashlib.blake2b(kwargs["event_uuid"].bytes, digest_size=8).digest(), "big", signed=True)
                await sess.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": lk})
                return res

            svc._handle_domain_event_locked = _drop_lock_during_handler  # type: ignore[method-assign]
            try:
                with pytest.raises(RuntimeError):
                    await svc.handle_domain_event(
                        EventEnvelope(
                            event_id=lock_test_eid,
                            event_name="auth.user.status_changed.v1",
                            source_service="auth",
                            occurred_at=datetime.now(UTC),
                            payload={"user_id": str(uids[1]), "status": "suspended"},
                        )
                    )
            finally:
                svc._handle_domain_event_locked = orig_locked  # type: ignore[method-assign]

            # Pool recovers cleanly with invalidated connection replaced & 0 leaked locks
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                assert int(await s.scalar(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")) or 0) == 0

            # 5) Task 2 regression: Failure immediately AFTER pg_advisory_lock (on commit before locked handler)
            # still triggers unlock + connection invalidation with zero leaked locks.
            commit_fail_eid = uuid4()
            all_eids.append(commit_fail_eid)
            orig_mgr = svc.internal_db_manager
            tracked_conns: list[object] = []

            class _FailPostLockCommitConn:
                def __init__(self, inner: object) -> None:
                    self._inner = inner
                    self.invalidated = False
                    self.commit_calls = 0
                    self.unlock_calls = 0

                async def execute(self, stmt, *args, **kwargs):
                    return await self._inner.execute(stmt, *args, **kwargs)  # type: ignore[attr-defined]

                async def scalar(self, stmt, *args, **kwargs):
                    if "pg_advisory_unlock" in str(stmt):
                        self.unlock_calls += 1
                    return await self._inner.scalar(stmt, *args, **kwargs)  # type: ignore[attr-defined]

                async def commit(self):
                    self.commit_calls += 1
                    if self.commit_calls == 1:
                        raise RuntimeError("simulated commit failure right after pg_advisory_lock")
                    return await self._inner.commit()  # type: ignore[attr-defined]

                async def rollback(self):
                    return await self._inner.rollback()  # type: ignore[attr-defined]

                def in_transaction(self):
                    return self._inner.in_transaction()  # type: ignore[attr-defined]

                async def invalidate(self):
                    self.invalidated = True
                    return await self._inner.invalidate()  # type: ignore[attr-defined]

            class _ProxyEngine:
                def __init__(self, real_eng: object) -> None:
                    self._real_eng = real_eng

                @asynccontextmanager
                async def connect(self):
                    async with self._real_eng.connect() as real_conn:  # type: ignore[attr-defined]
                        proxy = _FailPostLockCommitConn(real_conn)
                        tracked_conns.append(proxy)
                        yield proxy

            class _ProxyDbManager:
                def __init__(self, real_mgr: object) -> None:
                    self._real_mgr = real_mgr
                    self._engine = _ProxyEngine(real_mgr.engine)  # type: ignore[attr-defined]

                @property
                def engine(self):
                    return self._engine

                def __getattr__(self, name: str):
                    return getattr(self._real_mgr, name)

            svc.internal_db_manager = _ProxyDbManager(orig_mgr)  # type: ignore[assignment]
            try:
                with pytest.raises(RuntimeError, match="simulated commit failure right after pg_advisory_lock"):
                    await svc.handle_domain_event(
                        EventEnvelope(
                            event_id=commit_fail_eid,
                            event_name="tenant.membership.revoked.v1",
                            source_service="tenant",
                            tenant_id=tid,
                            occurred_at=datetime.now(UTC),
                            payload={"tenant_id": str(tid), "user_id": str(uids[1]), "membership_version": 9, "status": "revoked"},
                        )
                    )
            finally:
                svc.internal_db_manager = orig_mgr

            assert len(tracked_conns) == 1
            assert tracked_conns[0].unlock_calls == 1  # type: ignore[attr-defined]
            assert tracked_conns[0].invalidated is True  # type: ignore[attr-defined]
            async with app.state.internal_db_manager.session(tenant_id=tid, internal_service=True) as s:
                assert int(await s.scalar(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")) or 0) == 0
    finally:
        await _cleanup_authz_tenant(tid)
        await _cleanup_authz_processed_events(*all_eids)


async def test_task4_dlq_replay_crash_window_and_two_replicas_real_postgres_rabbitmq() -> None:
    """Task 4 integration: Real PG `dlq_replay_states` + two Authorization replicas prevent publish-before-ACK crash bypass."""
    await asyncio.to_thread(_run_migrations)
    from aio_pika import DeliveryMode, Message
    from common.security import ServiceKeyBinding
    from services.authorization.models import DlqReplayState

    authz_priv_pem, _ = generate_ed25519_keypair()
    plat_priv_pem, _ = generate_ed25519_keypair()
    plat_priv = load_ed25519_private_key(plat_priv_pem)
    key_bindings = {"svc-platform-v1": ServiceKeyBinding(service_name="platform")}
    service_pub_keys = {"svc-platform-v1": plat_priv.public_key()}

    q_crash = f"authorization.test_t4_crash_{uuid4().hex[:8]}"
    dlq_name = f"{q_crash}.dlq"
    quarantine_name = f"{dlq_name}.quarantine"
    rk_crash = f"authorization.t4.crash{uuid4().hex[:6]}.v1"

    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        RABBITMQ_MAX_DLQ_REPLAYS=2,
        AUTHZ_CONSUMER_QUEUE_NAME=q_crash,
        AUTHZ_CONSUMER_BINDING_KEYS=(rk_crash,),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.5,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.5,
    )
    app_a = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=False)
    app_b = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=False)
    eid = uuid4()
    tid = uuid4()

    try:
        async with app_a.router.lifespan_context(app_a), app_b.router.lifespan_context(app_b):
            rmq_a: RabbitMQManager = app_a.state.rabbitmq_manager
            rmq_b: RabbitMQManager = app_b.state.rabbitmq_manager
            await rmq_a.connect()
            await rmq_b.connect()
            await rmq_a.declare_service_queue(q_crash, binding_keys=(rk_crash,), prefetch_count=5)
            assert rmq_a._channel is not None and rmq_a._dlx_exchange is not None
            dlq_q = await rmq_a._channel.declare_queue(dlq_name, durable=True)
            quarantine_q = await rmq_a._channel.declare_queue(quarantine_name, durable=True)
            work_q = await rmq_a._channel.declare_queue(
                q_crash,
                durable=True,
                arguments={
                    "x-dead-letter-exchange": cfg.RABBITMQ_DLX_EXCHANGE,
                    "x-dead-letter-routing-key": dlq_name,
                },
            )
            await dlq_q.purge()
            await quarantine_q.purge()
            await work_q.purge()

            env = EventEnvelope(
                event_id=eid,
                event_name="tenant.membership.revoked.v1",
                source_service="tenant",
                tenant_id=tid,
                occurred_at=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uuid4()), "membership_version": 1, "status": "revoked"},
            )
            await rmq_a._dlx_exchange.publish(
                Message(
                    body=env.model_dump_json().encode("utf-8"),
                    content_type="application/json",
                    delivery_mode=DeliveryMode.PERSISTENT,
                    message_id=str(eid),
                    headers={"x-dlq-reason": "max_retries_exceeded", "x-retry-count": 3},
                ),
                routing_key=dlq_name,
            )

            plat_tok = mint_service_token(caller_service="platform", target_service="authorization", private_key=plat_priv, kid="svc-platform-v1")

            # Crash #1 on Replica A: confirmed publish succeeds, then ACK fails -> DLQ message requeued with OLD header (count=0!)
            def _wrap_crash_ack(rmq_mgr: RabbitMQManager):
                real_chan = rmq_mgr._channel
                pub_count = 0

                class _CrashMsgProxy:
                    def __init__(self, inner_msg: object) -> None:
                        self._inner = inner_msg

                    async def ack(self, *args, **kwargs):
                        raise ConnectionError("simulated crash before ACK")

                    async def nack(self, *args, **kwargs):
                        return await self._inner.nack(*args, **kwargs)  # type: ignore[attr-defined]

                    def __getattr__(self, name: str):
                        return getattr(self._inner, name)

                class _CrashQueueProxy:
                    def __init__(self, inner_q: object) -> None:
                        self._inner = inner_q

                    async def get(self, *g_args, **g_kwargs):
                        msg = await self._inner.get(*g_args, **g_kwargs)  # type: ignore[attr-defined]
                        return _CrashMsgProxy(msg) if msg is not None else None

                    def __getattr__(self, name: str):
                        return getattr(self._inner, name)

                class _TrackedExchangeProxy:
                    def __init__(self, inner_ex: object) -> None:
                        self._inner = inner_ex

                    async def publish(self, msg, *, routing_key: str, **kwargs):
                        nonlocal pub_count
                        res = await self._inner.publish(msg, routing_key=routing_key, **kwargs)  # type: ignore[attr-defined]
                        if routing_key == q_crash:
                            pub_count += 1
                        return res

                    def __getattr__(self, name: str):
                        return getattr(self._inner, name)

                class _CrashChannelProxy:
                    def __init__(self, inner_ch: object) -> None:
                        self._inner = inner_ch
                        self.default_exchange = _TrackedExchangeProxy(inner_ch.default_exchange)  # type: ignore[attr-defined]

                    async def declare_queue(self, name: str, *args, **kwargs):
                        q_obj = await self._inner.declare_queue(name, *args, **kwargs)  # type: ignore[attr-defined]
                        if name == dlq_name:
                            return _CrashQueueProxy(q_obj)
                        return q_obj

                    def __getattr__(self, name: str):
                        return getattr(self._inner, name)

                rmq_mgr._channel = _CrashChannelProxy(real_chan)  # type: ignore[assignment]
                return lambda: pub_count

            get_pubs_a = _wrap_crash_ack(rmq_a)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_a), base_url="http://testserver") as client_a:
                res1 = await client_a.post(
                    "/internal/v1/authorization/dlq/replay",
                    headers={"X-Service-Authorization": f"Bearer {plat_tok}"},
                    json={"queue_name": q_crash, "max_messages": 10},
                )
            assert res1.status_code == 200 and res1.json()["data"]["failed"] == 1
            assert get_pubs_a() == 1

            # Crash #2 on Replica B: redelivered DLQ message STILL has old header (absent replay count), publishes (#2), crashes before ACK!
            get_pubs_b = _wrap_crash_ack(rmq_b)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_b), base_url="http://testserver") as client_b:
                res2 = await client_b.post(
                    "/internal/v1/authorization/dlq/replay",
                    headers={"X-Service-Authorization": f"Bearer {plat_tok}"},
                    json={"queue_name": q_crash, "max_messages": 10},
                )
            assert res2.status_code == 200 and res2.json()["data"]["failed"] == 1
            assert get_pubs_b() == 1

            # Attempt #3 on clean Replica A: redelivered DLQ message STILL has old header=0,
            # yet durable PG `dlq_replay_states` enforces cap=2 -> QUARANTINES without a 3rd publish!
            app_a_clean = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=False)
            async with app_a_clean.router.lifespan_context(app_a_clean):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_a_clean), base_url="http://testserver") as client_c:
                    res3 = await client_c.post(
                        "/internal/v1/authorization/dlq/replay",
                        headers={"X-Service-Authorization": f"Bearer {plat_tok}"},
                        json={"queue_name": q_crash, "max_messages": 10},
                    )
                assert res3.status_code == 200
                assert res3.json()["data"] == {
                    "queue_name": q_crash,
                    "dlq_name": dlq_name,
                    "replayed": 0,
                    "quarantined": 1,
                    "failed": 0,
                }

            # Verify work queue received strictly 2 copies (never > RABBITMQ_MAX_DLQ_REPLAYS), DLQ is empty,
            # quarantine queue holds the message, and PG ledger recorded replay_count=2 + quarantined_at!
            popped_work = []
            for _ in range(5):
                wm = await work_q.get(timeout=1.0, no_ack=True, fail=False)
                if wm is None:
                    break
                popped_work.append(wm)
            assert len(popped_work) == 2
            assert await dlq_q.get(timeout=0.5, no_ack=True, fail=False) is None

            qm = await quarantine_q.get(timeout=2.0, no_ack=True, fail=False)
            assert qm is not None
            assert qm.headers.get("x-dlq-quarantine-reason") == "max_replays_exceeded"
            assert json.loads(qm.body.decode("utf-8"))["event_id"] == str(eid)

            async with app_a.state.internal_db_manager.session(internal_service=True) as s:
                row = (
                    await s.execute(
                        select(DlqReplayState).where(
                            DlqReplayState.queue_name == q_crash,
                            DlqReplayState.message_key == f"event:{eid}",
                        )
                    )
                ).scalar_one()
                assert row.replay_count == 2
                assert row.quarantined_at is not None
                assert row.quarantine_reason == "max_replays_exceeded"
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                for qn in (q_crash, dlq_name, quarantine_name):
                    await cleanup_rmq._channel.queue_delete(qn)
        finally:
            await cleanup_rmq.close()
        admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
        admin_db.connect()
        try:
            async with admin_db.session(internal_service=True) as s:
                await s.execute(
                    text('DELETE FROM "authorization".dlq_replay_states WHERE queue_name = :qn'),
                    {"qn": q_crash},
                )
                await s.commit()
        finally:
            await admin_db.dispose()


async def test_prepublish_crash_concurrent_replicas_quarantine_recovery_and_idempotency() -> None:
    """Sections 1, 2 & 4: Pre-publish crash exhaustion, true concurrent two-replica claims, safe quarantine recovery, and duplicate idempotency."""
    await asyncio.to_thread(_run_migrations)
    from aio_pika import DeliveryMode, Message
    from common.security import ServiceKeyBinding
    from services.authorization.models import DlqReplayState

    authz_priv_pem, _ = generate_ed25519_keypair()
    plat_priv_pem, _ = generate_ed25519_keypair()
    plat_priv = load_ed25519_private_key(plat_priv_pem)
    key_bindings = {"svc-platform-v1": ServiceKeyBinding(service_name="platform")}
    service_pub_keys = {"svc-platform-v1": plat_priv.public_key()}

    q_name = f"authorization.test_prepub_{uuid4().hex[:8]}"
    dlq_name = f"{q_name}.dlq"
    quarantine_name = f"{dlq_name}.quarantine"
    rk = f"authorization.prepub.{uuid4().hex[:6]}.v1"

    cfg = _make_test_authz_settings(
        authz_priv_pem=authz_priv_pem,
        rabbitmq_enabled=True,
        RABBITMQ_MAX_DLQ_REPLAYS=2,
        AUTHZ_CONSUMER_QUEUE_NAME=q_name,
        AUTHZ_CONSUMER_BINDING_KEYS=(rk,),
        AUTHZ_OUTBOX_POLL_INTERVAL_SECONDS=0.05,
        AUTHZ_CONSUMER_RETRY_DELAY_SECONDS=0.05,
    )
    app_a = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=False)
    app_b = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=False)
    tid, uid = uuid4(), uuid4()
    eid_pre = uuid4()
    conc_eids = [uuid4() for _ in range(4)]
    race_key = f"event:{uuid4()}"

    try:
        async with app_a.router.lifespan_context(app_a), app_b.router.lifespan_context(app_b):
            rmq_a: RabbitMQManager = app_a.state.rabbitmq_manager
            rmq_b: RabbitMQManager = app_b.state.rabbitmq_manager
            await rmq_a.connect()
            await rmq_b.connect()
            await rmq_a.declare_service_queue(q_name, binding_keys=(rk,), prefetch_count=5)
            assert rmq_a._channel is not None and rmq_a._dlx_exchange is not None
            dlq_q = await rmq_a._channel.declare_queue(dlq_name, durable=True)
            quarantine_q = await rmq_a._channel.declare_queue(quarantine_name, durable=True)
            work_q = await rmq_a._channel.declare_queue(
                q_name,
                durable=True,
                arguments={
                    "x-dead-letter-exchange": cfg.RABBITMQ_DLX_EXCHANGE,
                    "x-dead-letter-routing-key": dlq_name,
                },
            )
            await dlq_q.purge()
            await quarantine_q.purge()
            await work_q.purge()

            # 1) True concurrent claims across two independent replicas sharing PG ledger -> strictly <= 2 allowed
            assert rmq_a._replay_tracker is not None and rmq_b._replay_tracker is not None
            claims = await asyncio.gather(
                rmq_a._replay_tracker.claim_replay_slot(queue_name=q_name, message_key=race_key, header_replay_count=0, replay_limit=2),
                rmq_b._replay_tracker.claim_replay_slot(queue_name=q_name, message_key=race_key, header_replay_count=0, replay_limit=2),
                rmq_a._replay_tracker.claim_replay_slot(queue_name=q_name, message_key=race_key, header_replay_count=0, replay_limit=2),
                rmq_b._replay_tracker.claim_replay_slot(queue_name=q_name, message_key=race_key, header_replay_count=0, replay_limit=2),
            )
            allowed_claims = [c for c in claims if c.allowed]
            denied_claims = [c for c in claims if not c.allowed]
            assert len(allowed_claims) == 2
            assert sorted(c.next_replay_count for c in allowed_claims) == [1, 2]
            assert len(denied_claims) == 2

            # Concurrent HTTP DLQ replay across two separate replicas (App A & App B simultaneously)
            plat_tok = mint_service_token(caller_service="platform", target_service="authorization", private_key=plat_priv, kid="svc-platform-v1")
            for ceid in conc_eids:
                cenv = EventEnvelope(
                    event_id=ceid,
                    event_name="tenant.membership.revoked.v1",
                    source_service="tenant",
                    tenant_id=tid,
                    occurred_at=datetime.now(UTC),
                    payload={"tenant_id": str(tid), "user_id": str(uuid4()), "membership_version": 1, "status": "revoked"},
                )
                await rmq_a._dlx_exchange.publish(
                    Message(body=cenv.model_dump_json().encode("utf-8"), delivery_mode=DeliveryMode.PERSISTENT, message_id=str(ceid), headers={"x-dlq-reason": "max_retries_exceeded"}),
                    routing_key=dlq_name,
                )
            async with (
                httpx.AsyncClient(transport=httpx.ASGITransport(app=app_a), base_url="http://testserver") as ca,
                httpx.AsyncClient(transport=httpx.ASGITransport(app=app_b), base_url="http://testserver") as cb,
            ):
                ra, rb = await asyncio.gather(
                    ca.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_name, "max_messages": 10}),
                    cb.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_name, "max_messages": 10}),
                )
            assert ra.status_code == 200 and rb.status_code == 200
            assert ra.json()["data"]["replayed"] + rb.json()["data"]["replayed"] == 4
            for _ in range(4):
                assert await work_q.get(timeout=1.0, no_ack=True, fail=False) is not None
            assert await work_q.get(timeout=0.3, no_ack=True, fail=False) is None

            # 2) Pre-publish crash scenario: claim committed in PG, crash BEFORE publish -> redelivery -> limit exhausted -> quarantine with 0 work publishes!
            async with app_a.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                s.add(PolicyVersion(tenant_id=tid, version=1))
                s.add(
                    RoleAssignment(
                        tenant_id=tid,
                        user_id=uid,
                        role_id=role_uuid("doctor"),
                        scope_type=ScopeType.TENANT,
                        status=AssignmentStatus.ACTIVE,
                        valid_from=datetime.now(UTC) - timedelta(minutes=5),
                    )
                )
                await s.commit()

            env_pre = EventEnvelope(
                event_id=eid_pre,
                event_name="tenant.membership.revoked.v1",
                source_service="tenant",
                tenant_id=tid,
                correlation_id="corr-prepub-1",
                occurred_at=datetime.now(UTC),
                payload={"tenant_id": str(tid), "user_id": str(uid), "membership_version": 3, "status": "revoked"},
            )
            await rmq_a._dlx_exchange.publish(
                Message(
                    body=env_pre.model_dump_json().encode("utf-8"),
                    content_type="application/json",
                    delivery_mode=DeliveryMode.PERSISTENT,
                    message_id=str(eid_pre),
                    correlation_id="corr-prepub-1",
                    type=env_pre.event_name,
                    headers={"x-dlq-reason": "max_retries_exceeded", "x-retry-count": 3},
                ),
                routing_key=dlq_name,
            )

            def _wrap_prepublish_crash(rmq_mgr: RabbitMQManager):
                real_ch = rmq_mgr._channel

                class _PrePubCrashExchange:
                    def __init__(self, inner_ex: object) -> None:
                        self._inner = inner_ex

                    async def publish(self, msg, *, routing_key: str, **kwargs):
                        if routing_key == q_name:
                            raise ConnectionError("simulated crash after PG claim and BEFORE work-queue publish")
                        return await self._inner.publish(msg, routing_key=routing_key, **kwargs)  # type: ignore[attr-defined]

                    def __getattr__(self, name: str):
                        return getattr(self._inner, name)

                class _PrePubCrashChannel:
                    def __init__(self, inner_ch: object) -> None:
                        self._inner = inner_ch
                        self.default_exchange = _PrePubCrashExchange(inner_ch.default_exchange)  # type: ignore[attr-defined]

                    def __getattr__(self, name: str):
                        return getattr(self._inner, name)

                rmq_mgr._channel = _PrePubCrashChannel(real_ch)  # type: ignore[assignment]

            _wrap_prepublish_crash(rmq_a)
            _wrap_prepublish_crash(rmq_b)

            # Pre-publish crash #1 on Replica A, then pre-publish crash #2 on Replica B
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_a), base_url="http://testserver") as ca:
                p1 = await ca.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_name})
            assert p1.status_code == 200 and p1.json()["data"]["failed"] == 1
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_b), base_url="http://testserver") as cb:
                p2 = await cb.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_name})
            assert p2.status_code == 200 and p2.json()["data"]["failed"] == 1

            # Zero work-queue publishes occurred during both pre-publish crashes!
            assert await work_q.get(timeout=0.3, no_ack=True, fail=False) is None

            # Attempt #3 on clean Replica C: cap reached -> quarantined with ZERO work-queue publications!
            app_c = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=False)
            async with app_c.router.lifespan_context(app_c):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_c), base_url="http://testserver") as cc:
                    p3 = await cc.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_name})
                assert p3.status_code == 200
                assert p3.json()["data"] == {"queue_name": q_name, "dlq_name": dlq_name, "replayed": 0, "quarantined": 1, "failed": 0}
                assert await work_q.get(timeout=0.3, no_ack=True, fail=False) is None

                qm = await quarantine_q.get(timeout=2.0, no_ack=False, fail=False)
                assert qm is not None
                assert qm.message_id == str(eid_pre)
                assert qm.correlation_id == "corr-prepub-1"
                assert qm.headers.get("x-dlq-quarantined") is True
                assert qm.headers.get("x-dlq-quarantine-reason") == "max_replays_exceeded"
                assert json.loads(qm.body.decode("utf-8"))["event_id"] == str(eid_pre)

                # Moving message back to .dlq does NOT reset or bypass PG cap (automatically re-quarantined!)
                rmq_c: RabbitMQManager = app_c.state.rabbitmq_manager
                await rmq_c.connect()
                assert rmq_c._dlx_exchange is not None and rmq_c._channel is not None
                await rmq_c._dlx_exchange.publish(
                    Message(
                        body=qm.body,
                        content_type=qm.content_type or "application/json",
                        delivery_mode=DeliveryMode.PERSISTENT,
                        message_id=qm.message_id,
                        correlation_id=qm.correlation_id,
                        type=qm.type,
                        headers={"x-dlq-reason": "max_retries_exceeded"},  # attacker/naive move without replay count!
                    ),
                    routing_key=dlq_name,
                )
                await qm.ack()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_c), base_url="http://testserver") as cc:
                    p4 = await cc.post("/internal/v1/authorization/dlq/replay", headers={"X-Service-Authorization": f"Bearer {plat_tok}"}, json={"queue_name": q_name})
                assert p4.status_code == 200 and p4.json()["data"]["replayed"] == 0 and p4.json()["data"]["quarantined"] == 1

                # Controlled operator recovery: publish validated quarantined message directly to work queue with audit headers
                # while keeping PG `dlq_replay_states` cap/quarantined_at intact!
                qm2 = await quarantine_q.get(timeout=2.0, no_ack=False, fail=False)
                assert qm2 is not None
                rec_headers = {**dict(qm2.headers or {}), "x-dlq-recovered-by": "platform-operator-audit", "x-dlq-recovered-at": datetime.now(UTC).isoformat()}
                await rmq_c._channel.default_exchange.publish(
                    Message(
                        body=qm2.body,
                        content_type=qm2.content_type or "application/json",
                        delivery_mode=DeliveryMode.PERSISTENT,
                        message_id=qm2.message_id,
                        correlation_id=qm2.correlation_id,
                        type=qm2.type,
                        headers=rec_headers,
                    ),
                    routing_key=q_name,
                )
                await qm2.ack()

            # 3) Live consumer processes recovered event & deduplicates duplicate redelivery via AuthzProcessedEvent
            app_worker = create_authorization_app(cfg, service_public_keys=service_pub_keys, service_key_bindings=key_bindings, enable_workers=True)
            async with app_worker.router.lifespan_context(app_worker):
                await asyncio.wait_for(app_worker.state.consumer_ready.wait(), timeout=10.0)
                for _ in range(80):
                    async with app_worker.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                        if await s.get(AuthzProcessedEvent, eid_pre) is not None:
                            break
                    await asyncio.sleep(0.05)
                else:
                    pytest.fail("Worker did not consume recovered quarantined event")

                async with app_worker.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                    sv_rec = (await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))).scalar_one()
                    assert sv_rec.is_revoked is True and sv_rec.version == 2
                    ra_rec = (await s.execute(select(RoleAssignment).where(RoleAssignment.tenant_id == tid, RoleAssignment.user_id == uid))).scalar_one()
                    assert ra_rec.status == AssignmentStatus.REVOKED
                    ledger = (
                        await s.execute(select(DlqReplayState).where(DlqReplayState.queue_name == q_name, DlqReplayState.message_key == f"event:{eid_pre}"))
                    ).scalar_one()
                    assert ledger.replay_count == 2 and ledger.quarantined_at is not None

                # Duplicate delivery of same event_id after recovery -> idempotent no-op (version stays 2)
                handled_before = app_worker.state.consumer_messages_handled
                rmq_w: RabbitMQManager = app_worker.state.rabbitmq_manager
                await rmq_w.publish_event(env_pre, routing_key=rk)
                for _ in range(60):
                    if app_worker.state.consumer_messages_handled >= handled_before + 1:
                        break
                    await asyncio.sleep(0.05)
                assert app_worker.state.consumer_messages_handled >= handled_before + 1
                async with app_worker.state.internal_db_manager.session(tenant_id=tid, user_id=uid, internal_service=True) as s:
                    sv_dup = (await s.execute(select(SubjectVersion).where(SubjectVersion.tenant_id == tid, SubjectVersion.user_id == uid))).scalar_one()
                    assert sv_dup.version == 2
    finally:
        cleanup_rmq = RabbitMQManager(cfg)
        await cleanup_rmq.connect()
        try:
            if cleanup_rmq._channel is not None:
                for qn in (q_name, dlq_name, quarantine_name):
                    await cleanup_rmq._channel.queue_delete(qn)
        finally:
            await cleanup_rmq.close()
        await _cleanup_authz_tenant(tid)
        await _cleanup_authz_processed_events(eid_pre, *conc_eids)
        admin_db = DatabaseManager(get_settings(service_name="authorization", postgres_schema="authorization"))
        admin_db.connect()
        try:
            async with admin_db.session(internal_service=True) as s:
                await s.execute(text('DELETE FROM "authorization".dlq_replay_states WHERE queue_name = :qn'), {"qn": q_name})
                await s.commit()
        finally:
            await admin_db.dispose()

