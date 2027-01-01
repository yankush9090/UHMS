"""Integration & security acceptance tests covering all 20 PRD-04 v1.2 scenarios."""

from __future__ import annotations

import asyncio
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from common.database import DatabaseManager
from common.entitlements import EntitlementClient, entitlement_version_key
from common.exceptions import ConflictException, ForbiddenException, ServiceUnavailableException
from common.outbox import OutboxStatus, relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import (
    JWKSKeyStore,
    TENANT_CONTEXT_HEADER,
    encode_eddsa_jwt,
    generate_aes256_key_b64,
    generate_ed25519_keypair,
    load_ed25519_private_key,
    load_ed25519_public_key,
    mint_service_token,
)
from config.config import get_settings
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app
from services.auth.config import AuthSettings
from services.auth.main import create_auth_app
from services.auth.models import MfaChallenge, Session as AuthSession
from services.authorization.config import AuthorizationSettings
from services.authorization.main import create_authorization_app
from services.authorization.seed import role_uuid
from services.platform.config import PlatformSettings
from services.platform.main import create_platform_app
from services.platform.models import HospitalDirectory, OnboardingWorkflow, PlatformOutboxEvent
from services.platform.schemas import OperatorStatusUpdateRequest
from services.platform.service import PlatformDlqReplayTracker
from services.tenant.config import TenantSettings
from services.tenant.main import create_tenant_app
from services.tenant.models import Branch, Hospital
from shared.events import EventEnvelope

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parents[2]


def _run_all_migrations() -> None:
    from services.platform.config import get_platform_settings

    os.environ.setdefault("PLATFORM_RUNTIME_DB_PASSWORD", "uhms_svc_platform_runtime_dev_password_change_me")
    os.environ.setdefault("PLATFORM_INTERNAL_DB_PASSWORD", "uhms_svc_platform_internal_dev_password_change_me")
    get_platform_settings.cache_clear()
    for svc in ("base", "auth", "tenant", "authorization", "platform"):
        ini = _ROOT / "backend" / "services" / svc / "alembic.ini"
        command.upgrade(Config(str(ini)), "head")


class _MultiServiceTransport(httpx.AsyncBaseTransport):
    """Route internal httpx requests by hostname cleanly to real FastAPI ASGI apps."""

    def __init__(self, apps: dict[str, Any]) -> None:
        self._apps = apps
        self._transports: dict[str, httpx.ASGITransport] = {}
        self.fault_hooks: dict[str, Any] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        hook_key = f"{request.method} {host}{request.url.path}"
        if hook_key in self.fault_hooks:
            resp = await self.fault_hooks[hook_key](request)
            if resp is not None:
                return resp
        transport = self._transports.get(host)
        if transport is None:
            app = self._apps.get(host)
            if app is not None:
                transport = httpx.ASGITransport(app=app)
                self._transports[host] = transport
        if transport is None:
            raise httpx.ConnectError(f"Unknown internal host: {host}", request=request)
        return await transport.handle_async_request(request)


async def test_platform_migrations_dual_roles_force_rls_and_immutable_triggers() -> None:
    """Acceptance #2, #4, #5, #12, #17 (DB layer): dual roles, FORCE RLS, and append-only triggers."""
    await asyncio.to_thread(_run_all_migrations)

    admin_db = DatabaseManager(get_settings(service_name="platform", postgres_schema="platform"))
    admin_db.connect()
    try:
        async with admin_db.session() as s:
            await s.execute(
                text('DELETE FROM "authorization".role_assignments WHERE role_id IN (:r1, :r2, :r3)'),
                {
                    "r1": role_uuid("platform_ops"),
                    "r2": role_uuid("platform_billing_admin"),
                    "r3": role_uuid("platform_support_readonly"),
                },
            )
            await s.commit()
    finally:
        await admin_db.dispose()

    # Verify clean downgrade -> upgrade cycle on `platform` & `authorization` `0006`
    plat_ini = Config(str(_ROOT / "backend" / "services" / "platform" / "alembic.ini"))
    await asyncio.to_thread(command.downgrade, plat_ini, "base")
    await asyncio.to_thread(command.upgrade, plat_ini, "head")

    authz_ini = Config(str(_ROOT / "backend" / "services" / "authorization" / "alembic.ini"))
    await asyncio.to_thread(command.downgrade, authz_ini, "0005_authz_dlq_replay_ledger")
    await asyncio.to_thread(command.upgrade, authz_ini, "head")

    admin_db = DatabaseManager(get_settings(service_name="platform", postgres_schema="platform"))
    admin_db.connect()

    rt_pw = os.environ.get("PLATFORM_RUNTIME_DB_PASSWORD", "uhms_svc_platform_runtime_dev_password_change_me")
    int_pw = os.environ.get("PLATFORM_INTERNAL_DB_PASSWORD", "uhms_svc_platform_internal_dev_password_change_me")
    base_cfg = PlatformSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=os.environ.get("POSTGRES_HOST", "postgres"),
        POSTGRES_PORT=int(os.environ.get("POSTGRES_PORT", "5432")),
        POSTGRES_DB=os.environ["POSTGRES_DB"],
        POSTGRES_USER=os.environ["POSTGRES_USER"],
        POSTGRES_PASSWORD=os.environ["POSTGRES_PASSWORD"],
        PLATFORM_RUNTIME_DB_PASSWORD=rt_pw,
        PLATFORM_INTERNAL_DB_PASSWORD=int_pw,
    )
    rt_db = DatabaseManager(
        base_cfg.model_copy(update={"POSTGRES_USER": "svc_platform_runtime", "POSTGRES_PASSWORD": rt_pw}),
        allow_internal_service=False,
    )
    int_db = DatabaseManager(
        base_cfg.model_copy(update={"POSTGRES_USER": "svc_platform_internal", "POSTGRES_PASSWORD": int_pw}),
        allow_internal_service=True,
    )
    rt_db.connect()
    int_db.connect()

    try:
        async with admin_db.session() as s:
            roles = {
                r[0]: tuple(r[1:])
                for r in (
                    await s.execute(
                        text(
                            "SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolcanlogin "
                            "FROM pg_roles WHERE rolname IN ('svc_platform_runtime', 'svc_platform_internal')"
                        )
                    )
                ).all()
            }
            assert roles["svc_platform_runtime"] == (False, False, False, False, True)
            assert roles["svc_platform_internal"] == (False, False, False, False, True)

            schema_owner = await s.scalar(
                text("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'platform'")
            )
            assert schema_owner not in {"svc_platform_runtime", "svc_platform_internal"}
            tables = (
                await s.execute(text("SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'platform'"))
            ).all()
            assert len(tables) == 19  # 18 non-Alembic tables + alembic_version
            assert all(owner not in {"svc_platform_runtime", "svc_platform_internal"} for _, owner in tables)

            rls_disabled = (
                await s.execute(
                    text(
                        "SELECT relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = 'platform' AND c.relkind = 'r' "
                        "AND c.relname <> 'alembic_version' "
                        "AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)"
                    )
                )
            ).all()
            assert rls_disabled == []

        # 1. Runtime pool rejects `internal_service=True` at Python boundary
        with pytest.raises(RuntimeError):
            async with rt_db.session(internal_service=True):
                pass

        # 2. Forged `app.internal_service='true'` + missing `app.current_user_id` -> default deny (`0` rows & ProgrammingError)
        u1 = uuid4()
        async with rt_db.session(tenant_id=None, user_id=None, internal_service=False) as s_anon:
            await s_anon.execute(text("SELECT set_config('app.internal_service', 'true', true)"))
            assert (await s_anon.execute(text("SELECT * FROM platform.subscription_plans"))).all() == []
            with pytest.raises(ProgrammingError):
                await s_anon.execute(text("SELECT * FROM platform.processed_events"))

        # 3. Non-null `app.current_tenant_id` blocked across Cat A and Cat B
        async with rt_db.session(tenant_id=uuid4(), user_id=u1, internal_service=False) as s_ten:
            assert (await s_ten.execute(text("SELECT * FROM platform.subscription_plans"))).all() == []
            assert (await s_ten.execute(text("SELECT * FROM platform.hospital_directory"))).all() == []

        # 4. Authenticated operator (`tenant_id=None`, `user_id=u1`) sees Cat A plans, but cannot read cross-schema
        async with rt_db.session(tenant_id=None, user_id=u1, internal_service=False) as s_op:
            plans = (await s_op.execute(text("SELECT code FROM platform.subscription_plans"))).scalars().all()
            assert "standard" in plans
            for cross_tbl in ("tenant.hospitals", "auth.users"):
                await s_op.execute(text("SAVEPOINT sp_cross_schema"))
                with pytest.raises(ProgrammingError):
                    await s_op.execute(text(f"SELECT * FROM {cross_tbl}"))
                await s_op.execute(text("ROLLBACK TO SAVEPOINT sp_cross_schema"))

        # 5. Append-only protection on immutable `platform_audit_logs` for BOTH runtime & internal roles
        audit_id = uuid4()
        async with int_db.session(internal_service=True) as si:
            await si.execute(
                text(
                    "INSERT INTO platform.platform_audit_logs "
                    "(id, actor_service, action, resource_type, outcome) "
                    "VALUES (:id, 'platform', 'test.audit', 'platform', 'success')"
                ),
                {"id": audit_id},
            )
            await si.commit()

        async with rt_db.session(tenant_id=None, user_id=u1, internal_service=False) as sr:
            with pytest.raises(ProgrammingError):
                await sr.execute(text("DELETE FROM platform.platform_audit_logs WHERE id = :id"), {"id": audit_id})
        async with int_db.session(internal_service=True) as si2:
            with pytest.raises(DBAPIError):
                await si2.execute(
                    text("UPDATE platform.platform_audit_logs SET outcome = 'tampered' WHERE id = :id"),
                    {"id": audit_id},
                )

        # Verify append-only triggers also protect `subscription_ledger_entries` & `platform_setting_history`
        async with int_db.session(internal_service=True) as si3:
            setting_id = uuid4()
            hist_id = uuid4()
            await si3.execute(
                text(
                    "INSERT INTO platform.platform_settings (id, key, category, value_type, value_json) "
                    "VALUES (:sid, :k, 'general', 'string', '\"ok\"'::jsonb)"
                ),
                {"sid": setting_id, "k": f"imm.test.{uuid4().hex[:6]}"},
            )
            await si3.execute(
                text(
                    "INSERT INTO platform.platform_setting_history (id, setting_id, setting_key, version, new_value) "
                    "VALUES (:hid, :sid, 'imm.test', 1, '\"ok\"'::jsonb)"
                ),
                {"hid": hist_id, "sid": setting_id},
            )
            await si3.commit()
        async with int_db.session(internal_service=True) as si4:
            with pytest.raises(DBAPIError):
                await si4.execute(
                    text("UPDATE platform.platform_setting_history SET reason = 'tampered' WHERE id = :id"),
                    {"id": hist_id},
                )
    finally:
        await rt_db.dispose()
        await int_db.dispose()
        await admin_db.dispose()


async def test_platform_full_e2e_mfa_step_up_onboarding_ledger_entitlements_and_workers() -> None:
    """Comprehensive live integration test of all 20 PRD-04 acceptance criteria across 5 services."""
    await asyncio.to_thread(_run_all_migrations)

    # Generate isolated service keys for Auth, Tenant, Authorization, Platform, and Gateway
    auth_jwt_priv, auth_jwt_pub = generate_ed25519_keypair()
    ten_jwt_priv, ten_jwt_pub = generate_ed25519_keypair()
    gw_svc_priv, gw_svc_pub = generate_ed25519_keypair()
    authz_svc_priv, authz_svc_pub = generate_ed25519_keypair()
    ten_svc_priv, ten_svc_pub = generate_ed25519_keypair()
    plat_svc_priv, plat_svc_pub = generate_ed25519_keypair()
    pharm_svc_priv, pharm_svc_pub = generate_ed25519_keypair()

    svc_pub_map = {
        "svc-gateway-v1": gw_svc_pub,
        "svc-authorization-v1": authz_svc_pub,
        "svc-tenant-v1": ten_svc_pub,
        "svc-platform-v1": plat_svc_pub,
        "svc-pharmacy-v1": pharm_svc_pub,
    }
    svc_pub_objs = {k: load_ed25519_public_key(v) for k, v in svc_pub_map.items()}
    svc_pub_json = json.dumps(svc_pub_map)

    pg_host = os.environ.get("POSTGRES_HOST", "postgres")
    pg_port = int(os.environ.get("POSTGRES_PORT", "5432"))
    pg_db = os.environ["POSTGRES_DB"]
    pg_user = os.environ["POSTGRES_USER"]
    pg_pw = os.environ["POSTGRES_PASSWORD"]
    redis_host = os.environ.get("REDIS_HOST", "redis")
    rmq_host = os.environ.get("RABBITMQ_HOST", "rabbitmq")
    rmq_user = os.environ.get("RABBITMQ_USER", "uhms")
    rmq_pw = os.environ.get("RABBITMQ_PASSWORD", "uhms_dev_password")

    mfa_enc_key = generate_aes256_key_b64()
    outbox_enc_key = generate_aes256_key_b64()

    auth_cfg = AuthSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=pg_host,
        POSTGRES_PORT=pg_port,
        POSTGRES_DB=pg_db,
        POSTGRES_USER=os.environ.get("AUTH_DB_USER", "svc_auth"),
        POSTGRES_PASSWORD=os.environ["AUTH_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=redis_host,
        RABBITMQ_ENABLED=False,
        AUTH_JWT_PRIVATE_KEY_PEM=auth_jwt_priv,
        AUTH_OUTBOX_ENCRYPTION_KEY=outbox_enc_key,
        AUTH_MFA_ENCRYPTION_KEY=mfa_enc_key,
        AUTH_MFA_FRESHNESS_SECONDS=900,
        # Test-only headroom: every login here comes from one in-process client IP (production default is 10/60s).
        AUTH_LOGIN_RATE_LIMIT_MAX=500,
        SERVICE_PUBLIC_KEYS_JSON=svc_pub_json,
    )
    tenant_cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=pg_host,
        POSTGRES_PORT=pg_port,
        POSTGRES_DB=pg_db,
        POSTGRES_USER=os.environ.get("TENANT_RUNTIME_DB_USER", "svc_tenant_runtime"),
        POSTGRES_PASSWORD=os.environ["TENANT_RUNTIME_DB_PASSWORD"],
        TENANT_RUNTIME_DB_PASSWORD=os.environ["TENANT_RUNTIME_DB_PASSWORD"],
        TENANT_INTERNAL_DB_PASSWORD=os.environ["TENANT_INTERNAL_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=redis_host,
        RABBITMQ_ENABLED=False,
        TENANT_JWT_PRIVATE_KEY_PEM=ten_jwt_priv,
        SERVICE_PRIVATE_KEY_PEM=ten_svc_priv,
        SERVICE_PUBLIC_KEYS_JSON=svc_pub_json,
        AUTHORIZATION_SERVICE_URL="http://authorization-service:8000",
        AUTHZ_ENFORCEMENT_MODE="bootstrap_only",
    )
    authz_cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=pg_host,
        POSTGRES_PORT=pg_port,
        POSTGRES_DB=pg_db,
        POSTGRES_USER=os.environ.get("AUTHZ_RUNTIME_DB_USER", "svc_authz_runtime"),
        POSTGRES_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_RUNTIME_DB_PASSWORD=os.environ["AUTHZ_RUNTIME_DB_PASSWORD"],
        AUTHZ_INTERNAL_DB_PASSWORD=os.environ["AUTHZ_INTERNAL_DB_PASSWORD"],
        AUTHZ_PLATFORM_DB_PASSWORD=os.environ["AUTHZ_PLATFORM_DB_PASSWORD"],
        REDIS_ENABLED=True,
        REDIS_HOST=redis_host,
        RABBITMQ_ENABLED=False,
        SERVICE_PRIVATE_KEY_PEM=authz_svc_priv,
        SERVICE_PUBLIC_KEYS_JSON=svc_pub_json,
        TENANT_SERVICE_URL="http://tenant-service:8000",
    )
    plat_cfg = PlatformSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=pg_host,
        POSTGRES_PORT=pg_port,
        POSTGRES_DB=pg_db,
        POSTGRES_USER=os.environ.get("PLATFORM_RUNTIME_DB_USER", "svc_platform_runtime"),
        POSTGRES_PASSWORD=os.environ.get("PLATFORM_RUNTIME_DB_PASSWORD", "uhms_svc_platform_runtime_dev_password_change_me"),
        PLATFORM_RUNTIME_DB_PASSWORD=os.environ.get("PLATFORM_RUNTIME_DB_PASSWORD", "uhms_svc_platform_runtime_dev_password_change_me"),
        PLATFORM_INTERNAL_DB_PASSWORD=os.environ.get("PLATFORM_INTERNAL_DB_PASSWORD", "uhms_svc_platform_internal_dev_password_change_me"),
        REDIS_ENABLED=True,
        REDIS_HOST=redis_host,
        RABBITMQ_ENABLED=True,
        RABBITMQ_HOST=rmq_host,
        RABBITMQ_USER=rmq_user,
        RABBITMQ_PASSWORD=rmq_pw,
        SERVICE_PRIVATE_KEY_PEM=plat_svc_priv,
        SERVICE_PUBLIC_KEYS_JSON=svc_pub_json,
        AUTH_SERVICE_URL="http://auth-service:8000",
        TENANT_SERVICE_URL="http://tenant-service:8000",
        AUTHORIZATION_SERVICE_URL="http://authorization-service:8000",
        AUTH_MFA_FRESHNESS_SECONDS=900,
    )

    transport_apps: dict[str, Any] = {}
    multi_transport = _MultiServiceTransport(transport_apps)
    shared_http = httpx.AsyncClient(transport=multi_transport, timeout=10.0)

    auth_app = create_auth_app(auth_cfg, service_public_keys=svc_pub_objs, enable_outbox_worker=False)
    tenant_app = create_tenant_app(tenant_cfg, service_public_keys=svc_pub_objs, enable_workers=False)
    if getattr(tenant_app.state, "authorization_client", None) is not None:
        tenant_app.state.authorization_client._http_client = shared_http
    authz_app = create_authorization_app(authz_cfg, service_public_keys=svc_pub_objs, enable_workers=False)
    plat_app = create_platform_app(plat_cfg, service_public_keys=svc_pub_objs, http_client=shared_http, enable_workers=True)

    transport_apps["auth-service"] = auth_app
    transport_apps["tenant-service"] = tenant_app
    transport_apps["authorization-service"] = authz_app
    transport_apps["platform-service"] = plat_app

    gw_cfg = GatewaySettings(
        _env_file=None,
        APP_ENV="testing",
        REDIS_ENABLED=True,
        REDIS_HOST=redis_host,
        RABBITMQ_ENABLED=False,
        GATEWAY_SERVICE_PRIVATE_KEY_PEM=gw_svc_priv,
        GATEWAY_RATE_LIMIT_MAX=5000,
        GATEWAY_PLATFORM_RATE_LIMIT_MAX=500,
        AUTH_SERVICE_URL="http://auth-service:8000",
        TENANT_SERVICE_URL="http://tenant-service:8000",
        AUTHORIZATION_SERVICE_URL="http://authorization-service:8000",
        PLATFORM_SERVICE_URL="http://platform-service:8000",
    )
    gw_app = create_gateway_app(
        gw_cfg,
        http_client=shared_http,
        jwks_store=JWKSKeyStore(static_keys={"auth-ed25519-v1": load_ed25519_public_key(auth_jwt_pub)}),
        tenant_jwks_store=JWKSKeyStore(static_keys={"tenant-ed25519-v1": load_ed25519_public_key(ten_jwt_pub)}),
    )

    admin_db = DatabaseManager(get_settings(service_name="platform", postgres_schema="platform"))
    admin_db.connect()

    async with auth_app.router.lifespan_context(auth_app), \
               tenant_app.router.lifespan_context(tenant_app), \
               authz_app.router.lifespan_context(authz_app), \
               plat_app.router.lifespan_context(plat_app), \
               gw_app.router.lifespan_context(gw_app):
        # Verify real worker tasks started (enable_workers=True)
        assert getattr(plat_app.state, "outbox_task", None) is not None
        assert getattr(plat_app.state, "consumer_task", None) is not None

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_app), base_url="http://gateway") as gw, \
                   httpx.AsyncClient(transport=httpx.ASGITransport(app=plat_app), base_url="http://platform-service") as direct_plat:

            # Clean seed super_admin & normal non-platform user via real internal Auth + Authorization + Platform
            sa_email = f"sa-{uuid4().hex[:8]}@uhms.example.com"
            norm_email = f"user-{uuid4().hex[:8]}@uhms.example.com"
            sa_pw = "SuperAdmin!#2026Auth"

            # Provision initial super admin in Auth via internal Gateway/Platform token helper
            _plat_priv = load_ed25519_private_key(plat_svc_priv)

            def _plat_svc_tok(target: str) -> str:
                return mint_service_token(
                    caller_service="platform",
                    target_service=target,
                    private_key=_plat_priv,
                    kid="svc-platform-v1",
                )

            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=auth_app), base_url="http://auth-service") as auth_int:
                r_sa = await auth_int.post(
                    "/internal/v1/auth/users",
                    headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('auth')}"},
                    json={"email": sa_email, "password": sa_pw},
                )
                assert r_sa.status_code == 201
                sa_uid = UUID(r_sa.json()["data"]["id"])

                r_nu = await auth_int.post(
                    "/internal/v1/auth/users",
                    headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('auth')}"},
                    json={"email": norm_email, "password": sa_pw},
                )
                assert r_nu.status_code == 201
                norm_uid = UUID(r_nu.json()["data"]["id"])

            # Insert initial super admin row + grant `platform_super_admin` role in Authorization
            async with admin_db.session() as s:
                await s.execute(text("DROP TRIGGER IF EXISTS trg_test_block_audit ON platform.platform_audit_logs"))
                await s.execute(text("DROP FUNCTION IF EXISTS platform.test_block_audit_insert()"))
                await s.execute(
                    text("DELETE FROM platform.platform_operators WHERE operator_category = 'super_admin' AND status = 'active'")
                )
                await s.execute(
                    text(
                        'DELETE FROM "authorization".role_assignments '
                        "WHERE role_id = :prole AND tenant_id IS NULL AND status = 'active'"
                    ),
                    {"prole": role_uuid("platform_super_admin")},
                )
                await s.execute(
                    text(
                        "INSERT INTO platform.platform_operators (id, auth_user_id, work_email_snapshot, display_name, operator_category, status, mfa_required) "
                        "VALUES (:opid, :uid, :em, 'Root SA', 'super_admin', 'active', true)"
                    ),
                    {"opid": uuid4(), "uid": sa_uid, "em": sa_email},
                )
                await s.commit()

            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=authz_app), base_url="http://authorization-service") as az_int:
                r_role = await az_int.post(
                    "/internal/v1/authorization/platform/assignments",
                    headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                    json={"user_id": str(sa_uid), "role_code": "platform_super_admin", "reason": "Bootstrap Root SA"},
                )
                assert r_role.status_code == 200

            # Test isolation: earlier modules leave `rl:login:ip:*` counters in the shared Redis (fixed 60 s window).
            # On a fast runner they are still live here and would turn the first login into a 429. Delete only
            # those keys (never FLUSHDB) so this test does not depend on wall-clock time or module order.
            _rl_client = auth_app.state.redis_manager.get_client()
            assert _rl_client is not None
            _stale = [k async for k in _rl_client.scan_iter(match="rl:login:ip:*", count=500)]
            if _stale:
                await _rl_client.delete(*_stale)

            # 1. Acceptance #1 & #19: Password login -> MFA enrollment -> Challenge -> Verify -> Replay Denied
            r_login = await gw.post("/api/v1/auth/login", json={"identifier": sa_email, "password": sa_pw})
            assert r_login.status_code == 200
            sa_pwd_tok = r_login.json()["data"]["access_token"]
            sa_refresh_tok = r_login.json()["data"]["refresh_token"]
            sa_sid = UUID(r_login.json()["data"]["session_id"])

            # pwd-only rejected at Gateway (`403 MFA_REQUIRED`) even with spoofed X-AMR
            r_nomfa = await gw.get(
                "/api/v1/platform/hospitals",
                headers={"Authorization": f"Bearer {sa_pwd_tok}", "X-AMR": "mfa"},
            )
            assert r_nomfa.status_code == 403
            assert r_nomfa.json()["error"]["code"] == "MFA_REQUIRED"

            # Enroll TOTP via Gateway -> Auth
            r_enr = await gw.post(
                "/api/v1/auth/mfa/enroll",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"label": "Primary TOTP"},
            )
            assert r_enr.status_code == 201
            factor_id = r_enr.json()["data"]["factor_id"]
            otp_uri = r_enr.json()["data"]["otpauth_uri"]
            from base64 import b32decode
            from urllib.parse import parse_qs

            b32_sec = parse_qs(urlparse(otp_uri).query)["secret"][0]
            pad = "=" * (-len(b32_sec) % 8)
            raw_totp_secret = b32decode(b32_sec + pad)

            totp = TOTP(raw_totp_secret, 6, SHA1(), 30)
            now_s = int(time.time())
            if now_s % 30 >= 25:
                await asyncio.sleep((30 - (now_s % 30)) + 1)
                now_s = int(time.time())
            t0 = now_s - 30
            code_confirm = totp.generate(t0).decode("ascii")
            r_conf = await gw.post(
                "/api/v1/auth/mfa/enroll/confirm",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"factor_id": factor_id, "code": code_confirm},
            )
            assert r_conf.status_code == 200
            recovery_codes = r_conf.json()["data"]["recovery_codes"]
            assert len(recovery_codes) == 8

            # Step-up challenge & verify at T1 > T0
            r_ch1 = await gw.post(
                "/api/v1/auth/mfa/challenge",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"purpose": "step_up"},
            )
            assert r_ch1.status_code == 201
            ch1_id = r_ch1.json()["data"]["challenge_id"]

            t1 = int(time.time())
            code_v1 = totp.generate(t1).decode("ascii")
            r_ver1 = await gw.post(
                "/api/v1/auth/mfa/verify",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"challenge_id": ch1_id, "code": code_v1},
            )
            assert r_ver1.status_code == 200
            sa_mfa_tok = r_ver1.json()["data"]["access_token"]
            mfa_ts1 = r_ver1.json()["data"]["mfa_verified_at"]
            assert r_ver1.json()["data"]["amr"] == ["pwd", "mfa"]

            # Acceptance #19: Reused consumed challenge rejected (`401`) AND same-step TOTP replay rejected (`401`)
            r_replay_ch = await gw.post(
                "/api/v1/auth/mfa/verify",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"challenge_id": ch1_id, "code": code_v1},
            )
            assert r_replay_ch.status_code == 401

            r_ch2 = await gw.post(
                "/api/v1/auth/mfa/challenge",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"purpose": "step_up"},
            )
            ch2_id = r_ch2.json()["data"]["challenge_id"]
            r_same_step = await gw.post(
                "/api/v1/auth/mfa/verify",
                headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                json={"challenge_id": ch2_id, "code": code_v1},
            )
            assert r_same_step.status_code == 401

            # Acceptance #19: Single-use recovery code succeeds once, replay rejected (`401`)
            r_ch_rec1 = await gw.post(
                "/api/v1/auth/mfa/challenge",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"purpose": "step_up"},
            )
            assert r_ch_rec1.status_code == 201
            r_rec_ok = await gw.post(
                "/api/v1/auth/mfa/verify",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"challenge_id": r_ch_rec1.json()["data"]["challenge_id"], "recovery_code": recovery_codes[0]},
            )
            assert r_rec_ok.status_code == 200
            mfa_ts1 = r_rec_ok.json()["data"]["mfa_verified_at"]
            r_ch_rec2 = await gw.post(
                "/api/v1/auth/mfa/challenge",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"purpose": "step_up"},
            )
            assert r_ch_rec2.status_code == 201
            r_rec_replay = await gw.post(
                "/api/v1/auth/mfa/verify",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"challenge_id": r_ch_rec2.json()["data"]["challenge_id"], "recovery_code": recovery_codes[0]},
            )
            assert r_rec_replay.status_code == 401

            # Acceptance #3: Direct call to platform public & internal endpoints without valid assertion fails closed
            r_direct = await direct_plat.get("/api/v1/platform/operators")
            assert r_direct.status_code == 401
            r_direct_int = await direct_plat.get("/internal/v1/platform/settings/nonexistent")
            assert r_direct_int.status_code == 401
            r_wrong_aud = await direct_plat.get(
                "/internal/v1/platform/settings/nonexistent",
                headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('auth')}"},
            )
            assert r_wrong_aud.status_code == 401
            gw_to_plat_tok = mint_service_token(
                caller_service="gateway",
                target_service="platform",
                private_key=load_ed25519_private_key(gw_svc_priv),
                kid="svc-gateway-v1",
            )
            r_untrusted_caller = await direct_plat.post(
                "/internal/v1/platform/dlq/replay",
                headers={"X-Service-Authorization": f"Bearer {gw_to_plat_tok}"},
                json={"queue_name": "platform.domain_events"},
            )
            assert r_untrusted_caller.status_code == 403

            # Acceptance #5 & #6: Normal user with recovery code/MFA cannot pass Authorization PDP (`403 PERMISSION_DENIED`)
            r_nl = await gw.post("/api/v1/auth/login", json={"identifier": norm_email, "password": sa_pw})
            n_tok = r_nl.json()["data"]["access_token"]
            n_sid = UUID(r_nl.json()["data"]["session_id"])
            n_mfa_jwt = encode_eddsa_jwt(
                {
                    "iss": "uhms-auth",
                    "aud": "uhms-api",
                    "sub": str(norm_uid),
                    "sid": str(n_sid),
                    "jti": str(uuid4()),
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 300,
                    "token_type": "access",
                    "amr": ["pwd", "mfa"],
                    "mfa_verified_at": int(time.time()),
                    "ver": 1,
                },
                private_key=load_ed25519_private_key(auth_jwt_priv),
                kid="auth-ed25519-v1",
            )
            r_pdp_deny = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {n_mfa_jwt}", "Idempotency-Key": "deny-1"},
                json={},
            )
            assert r_pdp_deny.status_code == 403

            # Super admin denied clinical/tenant route without hospital context (`403 TENANT_CONTEXT_REQUIRED`)
            r_clin = await gw.get("/api/v1/tenant/current", headers={"Authorization": f"Bearer {sa_mfa_tok}"})
            assert r_clin.status_code == 403
            assert r_clin.json()["error"]["code"] == "TENANT_CONTEXT_REQUIRED"

            # 2. Acceptance #9: Global settings secret rejection & optimistic concurrency
            r_sec = await gw.put(
                "/api/v1/platform/settings/auth.jwt_private_key",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={
                    "category": "security",
                    "value_type": "string",
                    "value_json": "-----BEGIN PRIVATE KEY-----abc",
                    "reason": "Negative secret test",
                },
            )
            assert r_sec.status_code == 422
            assert r_sec.json()["error"]["code"] == "SECRET_STORAGE_FORBIDDEN"

            setting_key = f"onboarding.trial_days_{uuid4().hex[:6]}"
            r_set1 = await gw.put(
                f"/api/v1/platform/settings/{setting_key}",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"category": "onboarding", "value_type": "integer", "value_json": 21, "reason": "Initial set"},
            )
            assert r_set1.status_code == 200, r_set1.text
            r_set_stale = await gw.put(
                f"/api/v1/platform/settings/{setting_key}",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"category": "onboarding", "value_type": "integer", "value_json": 30, "expected_version": 0, "reason": "Stale"},
            )
            assert r_set_stale.status_code == 409

            # Acceptance #17: Audit log persistence failure MUST fail closed (503) and roll back domain mutation
            async with admin_db.session() as s:
                await s.execute(
                    text(
                        "CREATE OR REPLACE FUNCTION platform.test_block_audit_insert() RETURNS trigger AS $$ "
                        "BEGIN RAISE EXCEPTION 'simulated_audit_failure'; END; $$ LANGUAGE plpgsql"
                    )
                )
                await s.execute(text("DROP TRIGGER IF EXISTS trg_test_block_audit ON platform.platform_audit_logs"))
                await s.execute(
                    text(
                        "CREATE TRIGGER trg_test_block_audit BEFORE INSERT ON platform.platform_audit_logs "
                        "FOR EACH ROW EXECUTE FUNCTION platform.test_block_audit_insert()"
                    )
                )
                await s.commit()
            try:
                r_audit_fail = await gw.put(
                    f"/api/v1/platform/settings/{setting_key}",
                    headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                    json={"category": "onboarding", "value_type": "integer", "value_json": 99, "expected_version": 1, "reason": "Audit fail rollback check"},
                )
                assert r_audit_fail.status_code == 503
                assert r_audit_fail.json()["error"]["code"] == "AUDIT_PERSISTENCE_FAILED"
            finally:
                async with admin_db.session() as s:
                    await s.execute(text("DROP TRIGGER IF EXISTS trg_test_block_audit ON platform.platform_audit_logs"))
                    await s.execute(text("DROP FUNCTION IF EXISTS platform.test_block_audit_insert()"))
                    await s.commit()

            r_set_after = await gw.get("/api/v1/platform/settings", headers={"Authorization": f"Bearer {sa_mfa_tok}"})
            assert r_set_after.status_code == 200, r_set_after.text
            trial_setting = [x for x in r_set_after.json()["data"] if x["key"] == setting_key][0]
            assert trial_setting["value_json"] == 21
            assert trial_setting["version"] == 1

            # 3. Acceptance #10 & #11: Step-0 Onboarding Idempotency, Crash-Resume & Abort
            h_code = f"H{uuid4().hex[:5].upper()}"
            owner_email = f"owner-{uuid4().hex[:6]}@hosp.example.com"
            onboard_body = {
                "code": h_code,
                "name": "Metro Care Hospital",
                "legal_name": "Metro Care Healthcare Pvt Ltd",
                "plan_code": "standard",
                "billing_cycle": "monthly",
                "owner_email": owner_email,
                "owner_password": "HospOwner!#2026Strong",
            }
            idem_k = f"onb-{uuid4().hex[:8]}"
            r_onb1 = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": idem_k},
                json=onboard_body,
            )
            assert r_onb1.status_code == 201, r_onb1.text
            wf1 = r_onb1.json()["data"]
            assert wf1["status"] == "completed"
            tid = UUID(wf1["tenant_id"])

            # Verify zero plaintext password in persisted workflow snapshot
            async with admin_db.session() as s:
                wf_row = await s.get(OnboardingWorkflow, UUID(wf1["id"]))
                assert wf_row is not None
                assert "HospOwner!#2026Strong" not in json.dumps(wf_row.request_payload_summary)
                assert "HospOwner!#2026Strong" not in json.dumps(wf_row.response_snapshot)

            # Replay exact request -> identical IDs, 0 duplicates; altered code -> 409
            r_onb_replay = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": idem_k},
                json=onboard_body,
            )
            assert r_onb_replay.status_code == 201
            assert r_onb_replay.json()["data"]["tenant_id"] == str(tid)

            r_onb_conflict = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": idem_k},
                json={**onboard_body, "code": f"ALT{uuid4().hex[:4].upper()}"},
            )
            assert r_onb_conflict.status_code == 409

            # Simulated Step-2 failure then /resume recovery
            async def _fail_tenant_once(req: httpx.Request) -> httpx.Response:
                multi_transport.fault_hooks.pop("POST tenant-service/internal/v1/tenant/hospitals", None)
                return httpx.Response(503, json={"success": False, "error": {"code": "TEMP_DOWN", "message": "Tenant restarting"}})

            multi_transport.fault_hooks["POST tenant-service/internal/v1/tenant/hospitals"] = _fail_tenant_once
            idem_crash = f"onb-crash-{uuid4().hex[:8]}"
            h2_code = f"R{uuid4().hex[:5].upper()}"
            r_crash = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": idem_crash},
                json={
                    **onboard_body,
                    "code": h2_code,
                    "name": "Recovery Hospital",
                    "legal_name": "Recovery Ltd",
                    "owner_email": f"rec-{uuid4().hex[:6]}@hosp.example.com",
                },
            )
            assert r_crash.status_code == 503
            async with admin_db.session() as s:
                wf_failed = await s.scalar(select(OnboardingWorkflow).where(OnboardingWorkflow.idempotency_key == idem_crash))
                assert wf_failed is not None and wf_failed.status == "failed_retryable"
                assert wf_failed.auth_user_id is not None and wf_failed.tenant_id is None
                failed_wf_id = wf_failed.id

            r_resumed = await gw.post(
                f"/api/v1/platform/onboarding-workflows/{failed_wf_id}/resume",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
            )
            assert r_resumed.status_code == 200, r_resumed.text
            assert r_resumed.json()["data"]["status"] == "completed"
            tid2 = UUID(r_resumed.json()["data"]["tenant_id"])

            # Acceptance #11: Step-3 failure followed by /abort compensates by archiving tenant hospital
            async def _fail_authz_bootstrap_once(req: httpx.Request) -> httpx.Response:
                multi_transport.fault_hooks.pop("POST authorization-service/internal/v1/authorization/bootstrap-owner", None)
                return httpx.Response(503, json={"success": False, "error": {"code": "TEMP_DOWN", "message": "Authz restarting"}})

            multi_transport.fault_hooks["POST authorization-service/internal/v1/authorization/bootstrap-owner"] = _fail_authz_bootstrap_once
            idem_abort = f"onb-abort-{uuid4().hex[:8]}"
            r_abort_fail = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": idem_abort},
                json={
                    **onboard_body,
                    "code": f"AB{uuid4().hex[:4].upper()}",
                    "name": "Abort Care Hospital",
                    "legal_name": "Abort Care Pvt Ltd",
                    "owner_email": f"abort-{uuid4().hex[:6]}@hosp.example.com",
                },
            )
            assert r_abort_fail.status_code == 503
            async with admin_db.session() as s:
                wf_abort = await s.scalar(select(OnboardingWorkflow).where(OnboardingWorkflow.idempotency_key == idem_abort))
                assert wf_abort is not None and wf_abort.status == "failed_retryable"
                assert wf_abort.tenant_id is not None
                abort_wf_id = wf_abort.id
                abort_tid = wf_abort.tenant_id

            r_aborted = await gw.post(
                f"/api/v1/platform/onboarding-workflows/{abort_wf_id}/abort",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"reason": "Operator cancelled failed onboarding"},
            )
            assert r_aborted.status_code == 200, r_aborted.text
            assert r_aborted.json()["data"]["status"] == "aborted_compensated"
            # Replaying POST /onboard for an aborted workflow Idempotency-Key must reject with 409 WORKFLOW_ABORTED
            r_onb_aborted_replay = await gw.post(
                "/api/v1/platform/hospitals/onboard",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": idem_abort},
                json={
                    **onboard_body,
                    "code": wf_abort.hospital_code,
                    "name": "Abort Care Hospital",
                    "legal_name": "Abort Care Pvt Ltd",
                    "owner_email": wf_abort.request_payload_summary["owner_email"],
                },
            )
            assert r_onb_aborted_replay.status_code == 409
            assert r_onb_aborted_replay.json()["error"]["code"] == "WORKFLOW_ABORTED"
            async with admin_db.session() as s:
                h_aborted = await s.get(Hospital, abort_tid)
                assert h_aborted is not None and h_aborted.status == "archived"

            # 4. Acceptance #7 & #8: Operator creation, self-lockout, last-super-admin, cross-service revocation
            r_op_list = await gw.get("/api/v1/platform/operators", headers={"Authorization": f"Bearer {sa_mfa_tok}"})
            sa_op_id = r_op_list.json()["data"][0]["id"]

            r_self = await gw.patch(
                f"/api/v1/platform/operators/{sa_op_id}/status",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"status": "suspended", "reason": "Self suspend attempt"},
            )
            assert r_self.status_code == 403
            assert r_self.json()["error"]["code"] == "SELF_MODIFICATION_FORBIDDEN"

            ops_email = f"ops-{uuid4().hex[:6]}@uhms.example.com"
            r_op_new = await gw.post(
                "/api/v1/platform/operators",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"op-{uuid4().hex[:6]}"},
                json={"email": ops_email, "display_name": "Ops Two", "operator_category": "platform_ops", "password": sa_pw},
            )
            assert r_op_new.status_code == 201
            ops_op_id = r_op_new.json()["data"]["id"]

            # Suspending `ops_op_id` revokes Authz role & Auth sessions
            r_ops_login = await gw.post("/api/v1/auth/login", json={"identifier": ops_email, "password": sa_pw})
            ops_tok = r_ops_login.json()["data"]["access_token"]
            r_susp = await gw.patch(
                f"/api/v1/platform/operators/{ops_op_id}/status",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"status": "suspended", "reason": "Leaving team"},
            )
            assert r_susp.status_code == 200, r_susp.text
            r_ops_me = await gw.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ops_tok}"})
            assert r_ops_me.status_code == 401

            # Acceptance #7: Last active super_admin cannot be suspended or revoked in Authorization
            from shared.context import ActorContext

            other_admin_actor = ActorContext(user_id=uuid4(), session_id=uuid4(), service_name="platform")
            async with plat_app.state.internal_db_manager.session(internal_service=True) as s_lsa:
                with pytest.raises(ConflictException) as exc_lsa:
                    await plat_app.state.platform_service.update_operator_status(
                        s_lsa,
                        actor=other_admin_actor,
                        operator_id=UUID(sa_op_id),
                        payload=OperatorStatusUpdateRequest(status="suspended", reason="Try remove last SA"),
                    )
                assert exc_lsa.value.error_code == "LAST_SUPER_ADMIN_PROTECTED"
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=authz_app), base_url="http://authorization-service") as az_int:
                r_lsa_az = await az_int.request(
                    "DELETE",
                    f"/internal/v1/authorization/platform/assignments/{sa_uid}",
                    headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                    json={"reason": "Last SA check", "actor_user_id": str(uuid4())},
                )
                assert r_lsa_az.status_code == 409

            # Concurrent last-super-admin race test: add SA2, then concurrently attempt to suspend SA1 & SA2
            sa2_email = f"sa2-{uuid4().hex[:6]}@uhms.example.com"
            r_sa2 = await gw.post(
                "/api/v1/platform/operators",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"op-sa2-{uuid4().hex[:6]}"},
                json={"email": sa2_email, "display_name": "Super Admin Two", "operator_category": "super_admin", "password": sa_pw},
            )
            assert r_sa2.status_code == 201, r_sa2.text
            sa2_op_id = UUID(r_sa2.json()["data"]["id"])
            sa2_uid = UUID(r_sa2.json()["data"]["auth_user_id"])

            async def _try_suspend(op_id: UUID) -> str:
                try:
                    async with plat_app.state.internal_db_manager.session(internal_service=True) as sr:
                        await plat_app.state.platform_service.update_operator_status(
                            sr,
                            actor=other_admin_actor,
                            operator_id=op_id,
                            payload=OperatorStatusUpdateRequest(status="suspended", reason="Concurrent race check"),
                        )
                        await sr.commit()
                    return "ok"
                except ConflictException as exc:
                    return exc.error_code

            race_res = await asyncio.gather(_try_suspend(UUID(sa_op_id)), _try_suspend(sa2_op_id))
            assert sorted(race_res) == ["LAST_SUPER_ADMIN_PROTECTED", "ok"], race_res
            # Reactivate SA1 cleanly if SA1 was the one suspended in the race, verifying old session was revoked
            if race_res[0] == "ok":
                assert (await gw.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {sa_mfa_tok}"})).status_code == 401
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=auth_app), base_url="http://auth-service") as auth_int:
                    r_react_auth = await auth_int.patch(
                        f"/internal/v1/auth/users/{sa_uid}/status",
                        headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('auth')}"},
                        json={"status": "active", "reason": "Restore SA1 Auth after race"},
                    )
                    assert r_react_auth.status_code == 200
                async with plat_app.state.internal_db_manager.session(internal_service=True) as sr:
                    await plat_app.state.platform_service.update_operator_status(
                        sr,
                        actor=other_admin_actor,
                        operator_id=UUID(sa_op_id),
                        payload=OperatorStatusUpdateRequest(status="active", reason="Restore SA1"),
                    )
                    await sr.commit()
                r_relogin = await gw.post("/api/v1/auth/login", json={"identifier": sa_email, "password": sa_pw})
                assert r_relogin.status_code == 200
                sa_pwd_tok = r_relogin.json()["data"]["access_token"]
                sa_refresh_tok = r_relogin.json()["data"]["refresh_token"]
                sa_sid = UUID(r_relogin.json()["data"]["session_id"])
                r_rech = await gw.post(
                    "/api/v1/auth/mfa/challenge",
                    headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                    json={"purpose": "step_up"},
                )
                assert r_rech.status_code == 201
                r_rever = await gw.post(
                    "/api/v1/auth/mfa/verify",
                    headers={"Authorization": f"Bearer {sa_pwd_tok}"},
                    json={"challenge_id": r_rech.json()["data"]["challenge_id"], "recovery_code": recovery_codes[1]},
                )
                assert r_rever.status_code == 200
                sa_mfa_tok = r_rever.json()["data"]["access_token"]
                mfa_ts1 = r_rever.json()["data"]["mfa_verified_at"]
            if race_res[1] != "ok":
                async with plat_app.state.internal_db_manager.session(internal_service=True) as sr:
                    await plat_app.state.platform_service.update_operator_status(
                        sr,
                        actor=other_admin_actor,
                        operator_id=sa2_op_id,
                        payload=OperatorStatusUpdateRequest(status="suspended", reason="Clean up SA2 after race test"),
                    )
                    await sr.commit()
            # Also verify concurrent Authorization platform revocation race guard directly
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=authz_app), base_url="http://authorization-service") as az_int:
                r_regrant = await az_int.post(
                    "/internal/v1/authorization/platform/assignments",
                    headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                    json={"user_id": str(sa2_uid), "role_code": "platform_super_admin", "reason": "Race regrant"},
                )
                assert r_regrant.status_code == 200
                r_rev1, r_rev2 = await asyncio.gather(
                    az_int.request(
                        "DELETE",
                        f"/internal/v1/authorization/platform/assignments/{sa_uid}",
                        headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                        json={"reason": "Concurrent authz race 1", "actor_user_id": str(uuid4())},
                    ),
                    az_int.request(
                        "DELETE",
                        f"/internal/v1/authorization/platform/assignments/{sa2_uid}",
                        headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                        json={"reason": "Concurrent authz race 2", "actor_user_id": str(uuid4())},
                    ),
                )
                assert sorted([r_rev1.status_code, r_rev2.status_code]) == [200, 409]
                if r_rev1.status_code == 200:
                    await az_int.post(
                        "/internal/v1/authorization/platform/assignments",
                        headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                        json={"user_id": str(sa_uid), "role_code": "platform_super_admin", "reason": "Restore SA1 role"},
                    )
                    await az_int.request(
                        "DELETE",
                        f"/internal/v1/authorization/platform/assignments/{sa2_uid}",
                        headers={"X-Service-Authorization": f"Bearer {_plat_svc_tok('authorization')}"},
                        json={"reason": "Cleanup SA2 role", "actor_user_id": str(uuid4())},
                    )

            # 5. Acceptance #12 & #13: Invoices, idempotent admin payments, overpayment, immutable triggers, refunds, void
            r_inv = await gw.post(
                f"/api/v1/platform/hospitals/{tid}/invoices",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"inv-{uuid4().hex[:6]}"},
                json={"subtotal_minor": 10000, "discount_minor": 0, "tax_minor": 0, "due_days": 15},
            )
            assert r_inv.status_code == 201, r_inv.text
            inv_id = r_inv.json()["data"]["id"]

            # Concurrent identical payment race -> both succeed idempotently with single ledger charge (`amount_paid_minor=6000`)
            pay_k = f"pay-{uuid4().hex[:6]}"
            pay_body = {"amount_minor": 6000, "currency_code": "INR", "payment_reference": f"NEFT-{uuid4().hex[:8]}"}
            r_p1, r_p1_conc = await asyncio.gather(
                gw.post(
                    f"/api/v1/platform/invoices/{inv_id}/payments",
                    headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": pay_k},
                    json=pay_body,
                ),
                gw.post(
                    f"/api/v1/platform/invoices/{inv_id}/payments",
                    headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": pay_k},
                    json=pay_body,
                ),
            )
            assert r_p1.status_code == 200, r_p1.text
            assert r_p1_conc.status_code == 200, r_p1_conc.text
            assert r_p1.json()["data"]["amount_paid_minor"] == 6000
            assert r_p1_conc.json()["data"]["amount_paid_minor"] == 6000
            assert len([e for e in r_p1_conc.json()["data"]["ledger_entries"] if e["entry_type"] == "payment"]) == 1

            # Reusing Idempotency-Key with altered amount -> 409 IDEMPOTENCY_KEY_CONFLICT; wrong currency -> 422
            r_p_conflict = await gw.post(
                f"/api/v1/platform/invoices/{inv_id}/payments",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": pay_k},
                json={**pay_body, "amount_minor": 3000},
            )
            assert r_p_conflict.status_code == 409
            r_p_curr = await gw.post(
                f"/api/v1/platform/invoices/{inv_id}/payments",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"pay-usd-{uuid4().hex[:6]}"},
                json={"amount_minor": 1000, "currency_code": "USD", "payment_reference": "WIRE-USD"},
            )
            assert r_p_curr.status_code == 422
            assert r_p_curr.json()["error"]["code"] == "CURRENCY_MISMATCH"

            # Apply credit adjustment (2000) & verify remaining balance (amount_paid=8000)
            r_cred = await gw.post(
                f"/api/v1/platform/invoices/{inv_id}/credits",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"cred-{uuid4().hex[:6]}"},
                json={"amount_minor": 2000, "currency_code": "INR", "reason": "Goodwill SLA credit"},
            )
            assert r_cred.status_code == 200, r_cred.text
            assert r_cred.json()["data"]["amount_paid_minor"] == 8000

            # Overpayment rejected 422
            r_over = await gw.post(
                f"/api/v1/platform/invoices/{inv_id}/payments",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"pay-over-{uuid4().hex[:6]}"},
                json={"amount_minor": 5000, "currency_code": "INR", "payment_reference": "NEFT-OVER"},
            )
            assert r_over.status_code == 422

            # Refund against first payment entry
            pay_entry_id = [e["id"] for e in r_p1.json()["data"]["ledger_entries"] if e["entry_type"] == "payment"][0]
            # Immutable trigger directly on subscription_ledger_entries
            async with admin_db.session() as s_imm:
                with pytest.raises(DBAPIError):
                    await s_imm.execute(
                        text("UPDATE platform.subscription_ledger_entries SET amount_minor = 1 WHERE id = :id"),
                        {"id": UUID(pay_entry_id)},
                    )
                    await s_imm.flush()
            r_ref = await gw.post(
                f"/api/v1/platform/invoices/{inv_id}/refunds",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"ref-{uuid4().hex[:6]}"},
                json={"target_ledger_entry_id": pay_entry_id, "amount_minor": 6000, "currency_code": "INR", "reason": "Manual refund test"},
            )
            assert r_ref.status_code == 200, r_ref.text
            assert r_ref.json()["data"]["status"] == "partially_refunded"

            # Voiding paid/partially_refunded invoice rejected 409; voiding unpaid open invoice succeeds & analytics net revenue stays 0
            r_void_forbid = await gw.post(
                f"/api/v1/platform/invoices/{inv_id}/void",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"void-bad-{uuid4().hex[:6]}"},
                json={"reason": "Attempt void with prior settlement"},
            )
            assert r_void_forbid.status_code == 409
            r_inv_open = await gw.post(
                f"/api/v1/platform/hospitals/{tid}/invoices",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"inv2-{uuid4().hex[:6]}"},
                json={"subtotal_minor": 5000, "discount_minor": 0, "tax_minor": 0, "due_days": 15},
            )
            assert r_inv_open.status_code == 201
            open_inv_id = r_inv_open.json()["data"]["id"]
            r_void_ok = await gw.post(
                f"/api/v1/platform/invoices/{open_inv_id}/void",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"void-ok-{uuid4().hex[:6]}"},
                json={"reason": "Issued in error"},
            )
            assert r_void_ok.status_code == 200
            assert r_void_ok.json()["data"]["status"] == "void"
            r_ana = await gw.get("/api/v1/platform/analytics/overview", headers={"Authorization": f"Bearer {sa_mfa_tok}"})
            assert r_ana.status_code == 200
            assert r_ana.json()["data"]["collected_revenue_by_currency"].get("INR", 0) == 0

            # 6. Acceptance #14 & #15: Commercial Entitlement Precedence, Kill Switch, and PEP Fail-Closed
            fk = f"module.pharm_{uuid4().hex[:4]}.enabled"
            r_ff = await gw.post(
                "/api/v1/platform/feature-flags",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"key": fk, "name": "Pharmacy", "default_enabled": True, "kill_switch_active": False},
            )
            assert r_ff.status_code == 201

            redis_mgr = RedisManager(plat_cfg)
            await redis_mgr.connect()
            try:
                ec = EntitlementClient(
                    platform_service_url="http://platform-service:8000",
                    caller_service="pharmacy",
                    service_private_key=load_ed25519_private_key(pharm_svc_priv),
                    service_key_id="svc-pharmacy-v1",
                    redis_manager=redis_mgr,
                    http_client=shared_http,
                )
                ent_ok = await ec.check_feature(tenant_id=tid, feature_key=fk)
                assert ent_ok.enabled is True

                # Activate kill switch -> cached bundle immediately defeated (`FEATURE_KILL_SWITCH_ACTIVE`)
                r_ks = await gw.patch(
                    f"/api/v1/platform/feature-flags/{fk}",
                    headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                    json={"kill_switch_active": True, "reason": "Emergency incident"},
                )
                assert r_ks.status_code == 200
                with pytest.raises(ForbiddenException) as exc_kill:
                    await ec.check_feature(tenant_id=tid, feature_key=fk)
                assert exc_kill.value.error_code == "FEATURE_KILL_SWITCH_ACTIVE"

                # Audit failure while attempting to disable kill switch MUST NOT flip Redis kill switch to "0"
                async with admin_db.session() as s:
                    await s.execute(
                        text(
                            "CREATE OR REPLACE FUNCTION platform.test_block_audit_insert() RETURNS trigger AS $$ "
                            "BEGIN RAISE EXCEPTION 'simulated_audit_failure'; END; $$ LANGUAGE plpgsql"
                        )
                    )
                    await s.execute(text("DROP TRIGGER IF EXISTS trg_test_block_audit ON platform.platform_audit_logs"))
                    await s.execute(
                        text(
                            "CREATE TRIGGER trg_test_block_audit BEFORE INSERT ON platform.platform_audit_logs "
                            "FOR EACH ROW EXECUTE FUNCTION platform.test_block_audit_insert()"
                        )
                    )
                    await s.commit()
                try:
                    r_ks_audit_fail = await gw.patch(
                        f"/api/v1/platform/feature-flags/{fk}",
                        headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                        json={"kill_switch_active": False, "reason": "Should fail safely"},
                    )
                    assert r_ks_audit_fail.status_code == 503
                    assert r_ks_audit_fail.json()["error"]["code"] == "AUDIT_PERSISTENCE_FAILED"
                finally:
                    async with admin_db.session() as s:
                        await s.execute(text("DROP TRIGGER IF EXISTS trg_test_block_audit ON platform.platform_audit_logs"))
                        await s.execute(text("DROP FUNCTION IF EXISTS platform.test_block_audit_insert()"))
                        await s.commit()
                with pytest.raises(ForbiddenException) as exc_kill_persisted:
                    await ec.check_feature(tenant_id=tid, feature_key=fk)
                assert exc_kill_persisted.value.error_code == "FEATURE_KILL_SWITCH_ACTIVE"

                # Redis outage / disconnected client -> fail-closed 503 ENTITLEMENT_DEPENDENCY_UNAVAILABLE
                unconnected_redis = RedisManager(plat_cfg)
                ec_down = EntitlementClient(
                    platform_service_url="http://platform-service:8000",
                    caller_service="pharmacy",
                    service_private_key=load_ed25519_private_key(pharm_svc_priv),
                    service_key_id="svc-pharmacy-v1",
                    redis_manager=unconnected_redis,
                    http_client=shared_http,
                )
                with pytest.raises(ServiceUnavailableException) as exc_outage:
                    await ec_down.check_feature(tenant_id=tid, feature_key=fk)
                assert exc_outage.value.error_code == "ENTITLEMENT_DEPENDENCY_UNAVAILABLE"
            finally:
                await redis_mgr.close()

            # 7. Acceptance #16: Plan downgrade quota guard & hospital lifecycle suspension
            async with admin_db.session() as s:
                await s.execute(
                    text(
                        "INSERT INTO tenant.branches (id, tenant_id, code, name, branch_type, status, is_primary) "
                        "VALUES (:b1, :tid, 'BR2', 'Branch Two', 'satellite', 'active', false), "
                        "(:b2, :tid, 'BR3', 'Branch Three', 'satellite', 'active', false)"
                    ),
                    {"b1": uuid4(), "b2": uuid4(), "tid": tid},
                )
                await s.commit()

            r_down = await gw.post(
                f"/api/v1/platform/hospitals/{tid}/subscription/change-plan",
                headers={"Authorization": f"Bearer {sa_mfa_tok}", "Idempotency-Key": f"dg-{uuid4().hex[:6]}"},
                json={"plan_code": "trial", "effective_at": "immediate", "reason": "Downgrade blocked check"},
            )
            assert r_down.status_code == 409
            assert r_down.json()["error"]["code"] == "QUOTA_EXCEEDED"

            r_susp_h = await gw.patch(
                f"/api/v1/platform/hospitals/{tid2}/lifecycle",
                headers={"Authorization": f"Bearer {sa_mfa_tok}"},
                json={"status": "suspended", "reason": "Non-payment suspension"},
            )
            assert r_susp_h.status_code == 200
            assert r_susp_h.json()["data"]["lifecycle_status"] == "suspended"

            # Verify Tenant /limits Idempotency-Key conflict detection (`409`) & stale event rejection
            plat_tok_ten = mint_service_token(
                caller_service="platform",
                target_service="tenant",
                private_key=load_ed25519_private_key(plat_svc_priv),
                kid="svc-platform-v1",
            )
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=tenant_app), base_url="http://tenant-service") as ten_int:
                lim_k = f"lim-idem-{uuid4().hex[:6]}"
                r_lim1 = await ten_int.patch(
                    f"/internal/v1/tenant/hospitals/{tid}/limits",
                    headers={"X-Service-Authorization": f"Bearer {plat_tok_ten}", "Idempotency-Key": lim_k},
                    json={"max_branches": 12, "reason": "Initial quota sync"},
                )
                assert r_lim1.status_code == 200
                r_lim_conflict = await ten_int.patch(
                    f"/internal/v1/tenant/hospitals/{tid}/limits",
                    headers={"X-Service-Authorization": f"Bearer {plat_tok_ten}", "Idempotency-Key": lim_k},
                    json={"max_branches": 25, "reason": "Altered quota"},
                )
                assert r_lim_conflict.status_code == 409
                assert r_lim_conflict.json()["error"]["code"] == "IDEMPOTENCY_KEY_CONFLICT"

            # Stale `platform.subscription.limits_updated.v1` older than hospital.updated_at is ignored by Tenant consumer
            async with tenant_app.state.internal_db_manager.session(internal_service=True) as ts:
                stale_lim_evt = EventEnvelope(
                    event_name="platform.subscription.limits_updated.v1",
                    source_service="platform",
                    timestamp=datetime.now(UTC) - timedelta(hours=2),
                    payload={"tenant_id": str(tid), "max_branches": 999, "max_users": 99999},
                )
                await tenant_app.state.tenant_service.handle_auth_event(
                    ts,
                    getattr(tenant_app.state, "redis_manager", None),
                    stale_lim_evt,
                )
                h_after_stale = await ts.get(Hospital, tid)
                assert h_after_stale is not None and h_after_stale.max_branches == 12
                await ts.commit()

            # 8. Acceptance #20: Session refresh NEVER extends `mfa_verified_at`; stale timestamp -> 403 MFA_STEP_UP_REQUIRED
            r_ref_tok = await gw.post("/api/v1/auth/refresh", json={"refresh_token": sa_refresh_tok})
            assert r_ref_tok.status_code == 200
            refreshed_tok = r_ref_tok.json()["data"]["access_token"]
            import jwt as pyjwt

            decoded_ref = pyjwt.decode(refreshed_tok, options={"verify_signature": False})
            assert decoded_ref["amr"] == ["pwd", "mfa"]
            assert decoded_ref["mfa_verified_at"] == mfa_ts1

            # Age `mfa_verified_at` in session past AUTH_MFA_FRESHNESS_SECONDS (900s), refresh again, verify step-up blocked
            async with admin_db.session() as s:
                await s.execute(
                    text("UPDATE auth.sessions SET mfa_verified_at = now() - interval '30 minutes' WHERE id = :sid"),
                    {"sid": sa_sid},
                )
                await s.commit()
            r_ref_stale = await gw.post("/api/v1/auth/refresh", json={"refresh_token": r_ref_tok.json()["data"]["refresh_token"]})
            assert r_ref_stale.status_code == 200
            stale_tok = r_ref_stale.json()["data"]["access_token"]
            r_stale_act = await gw.patch(
                f"/api/v1/platform/hospitals/{tid2}/lifecycle",
                headers={"Authorization": f"Bearer {stale_tok}"},
                json={"status": "active", "reason": "Reactivate"},
            )
            assert r_stale_act.status_code == 403
            assert r_stale_act.json()["error"]["code"] == "MFA_STEP_UP_REQUIRED"

            # 9. Acceptance #18: Event ordering (stale lifecycle_version ignored) & DLQ replay ledger cap
            plat_svc = plat_app.state.platform_service
            async with plat_app.state.internal_db_manager.session(internal_service=True) as si:
                stale_evt = EventEnvelope(
                    event_name="tenant.hospital.lifecycle_changed.v1",
                    source_service="tenant",
                    payload={"tenant_id": str(tid2), "new_status": "active", "lifecycle_version": 1},
                )
                await plat_svc.handle_domain_event(si, envelope=stale_evt)
                await si.commit()
            r_dir_check = await gw.get(f"/api/v1/platform/hospitals/{tid2}", headers={"Authorization": f"Bearer {sa_mfa_tok}"})
            # Wait: `sa_mfa_tok` is still fresh (<15m) so read succeeds and status remains 'suspended'!
            assert r_dir_check.json()["data"]["lifecycle_status"] == "suspended"

            # Real RabbitMQ outbox relay + domain consumer roundtrip verification
            pub_rmq = RabbitMQManager(plat_cfg)
            await pub_rmq.connect()
            try:
                live_evt = EventEnvelope(
                    event_name="tenant.hospital.lifecycle_changed.v1",
                    source_service="tenant",
                    tenant_id=tid2,
                    payload={"tenant_id": str(tid2), "new_status": "active", "lifecycle_version": 99},
                )
                await pub_rmq.publish_event(live_evt, routing_key="tenant.hospital.lifecycle_changed.v1")

                updated_from_rmq = False
                for _ in range(30):
                    async with plat_app.state.internal_db_manager.session(internal_service=True) as sr:
                        hrow = await sr.scalar(select(HospitalDirectory).where(HospitalDirectory.tenant_id == tid2))
                        pub_cnt = await sr.scalar(
                            select(PlatformOutboxEvent.id).where(PlatformOutboxEvent.status == OutboxStatus.PUBLISHED.value).limit(1)
                        )
                        if hrow is not None and hrow.source_lifecycle_version == 99 and hrow.lifecycle_status == "active" and pub_cnt is not None:
                            updated_from_rmq = True
                            break
                    await asyncio.sleep(0.25)
                assert updated_from_rmq is True
            finally:
                await pub_rmq.close()

            tracker = PlatformDlqReplayTracker(plat_app.state.internal_db_manager)
            msg_key = f"dlq-test-{uuid4().hex[:8]}"
            for idx in range(3):
                c = await tracker.claim_replay_slot(queue_name="platform.domain_events", message_key=msg_key, observed_count=idx, max_replay_count=3)
                assert c.allowed is True
            c_cap = await tracker.claim_replay_slot(queue_name="platform.domain_events", message_key=msg_key, observed_count=3, max_replay_count=3)
            assert c_cap.allowed is False
            assert c_cap.reason == "replay_limit_exceeded"

    await shared_http.aclose()
    await admin_db.dispose()
