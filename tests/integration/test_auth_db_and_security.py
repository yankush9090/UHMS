"""Integration & security tests for `auth` schema, restricted `svc_auth` role, RLS, Gateway, and outbox."""

from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError

from common.database import DatabaseManager
from common.outbox import OutboxStatus, relay_outbox_batch
from common.rabbitmq import RabbitMQManager
from common.redis import RedisManager
from common.security import (
    JWKSKeyStore,
    decrypt_outbox_payload,
    generate_aes256_key_b64,
    generate_ed25519_keypair,
    load_ed25519_private_key,
    mint_service_token,
)
from config.config import get_settings
from gateway.config import GatewaySettings
from gateway.main import create_gateway_app
from services.auth.config import AuthSettings
from services.auth.main import create_auth_app
from services.auth.models import AuthOutboxEvent

pytestmark = pytest.mark.integration


def _run_auth_migrations() -> None:
    base_ini = Path(__file__).resolve().parents[2] / "backend" / "services" / "base" / "alembic.ini"
    auth_ini = Path(__file__).resolve().parents[2] / "backend" / "services" / "auth" / "alembic.ini"
    command.upgrade(Config(str(base_ini)), "head")
    command.upgrade(Config(str(auth_ini)), "head")


_BROKER_READY_TIMEOUT_SECONDS = 30.0


async def _wait_for_broker_connection(
    manager: RabbitMQManager,
    *,
    timeout: float = _BROKER_READY_TIMEOUT_SECONDS,
    interval: float = 0.25,
) -> None:
    """Poll until `manager` holds a live broker connection, re-attempting `connect()` each round.

    `RabbitMQManager.connect()` makes one bounded attempt and degrades gracefully on failure (by design: the
    production relay loop simply retries). A test that invokes the relay exactly once has no such retry, so a single
    transient connect failure surfaced as `published == 0` (every publish raising `ConnectionError`). Waiting on the
    real connection state - not a fixed sleep - removes that dependency without touching production behaviour.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        await manager.connect()  # no-op when already connected
        connection = manager._connection
        if manager._exchange is not None and connection is not None and not connection.is_closed:
            return
        if loop.time() >= deadline:
            pytest.fail(f"Timed out after {timeout:.0f}s waiting for the Auth RabbitMQ manager to connect")
        await asyncio.sleep(interval)


async def test_svc_auth_role_restrictions_and_rls_pool_safety() -> None:
    await asyncio.to_thread(_run_auth_migrations)

    admin_settings = get_settings(service_name="auth", postgres_schema="auth")
    admin_db = DatabaseManager(admin_settings)
    admin_db.connect()
    try:
        async with admin_db.session() as s:
            role_row = (
                await s.execute(
                    text(
                        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'svc_auth'"
                    )
                )
            ).one()
            assert role_row[0] is False  # NOSUPERUSER
            assert role_row[1] is False  # NOBYPASSRLS

            schema_owner = await s.scalar(
                text(
                    "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'auth'"
                )
            )
            assert schema_owner != "svc_auth"

            # Verify transaction-local SET LOCAL RLS isolation on pooled connections
            for ddl in (
                """
                CREATE TABLE IF NOT EXISTS auth._rls_probe (
                    id UUID PRIMARY KEY,
                    tenant_id UUID NOT NULL,
                    note TEXT NOT NULL
                )
                """,
                "ALTER TABLE auth._rls_probe ENABLE ROW LEVEL SECURITY",
                "ALTER TABLE auth._rls_probe FORCE ROW LEVEL SECURITY",
                "DROP POLICY IF EXISTS rls_probe_policy ON auth._rls_probe",
                """
                CREATE POLICY rls_probe_policy ON auth._rls_probe
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                )
                """,
                "GRANT SELECT, INSERT, DELETE ON auth._rls_probe TO svc_auth",
                "TRUNCATE auth._rls_probe",
            ):
                await s.execute(text(ddl))
            t1, t2 = uuid4(), uuid4()
            await s.execute(
                text(
                    "INSERT INTO auth._rls_probe (id, tenant_id, note) "
                    "VALUES (:id1, :t1, 't1-secret'), (:id2, :t2, 't2-secret')"
                ),
                {"id1": uuid4(), "t1": t1, "id2": uuid4(), "t2": t2},
            )
    finally:
        await admin_db.dispose()

    auth_pw = AuthSettings().AUTH_DB_PASSWORD or ""
    svc_settings = AuthSettings(
        POSTGRES_USER="svc_auth",
        POSTGRES_PASSWORD=auth_pw,
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
    )
    svc_db = DatabaseManager(svc_settings)
    svc_db.connect()
    try:
        # 1. svc_auth cannot access unrelated `base` schema
        with pytest.raises(ProgrammingError):
            async with svc_db.session() as s:
                await s.execute(text("SELECT version_num FROM base.alembic_version"))

        # 2. Missing tenant context fails closed (0 rows returned)
        async with svc_db.session() as s:
            rows = (await s.execute(text("SELECT note FROM auth._rls_probe"))).scalars().all()
            assert rows == []

        # 3. Tenant 1 sees only Tenant 1; pooled connection cleared on next transaction
        async with svc_db.session(tenant_id=t1) as s:
            rows_t1 = (await s.execute(text("SELECT note FROM auth._rls_probe"))).scalars().all()
            assert rows_t1 == ["t1-secret"]

        async with svc_db.session() as s:
            rows_after = (await s.execute(text("SELECT note FROM auth._rls_probe"))).scalars().all()
            assert rows_after == []
    finally:
        await svc_db.dispose()


async def test_auth_full_lifecycle_gateway_security_concurrency_and_outbox() -> None:
    await asyncio.to_thread(_run_auth_migrations)

    base_settings = get_settings()
    auth_pw = AuthSettings().AUTH_DB_PASSWORD or ""
    auth_jwt_priv, auth_jwt_pub = generate_ed25519_keypair()
    gw_svc_priv, gw_svc_pub = generate_ed25519_keypair()
    outbox_key = generate_aes256_key_b64()

    auth_settings = AuthSettings(
        _env_file=None,
        APP_ENV="testing",
        POSTGRES_HOST=base_settings.POSTGRES_HOST,
        POSTGRES_PORT=base_settings.POSTGRES_PORT,
        POSTGRES_USER="svc_auth",
        POSTGRES_PASSWORD=auth_pw,
        POSTGRES_DB=base_settings.POSTGRES_DB,
        REDIS_ENABLED=True,
        REDIS_HOST=base_settings.REDIS_HOST,
        REDIS_PORT=base_settings.REDIS_PORT,
        REDIS_PASSWORD=base_settings.REDIS_PASSWORD,
        RABBITMQ_ENABLED=True,
        RABBITMQ_HOST=base_settings.RABBITMQ_HOST,
        RABBITMQ_PORT=base_settings.RABBITMQ_PORT,
        RABBITMQ_USER=base_settings.RABBITMQ_USER,
        RABBITMQ_PASSWORD=base_settings.RABBITMQ_PASSWORD,
        AUTH_JWT_PRIVATE_KEY_PEM=auth_jwt_priv,
        AUTH_OUTBOX_ENCRYPTION_KEY=outbox_key,
        AUTH_MAX_FAILED_LOGIN_ATTEMPTS=5,
        AUTH_LOGIN_RATE_LIMIT_MAX=50,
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
        AUTH_SERVICE_URL="http://auth-service:8000",
        GATEWAY_SERVICE_PRIVATE_KEY_PEM=gw_svc_priv,
    )

    gw_pub_obj = load_ed25519_private_key(gw_svc_priv).public_key()
    auth_app = create_auth_app(
        auth_settings,
        service_public_keys={"svc-gateway-v1": gw_pub_obj},
        enable_outbox_worker=False,
    )

    async with (
        auth_app.router.lifespan_context(auth_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=auth_app),
            base_url="http://auth-service:8000",
        ) as auth_direct_client,
    ):
        gw_app = create_gateway_app(
            gw_settings,
            http_client=auth_direct_client,
            jwks_store=JWKSKeyStore(
                static_keys={"auth-ed25519-v1": load_ed25519_private_key(auth_jwt_priv).public_key()}
            ),
        )
        async with (
            gw_app.router.lifespan_context(gw_app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=gw_app),
                base_url="http://gateway:8000",
            ) as gw_client,
        ):
            unique = uuid4().hex[:10]
            email_a = f"doc.{unique}@uhms.org"
            email_b = f"nurse.{unique}@uhms.org"
            pw_a = "Clinical!Pass#2026"
            pw_a_new = "Clinical!Pass#2027"

            # 1. Internal endpoint must not be reachable through Gateway
            r_pub_prov = await gw_client.post("/internal/v1/auth/users", json={"email": email_a})
            assert r_pub_prov.status_code == 404

            # 2. Internal provisioning requires valid X-Service-Authorization
            r_no_svc = await auth_direct_client.post(
                "/internal/v1/auth/users",
                json={"email": email_a, "password": pw_a},
            )
            assert r_no_svc.status_code == 401

            svc_tok = mint_service_token(
                caller_service="gateway",
                target_service="auth",
                private_key=load_ed25519_private_key(gw_svc_priv),
                kid="svc-gateway-v1",
            )
            idem_key = f"idem-{unique}"
            r_prov_a = await auth_direct_client.post(
                "/internal/v1/auth/users",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": idem_key},
                json={"email": email_a, "password": pw_a},
            )
            assert r_prov_a.status_code == 201
            user_a_id = r_prov_a.json()["data"]["id"]

            # Idempotent retry returns same user
            r_prov_idem = await auth_direct_client.post(
                "/internal/v1/auth/users",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}", "Idempotency-Key": idem_key},
                json={"email": email_a, "password": pw_a},
            )
            assert r_prov_idem.status_code == 201
            assert r_prov_idem.json()["data"]["id"] == user_a_id

            # Duplicate email without idempotency -> 409
            r_dup = await auth_direct_client.post(
                "/internal/v1/auth/users",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                json={"email": email_a, "password": pw_a},
            )
            assert r_dup.status_code == 409
            assert r_dup.json()["error"]["code"] == "IDENTITY_ALREADY_EXISTS"

            # Provision User B
            r_prov_b = await auth_direct_client.post(
                "/internal/v1/auth/users",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                json={"email": email_b, "password": pw_a},
            )
            assert r_prov_b.status_code == 201

            # 3. JWKS through Gateway
            r_jwks = await gw_client.get("/api/v1/auth/.well-known/jwks.json")
            assert r_jwks.status_code == 200
            assert r_jwks.json()["keys"][0]["alg"] == "EdDSA"

            # 4. User enumeration resistance (identical 401 on missing vs wrong password)
            r_bad_user = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": f"nobody.{unique}@uhms.org", "password": pw_a},
            )
            r_bad_pw = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": email_a, "password": "Wrong!Password#99"},
            )
            assert r_bad_user.status_code == 401
            assert r_bad_pw.status_code == 401
            assert r_bad_user.json()["error"]["code"] == r_bad_pw.json()["error"]["code"]

            # 5. Login via Gateway
            r_login_a = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": email_a, "password": pw_a, "device_name": "Ward Terminal"},
            )
            assert r_login_a.status_code == 200
            tok_a = r_login_a.json()["data"]
            access_a = tok_a["access_token"]
            refresh_a = tok_a["refresh_token"]
            session_a_id = tok_a["session_id"]

            r_login_b = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": email_b, "password": pw_a, "device_name": "Nurse Tablet"},
            )
            assert r_login_b.status_code == 200
            access_b = r_login_b.json()["data"]["access_token"]

            # 6. /me and /sessions + cross-user session isolation
            r_me = await gw_client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {access_a}"},
            )
            assert r_me.status_code == 200
            assert r_me.json()["data"]["email"] == email_a

            r_cross_del = await gw_client.delete(
                f"/api/v1/auth/sessions/{session_a_id}",
                headers={"Authorization": f"Bearer {access_b}"},
            )
            assert r_cross_del.status_code == 404

            # 7. Sequential refresh rotation + reuse detection
            r_ref_ok = await gw_client.post(
                "/api/v1/auth/refresh", json={"refresh_token": refresh_a}
            )
            assert r_ref_ok.status_code == 200
            rotated_refresh = r_ref_ok.json()["data"]["refresh_token"]

            # Presenting already-used refresh_a again triggers reuse detection -> revokes family & session
            r_reuse = await gw_client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_a})
            assert r_reuse.status_code == 401
            r_new_after_reuse = await gw_client.post(
                "/api/v1/auth/refresh", json={"refresh_token": rotated_refresh}
            )
            assert r_new_after_reuse.status_code == 401
            r_me_revoked = await gw_client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {access_a}"},
            )
            assert r_me_revoked.status_code == 401

            # 7b. Concurrent refresh atomicity on a fresh session: strictly 1 succeeds, 1 fails
            r_login_race = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": email_a, "password": pw_a, "device_name": "Concurrency Probe"},
            )
            assert r_login_race.status_code == 200
            race_refresh = r_login_race.json()["data"]["refresh_token"]
            ref1, ref2 = await asyncio.gather(
                gw_client.post("/api/v1/auth/refresh", json={"refresh_token": race_refresh}),
                gw_client.post("/api/v1/auth/refresh", json={"refresh_token": race_refresh}),
            )
            assert sorted([ref1.status_code, ref2.status_code]) == [200, 401]

            # 8. Account lockout after 5 failures + internal unlock
            for _ in range(5):
                await gw_client.post(
                    "/api/v1/auth/login",
                    json={"identifier": email_b, "password": "Wrong!Password#99"},
                )
            r_locked = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": email_b, "password": pw_a},
            )
            assert r_locked.status_code == 423
            assert r_locked.json()["error"]["code"] == "ACCOUNT_LOCKED"

            user_b_id = r_login_b.json()["data"]["user"]["id"]
            r_unlock = await auth_direct_client.post(
                f"/internal/v1/auth/users/{user_b_id}/unlock",
                headers={"X-Service-Authorization": f"Bearer {svc_tok}"},
                json={"reason": "Support verified identity"},
            )
            assert r_unlock.status_code == 200

            # 9. Forgot password -> encrypted outbox payload, uniform 202, reset + single-use
            r_forgot_missing = await gw_client.post(
                "/api/v1/auth/password/forgot",
                json={"email": f"missing.{unique}@uhms.org"},
            )
            r_forgot_real = await gw_client.post(
                "/api/v1/auth/password/forgot",
                json={"email": email_a},
            )
            assert r_forgot_missing.status_code == 202
            assert r_forgot_real.status_code == 202
            assert r_forgot_missing.json()["data"] == r_forgot_real.json()["data"]

            # Inspect encrypted outbox payload & relay to RabbitMQ
            async with auth_app.state.db_manager.session() as s:
                outbox_rows = list(
                    (
                        await s.scalars(
                            select(AuthOutboxEvent)
                            .where(
                                AuthOutboxEvent.event_name == "auth.password.reset_requested.v1",
                                AuthOutboxEvent.status == OutboxStatus.PENDING.value,
                            )
                            .order_by(AuthOutboxEvent.created_at.desc())
                        )
                    ).all()
                )
                assert outbox_rows
                target_outbox = next(
                    r for r in outbox_rows if r.payload.get("user_id") == user_a_id
                )
                assert "reset_url" not in str(target_outbox.payload)
                decrypted = decrypt_outbox_payload(
                    target_outbox.payload["encrypted_delivery"],
                    key_b64=outbox_key,
                )
                raw_reset_token = decrypted["reset_url"].split("token=", 1)[1]

                # Single relay call (worker disabled): make sure the broker connection is really up first.
                await _wait_for_broker_connection(auth_app.state.rabbitmq_manager)
                relay_res = await relay_outbox_batch(
                    s,
                    AuthOutboxEvent,
                    auth_app.state.rabbitmq_manager,
                    source_service="auth",
                )
                assert relay_res["published"] >= 1

            r_reset = await gw_client.post(
                "/api/v1/auth/password/reset",
                json={"token": raw_reset_token, "new_password": pw_a_new},
            )
            assert r_reset.status_code == 200

            # Single-use reset token replay rejected
            r_reset_replay = await gw_client.post(
                "/api/v1/auth/password/reset",
                json={"token": raw_reset_token, "new_password": pw_a_new},
            )
            assert r_reset_replay.status_code == 400
            assert r_reset_replay.json()["error"]["code"] == "INVALID_RESET_TOKEN"

            # Login with new password + logout -> immediate 401
            r_new_login = await gw_client.post(
                "/api/v1/auth/login",
                json={"identifier": email_a, "password": pw_a_new},
            )
            assert r_new_login.status_code == 200
            new_access = r_new_login.json()["data"]["access_token"]
            r_logout = await gw_client.post(
                "/api/v1/auth/logout",
                headers={"Authorization": f"Bearer {new_access}"},
            )
            assert r_logout.status_code == 200
            r_after_logout = await gw_client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {new_access}"},
            )
            assert r_after_logout.status_code == 401
