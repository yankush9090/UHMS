"""Unit tests for Phase 0 security primitives, outbox, DLQ consumer, and fail-closed Redis."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import jwt
import pytest
from pydantic import ValidationError

from common.exceptions import ForbiddenException, RateLimitedException, ServiceUnavailableException, UnauthenticatedException
from common.outbox import OutboxStatus, build_outbox_record, relay_outbox_batch
from common.rabbitmq import DlqReplayClaim, RabbitMQManager, derive_dlq_message_key
from common.security import (
    JWKSKeyStore,
    RESOURCE_ASSERTION_HEADER,
    decode_eddsa_jwt,
    decrypt_outbox_payload,
    ed25519_public_key_to_jwk,
    encode_eddsa_jwt,
    encrypt_outbox_payload,
    enforce_rate_limit,
    generate_aes256_key_b64,
    generate_ed25519_keypair,
    is_session_revoked,
    jwk_to_ed25519_public_key,
    load_ed25519_private_key,
    mint_actor_assertion,
    mint_resource_assertion,
    mint_service_token,
    strip_reserved_identity_headers,
    verify_actor_assertion,
    verify_resource_assertion,
    verify_service_token,
)
from config.config import TestingSettings
from services.auth.models import AuthOutboxEvent
from shared.context import ActorContext
from shared.events import EventEnvelope

pytestmark = pytest.mark.unit


def test_actor_context_is_immutable() -> None:
    actor = ActorContext(actor_type="user", user_id=uuid4(), session_id=uuid4())
    with pytest.raises(ValidationError):
        actor.actor_type = "service"  # type: ignore[misc]


def test_eddsa_jwt_jwks_and_algorithm_rejection() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    jwk = ed25519_public_key_to_jwk(priv.public_key(), kid="k1")
    pub = jwk_to_ed25519_public_key(jwk)

    now = datetime.now(UTC)
    token = encode_eddsa_jwt(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": str(uuid4()),
            "sid": str(uuid4()),
            "jti": str(uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "token_type": "access",
            "ver": 1,
        },
        private_key=priv,
        kid="k1",
    )
    decoded = decode_eddsa_jwt(
        token,
        public_key=pub,
        issuer="uhms-auth",
        audience="uhms-api",
        expected_token_type="access",
    )
    assert decoded["token_type"] == "access"

    # Reject HS256 or wrong token type
    hs_token = jwt.encode(
        {
            "iss": "uhms-auth",
            "aud": "uhms-api",
            "sub": "u",
            "jti": "j",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "token_type": "access",
        },
        "secret",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(UnauthenticatedException):
        decode_eddsa_jwt(
            hs_token,
            public_key=pub,
            issuer="uhms-auth",
            audience="uhms-api",
            expected_token_type="access",
        )


async def test_jwks_key_store_supports_rotation_by_kid() -> None:
    priv1_pem, _ = generate_ed25519_keypair()
    priv2_pem, _ = generate_ed25519_keypair()
    pub1 = load_ed25519_private_key(priv1_pem).public_key()
    pub2 = load_ed25519_private_key(priv2_pem).public_key()

    store = JWKSKeyStore(
        static_keys={
            "kid-old": pub1,
            "kid-new": pub2,
        }
    )
    assert await store.get_key("kid-old") is pub1
    assert await store.get_key("kid-new") is pub2
    with pytest.raises(UnauthenticatedException):
        await store.get_key("kid-unknown")


def test_service_token_and_actor_assertion_verification() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    pub_keys = {"svc-gateway-v1": priv.public_key()}

    svc_tok = mint_service_token(
        caller_service="gateway",
        target_service="auth",
        private_key=priv,
        kid="svc-gateway-v1",
    )
    assert verify_service_token(svc_tok, target_service="auth", public_keys=pub_keys) == "gateway"
    with pytest.raises(UnauthenticatedException):
        verify_service_token(svc_tok, target_service="billing", public_keys=pub_keys)

    actor = ActorContext(
        actor_type="user",
        user_id=uuid4(),
        session_id=uuid4(),
        tenant_id=uuid4(),
        correlation_id="corr-1",
    )
    assertion = mint_actor_assertion(
        actor,
        target_service="auth",
        private_key=priv,
        kid="svc-gateway-v1",
    )
    verified = verify_actor_assertion(assertion, target_service="auth", public_keys=pub_keys)
    assert verified.user_id == actor.user_id
    assert verified.tenant_id == actor.tenant_id


def test_outbox_aead_encryption_roundtrip_and_tamper_rejection() -> None:
    key = generate_aes256_key_b64()
    encrypted = encrypt_outbox_payload(
        {"destination_email": "user@example.com", "reset_url": "https://app/reset?token=raw"},
        key_b64=key,
    )
    assert "raw" not in json.dumps(encrypted)
    decrypted = decrypt_outbox_payload(encrypted, key_b64=key)
    assert decrypted["destination_email"] == "user@example.com"
    assert decrypted["reset_url"].endswith("token=raw")

    with pytest.raises(Exception):
        decrypt_outbox_payload({**encrypted, "enc_kid": "tampered"}, key_b64=key)


async def test_fail_closed_redis_revocation_and_rate_limit() -> None:
    with pytest.raises(ServiceUnavailableException):
        await is_session_revoked(None, session_id=uuid4())

    with pytest.raises(ServiceUnavailableException):
        await enforce_rate_limit(None, bucket_key="rl:test", max_attempts=5, window_seconds=60)

    mock_client = MagicMock()
    mock_client.eval = AsyncMock(side_effect=[1, 2, 3])
    mock_rm = MagicMock()
    mock_rm.enabled = True
    mock_rm.get_client.return_value = mock_client

    await enforce_rate_limit(mock_rm, bucket_key="rl:test", max_attempts=2, window_seconds=60)
    await enforce_rate_limit(mock_rm, bucket_key="rl:test", max_attempts=2, window_seconds=60)
    with pytest.raises(RateLimitedException):
        await enforce_rate_limit(mock_rm, bucket_key="rl:test", max_attempts=2, window_seconds=60)


async def test_outbox_relay_retries_and_dlq_consumer_handling() -> None:
    row = build_outbox_record(
        AuthOutboxEvent,
        event_name="auth.user.registered.v1",
        correlation_id="corr-out-1",
        causation_id=uuid4(),
        payload={"user_id": str(uuid4())},
    )
    assert row.status == OutboxStatus.PENDING.value

    class _FakeScalars:
        def all(self) -> list[AuthOutboxEvent]:
            return [row]

    fake_session = MagicMock()
    fake_session.scalars = AsyncMock(return_value=_FakeScalars())
    fake_session.flush = AsyncMock()

    failing_mq = MagicMock()
    failing_mq.publish_event = AsyncMock(side_effect=ConnectionError("broker down"))
    res = await relay_outbox_batch(
        fake_session,
        AuthOutboxEvent,
        failing_mq,
        source_service="auth",
        max_attempts=2,
    )
    assert res == {"published": 0, "retried": 1, "failed": 0}
    assert row.attempts == 1
    assert row.status == OutboxStatus.PENDING.value

    # Force next_attempt_at due and exhaust max_attempts -> FAILED
    row.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
    res2 = await relay_outbox_batch(
        fake_session,
        AuthOutboxEvent,
        failing_mq,
        source_service="auth",
        max_attempts=2,
    )
    assert res2 == {"published": 0, "retried": 0, "failed": 1}
    assert row.status == OutboxStatus.FAILED.value

    # Consumer malformed payload -> nack(requeue=False)
    settings = TestingSettings(
        _env_file=None,
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        RABBITMQ_ENABLED=False,
    )
    mq = RabbitMQManager(settings)
    bad_msg = MagicMock()
    bad_msg.body = b"{invalid-json"
    bad_msg.nack = AsyncMock()
    await mq.handle_incoming_message(bad_msg, AsyncMock())
    bad_msg.nack.assert_awaited_once_with(requeue=False)

    valid_env = EventEnvelope(
        event_name="auth.login.succeeded.v1",
        source_service="auth",
        payload={"user_id": str(uuid4())},
    )
    good_msg = MagicMock()
    good_msg.body = valid_env.model_dump_json().encode("utf-8")
    good_msg.headers = {}
    good_msg.ack = AsyncMock()
    await mq.handle_incoming_message(good_msg, AsyncMock())
    good_msg.ack.assert_awaited_once()


def test_actor_assertion_propagates_amr_and_strips_reserved_headers() -> None:
    from common.exceptions import ForbiddenException

    priv_pem, _ = generate_ed25519_keypair()
    priv = load_ed25519_private_key(priv_pem)
    actor = ActorContext(
        actor_type="user",
        user_id=uuid4(),
        session_id=uuid4(),
        tenant_id=uuid4(),
        amr=("pwd", "mfa"),
    )
    tok = mint_actor_assertion(
        actor,
        target_service="authorization",
        private_key=priv,
        kid="gw-k1",
    )
    verified = verify_actor_assertion(
        tok,
        target_service="authorization",
        public_keys={"gw-k1": priv.public_key()},
    )
    assert verified.amr == ("pwd", "mfa")
    assert verified.tenant_id == actor.tenant_id

    stripped = strip_reserved_identity_headers(
        {
            "Authorization": "Bearer abc",
            "X-AMR": "mfa",
            "X-Roles": "platform_super_admin",
            "X-Permissions": "*:*:*",
            "X-Resource-Assertion": "forged",
            "X-Safe-Header": "ok",
        }
    )
    assert "x-amr" not in {k.lower() for k in stripped}
    assert "x-roles" not in {k.lower() for k in stripped}
    assert "x-permissions" not in {k.lower() for k in stripped}
    assert "x-resource-assertion" not in {k.lower() for k in stripped}
    assert "X-Safe-Header" in stripped

    # Resource assertion verification & owner binding
    patient_priv_pem, _ = generate_ed25519_keypair()
    patient_priv = load_ed25519_private_key(patient_priv_pem)
    res_tok = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-123",
        tenant_id=actor.tenant_id,
        owner_user_id=actor.user_id,
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=patient_priv,
        kid="svc-patient-v1",
    )
    claims = verify_resource_assertion(
        res_tok,
        public_keys={"svc-patient-v1": patient_priv.public_key()},
        expected_owner_service="patient",
    )
    assert claims["owner_service"] == "patient"
    assert claims["classification"] == "restricted"

    with pytest.raises(ForbiddenException) as exc_info:
        verify_resource_assertion(
            res_tok,
            public_keys={"svc-patient-v1": patient_priv.public_key()},
            expected_owner_service="billing",
        )
    assert exc_info.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"


def test_kid_to_service_binding_blocks_cross_service_impersonation() -> None:
    """C1: A valid Ed25519 signature from one service's `kid` must NEVER claim another service's identity."""
    emr_priv_pem, _ = generate_ed25519_keypair()
    pat_priv_pem, _ = generate_ed25519_keypair()
    gw_priv_pem, _ = generate_ed25519_keypair()
    rogue_priv_pem, _ = generate_ed25519_keypair()

    emr_priv = load_ed25519_private_key(emr_priv_pem)
    pat_priv = load_ed25519_private_key(pat_priv_pem)
    gw_priv = load_ed25519_private_key(gw_priv_pem)
    rogue_priv = load_ed25519_private_key(rogue_priv_pem)

    pub_keys = {
        "svc-emr-v1": emr_priv.public_key(),
        "svc-patient-v1": pat_priv.public_key(),
        "svc-gateway-v1": gw_priv.public_key(),
        "rogue-unbound-key": rogue_priv.public_key(),
    }

    # 1. `svc-emr-v1` key mints a `service` token claiming `sub="svc:patient"` -> rejected!
    spoof_emr_as_pat = mint_service_token(
        caller_service="patient",
        target_service="authorization",
        private_key=emr_priv,
        kid="svc-emr-v1",
    )
    with pytest.raises(UnauthenticatedException):
        verify_service_token(spoof_emr_as_pat, target_service="authorization", public_keys=pub_keys)

    # 2. `svc-patient-v1` key mints a `service` token claiming `sub="svc:gateway"` -> rejected!
    spoof_pat_as_gw = mint_service_token(
        caller_service="gateway",
        target_service="authorization",
        private_key=pat_priv,
        kid="svc-patient-v1",
    )
    with pytest.raises(UnauthenticatedException):
        verify_service_token(spoof_pat_as_gw, target_service="authorization", public_keys=pub_keys)

    # 3. Legitimate `svc-patient-v1` service token rejected when endpoint requires caller `gateway`
    legit_pat_tok = mint_service_token(
        caller_service="patient",
        target_service="authorization",
        private_key=pat_priv,
        kid="svc-patient-v1",
    )
    with pytest.raises(ForbiddenException) as gw_exc:
        verify_service_token(
            legit_pat_tok,
            target_service="authorization",
            public_keys=pub_keys,
            expected_caller_service="gateway",
        )
    assert gw_exc.value.error_code == "CALLER_SERVICE_UNTRUSTED"

    # 4. Valid signature with unauthorized / unbound `kid` rejected!
    rogue_tok = mint_service_token(
        caller_service="gateway",
        target_service="authorization",
        private_key=rogue_priv,
        kid="rogue-unbound-key",
    )
    with pytest.raises(UnauthenticatedException):
        verify_service_token(rogue_tok, target_service="authorization", public_keys=pub_keys)

    # 5. `svc-emr-v1` cannot mint `X-Resource-Assertion` claiming `owner_service="patient"`!
    forged_res = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-1",
        tenant_id=uuid4(),
        owner_user_id=uuid4(),
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=emr_priv,
        kid="svc-emr-v1",
    )
    with pytest.raises(ForbiddenException) as res_exc:
        verify_resource_assertion(forged_res, public_keys=pub_keys, expected_owner_service="patient")
    assert res_exc.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"

    # 6. `svc-gateway-v1` is forbidden from minting `resource_assertion` tokens!
    gw_forged_res = mint_resource_assertion(
        owner_service="gateway",
        resource_type="patient_record",
        resource_id="pat-1",
        tenant_id=uuid4(),
        owner_user_id=uuid4(),
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=gw_priv,
        kid="svc-gateway-v1",
    )
    with pytest.raises(ForbiddenException) as gw_res_exc:
        verify_resource_assertion(gw_forged_res, public_keys=pub_keys)
    assert gw_res_exc.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"

    # 7. Spoofed actor assertion where `svc-patient-v1` tries to claim `service_name="gateway"` -> rejected!
    actor_sample = ActorContext(actor_type="user", user_id=uuid4(), session_id=uuid4(), tenant_id=uuid4())
    spoof_actor = mint_actor_assertion(
        actor_sample,
        target_service="authorization",
        private_key=pat_priv,
        kid="svc-patient-v1",
        signer_service="gateway",
    )
    with pytest.raises(UnauthenticatedException):
        verify_actor_assertion(spoof_actor, target_service="authorization", public_keys=pub_keys)


def test_d2_resource_assertion_missing_required_claims_fail_closed() -> None:
    """D2: Missing caller_service, permission, resource_id, or tenant_id must fail closed."""
    pat_priv_pem, _ = generate_ed25519_keypair()
    pat_priv = load_ed25519_private_key(pat_priv_pem)
    pub_keys = {"svc-patient-v1": pat_priv.public_key()}
    tid = uuid4()

    for kwargs in (
        {"caller_service": None, "permission": "patient:record:read", "resource_id": "p1", "tenant_id": tid},
        {"caller_service": "emr", "permission": None, "resource_id": "p1", "tenant_id": tid},
        {"caller_service": "emr", "permission": "patient:record:read", "resource_id": None, "tenant_id": tid},
        {"caller_service": "emr", "permission": "patient:record:read", "resource_id": "  ", "tenant_id": tid},
        {"caller_service": "emr", "permission": "patient:record:read", "resource_id": "p1", "tenant_id": None},
    ):
        tok = mint_resource_assertion(
            owner_service="patient",
            resource_type="patient_record",
            private_key=pat_priv,
            kid="svc-patient-v1",
            **kwargs,
        )
        with pytest.raises(ForbiddenException) as exc:
            verify_resource_assertion(
                tok,
                public_keys=pub_keys,
                expected_owner_service="patient",
                expected_caller_service="emr",
            )
        assert exc.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"


@pytest.mark.asyncio
async def test_d5_dead_letter_metadata_and_dlx_fallback() -> None:
    """D5 unit: failed/malformed messages publish rich DLQ headers to DLX before ack, falling back to nack on DLX error."""
    settings = TestingSettings()
    mq = RabbitMQManager(settings)
    mq._dlx_exchange = MagicMock()
    mq._dlx_exchange.publish = AsyncMock()
    mq._channel = MagicMock()
    mq._channel.default_exchange = MagicMock()
    mq._channel.default_exchange.publish = AsyncMock()

    # 1) Malformed JSON goes straight to DLX with diagnostic headers before ack
    bad_msg = MagicMock()
    bad_msg.body = b"{bad-json"
    bad_msg.headers = {}
    bad_msg.message_id = "msg-bad-1"
    bad_msg.correlation_id = "corr-bad-1"
    bad_msg.content_type = "application/json"
    bad_msg.type = "unknown"
    bad_msg.routing_key = "auth.user.status_changed.v1"
    bad_msg.ack = AsyncMock()
    bad_msg.nack = AsyncMock()

    await mq.handle_incoming_message(bad_msg, AsyncMock(), retry_queue_name="authorization.domain_events")
    bad_msg.ack.assert_awaited_once()
    bad_msg.nack.assert_not_awaited()
    dlx_call = mq._dlx_exchange.publish.await_args
    assert dlx_call.kwargs["routing_key"] == "authorization.domain_events.dlq"
    dlq_headers = dlx_call.args[0].headers
    assert dlq_headers["x-dlq-reason"] == "malformed_payload"
    assert dlq_headers["x-dlq-error-type"] == "JSONDecodeError"
    assert dlq_headers["x-dlq-attempts"] == 1
    assert dlq_headers["x-dlq-total-attempts"] == 1
    assert dlq_headers["x-dlq-source-queue"] == "authorization.domain_events"
    assert "x-dlq-failed-at" in dlq_headers

    # 2) Exhausted retries (`x-retry-count=2`, `max_retries=3`) publish max_retries_exceeded metadata
    mq._dlx_exchange.publish.reset_mock()
    env = EventEnvelope(
        event_name="tenant.membership.revoked.v1",
        source_service="tenant",
        payload={"tenant_id": str(uuid4()), "user_id": str(uuid4())},
    )
    exhausted_msg = MagicMock()
    exhausted_msg.body = env.model_dump_json().encode("utf-8")
    exhausted_msg.headers = {"x-retry-count": 2}
    exhausted_msg.message_id = str(env.event_id)
    exhausted_msg.correlation_id = None
    exhausted_msg.content_type = "application/json"
    exhausted_msg.type = env.event_name
    exhausted_msg.routing_key = env.event_name
    exhausted_msg.ack = AsyncMock()
    exhausted_msg.nack = AsyncMock()

    await mq.handle_incoming_message(
        exhausted_msg,
        AsyncMock(side_effect=RuntimeError("redis down")),
        max_retries=3,
        retry_queue_name="authorization.domain_events",
    )
    exhausted_msg.ack.assert_awaited_once()
    exhausted_call = mq._dlx_exchange.publish.await_args
    assert exhausted_call.kwargs["routing_key"] == "authorization.domain_events.dlq"
    assert exhausted_call.args[0].headers["x-dlq-reason"] == "max_retries_exceeded"
    assert exhausted_call.args[0].headers["x-dlq-error-type"] == "RuntimeError"
    assert exhausted_call.args[0].headers["x-dlq-attempts"] == 3

    # 3) If DLX publish raises AMQPError, direct default_exchange fallback preserves x-dlq-* metadata onto `<queue>.dlq`
    from aio_pika.exceptions import AMQPError

    mq._dlx_exchange.publish = AsyncMock(side_effect=AMQPError("dlx down"))
    mq._channel.is_closed = False
    mq._channel.declare_queue = AsyncMock()
    mq._channel.default_exchange.publish = AsyncMock()
    direct_msg = MagicMock()
    direct_msg.body = b"{bad"
    direct_msg.headers = {}
    direct_msg.ack = AsyncMock()
    direct_msg.nack = AsyncMock()
    await mq.handle_incoming_message(direct_msg, AsyncMock(), retry_queue_name="authorization.domain_events")
    direct_msg.ack.assert_awaited_once()
    direct_msg.nack.assert_not_awaited()
    mq._channel.default_exchange.publish.assert_awaited_once()
    assert mq._channel.default_exchange.publish.await_args.kwargs["routing_key"] == "authorization.domain_events.dlq"

    # 4) If BOTH DLX publish AND direct DLQ fallback fail, message MUST be nack(requeue=True) & raise (never silently dropped)
    mq._channel.default_exchange.publish = AsyncMock(side_effect=AMQPError("broker channel failed"))
    fallback_msg = MagicMock()
    fallback_msg.body = b"{bad"
    fallback_msg.headers = {}
    fallback_msg.ack = AsyncMock()
    fallback_msg.nack = AsyncMock()
    with pytest.raises(ConnectionError):
        await mq.handle_incoming_message(fallback_msg, AsyncMock(), retry_queue_name="authorization.domain_events")
    fallback_msg.ack.assert_not_awaited()
    fallback_msg.nack.assert_awaited_once_with(requeue=True)


@pytest.mark.asyncio
async def test_d5_replay_dlq_confirm_before_ack_and_nack_on_failure() -> None:
    """D5 unit: `replay_dlq` confirms publish to work queue BEFORE acking DLQ item, and nacks(requeue=True) on error."""
    settings = TestingSettings()
    mq = RabbitMQManager(settings)
    call_order: list[str] = []

    async def _ack() -> None:
        call_order.append("ack")

    async def _pub(*args: object, **kwargs: object) -> None:
        call_order.append("publish")

    dlq_msg = MagicMock()
    dlq_msg.body = b'{"event_name":"test"}'
    dlq_msg.headers = {"x-retry-count": 3, "x-dlq-reason": "max_retries_exceeded"}
    dlq_msg.content_type = "application/json"
    dlq_msg.message_id = "evt-1"
    dlq_msg.correlation_id = "corr-1"
    dlq_msg.type = "test"
    dlq_msg.ack = AsyncMock(side_effect=_ack)
    dlq_msg.nack = AsyncMock()

    dlq_queue = MagicMock()
    dlq_queue.get = AsyncMock(side_effect=[dlq_msg, None])
    quarantine_q = MagicMock()
    quarantine_q.bind = AsyncMock()
    mq._exchange = MagicMock()
    mq._dlx_exchange = MagicMock()
    mq._dlx_exchange.publish = AsyncMock()
    mq._channel = MagicMock()
    mq._channel.declare_queue = AsyncMock(side_effect=[dlq_queue, quarantine_q, MagicMock()])
    mq._channel.default_exchange = MagicMock()
    mq._channel.default_exchange.publish = AsyncMock(side_effect=_pub)

    res = await mq.replay_dlq("authorization.unit_test_dlq", max_messages=10, reset_retry_count=True)
    assert res == {"replayed": 1, "quarantined": 0, "failed": 0}
    assert call_order == ["publish", "ack"]
    pub_call = mq._channel.default_exchange.publish.await_args
    assert pub_call.kwargs["routing_key"] == "authorization.unit_test_dlq"
    replayed_headers = pub_call.args[0].headers
    assert replayed_headers["x-retry-count"] == 0
    assert replayed_headers["x-dlq-replay-count"] == 1
    assert "x-dlq-replayed-at" in replayed_headers
    dlq_msg.ack.assert_awaited_once()
    dlq_msg.nack.assert_not_awaited()

    # Failure during publish -> nack(requeue=True) and ack NOT called
    fail_msg = MagicMock()
    fail_msg.body = b"{}"
    fail_msg.headers = {"x-retry-count": 3}
    fail_msg.content_type = "application/json"
    fail_msg.message_id = "evt-2"
    fail_msg.correlation_id = None
    fail_msg.type = "test"
    fail_msg.ack = AsyncMock()
    fail_msg.nack = AsyncMock()
    dlq_queue.get = AsyncMock(side_effect=[fail_msg, None])
    mq._channel.declare_queue = AsyncMock(side_effect=[dlq_queue, quarantine_q, MagicMock()])
    mq._channel.default_exchange.publish = AsyncMock(side_effect=RuntimeError("publish failed"))

    fail_res = await mq.replay_dlq("authorization.domain_events", max_messages=10)
    assert fail_res == {"replayed": 0, "quarantined": 0, "failed": 1}
    fail_msg.ack.assert_not_awaited()
    fail_msg.nack.assert_awaited_once_with(requeue=True)


@pytest.mark.asyncio
async def test_d5_poison_replay_limit_and_malformed_quarantine() -> None:
    """C1 / D1 unit: Reject `.dlq` target, quarantine `malformed_payload`, and block unbounded replay loops."""
    settings = TestingSettings(RABBITMQ_MAX_DLQ_REPLAYS=2)
    mq = RabbitMQManager(settings)
    with pytest.raises(ValueError):
        await mq.replay_dlq("authorization.domain_events.dlq")

    malformed_msg = MagicMock()
    malformed_msg.body = b"{bad"
    malformed_msg.headers = {"x-dlq-reason": "malformed_payload"}
    malformed_msg.content_type = "application/json"
    malformed_msg.message_id = "bad-1"
    malformed_msg.correlation_id = None
    malformed_msg.type = "unknown"
    malformed_msg.ack = AsyncMock()
    malformed_msg.nack = AsyncMock()

    exhausted_replay_msg = MagicMock()
    exhausted_replay_msg.body = b'{"event_name":"auth.login.succeeded.v1"}'
    exhausted_replay_msg.headers = {"x-dlq-reason": "max_retries_exceeded", "x-dlq-replay-count": 2}
    exhausted_replay_msg.content_type = "application/json"
    exhausted_replay_msg.message_id = "poison-1"
    exhausted_replay_msg.correlation_id = None
    exhausted_replay_msg.type = "auth.login.succeeded.v1"
    exhausted_replay_msg.ack = AsyncMock()
    exhausted_replay_msg.nack = AsyncMock()

    dlq_queue = MagicMock()
    dlq_queue.get = AsyncMock(side_effect=[malformed_msg, exhausted_replay_msg, None])
    quarantine_q = MagicMock()
    quarantine_q.bind = AsyncMock()
    mq._exchange = MagicMock()
    mq._dlx_exchange = MagicMock()
    mq._dlx_exchange.publish = AsyncMock()
    mq._channel = MagicMock()
    mq._channel.declare_queue = AsyncMock(return_value=quarantine_q)
    mq._channel.declare_queue.side_effect = [dlq_queue, quarantine_q, MagicMock(), quarantine_q, quarantine_q]
    mq._channel.default_exchange = MagicMock()
    mq._channel.default_exchange.publish = AsyncMock()

    res = await mq.replay_dlq("authorization.domain_events", max_messages=10)
    assert res == {"replayed": 0, "quarantined": 2, "failed": 0}
    mq._channel.default_exchange.publish.assert_not_awaited()
    assert mq._dlx_exchange.publish.await_count == 2
    assert mq._dlx_exchange.publish.await_args_list[0].args[0].headers["x-dlq-quarantine-reason"] == "malformed_payload_unreplayable"
    assert mq._dlx_exchange.publish.await_args_list[1].args[0].headers["x-dlq-quarantine-reason"] == "max_replays_exceeded"
    malformed_msg.ack.assert_awaited_once()
    exhausted_replay_msg.ack.assert_awaited_once()

    # Defense-in-depth at consumer boundary: crafted x-dlq-replay-count > limit goes straight to quarantine
    mq._dlx_exchange.publish.reset_mock()
    handler = AsyncMock()
    env = EventEnvelope(event_name="auth.login.succeeded.v1", source_service="auth", payload={"user_id": str(uuid4())})
    loop_msg = MagicMock()
    loop_msg.body = env.model_dump_json().encode("utf-8")
    loop_msg.headers = {"x-dlq-replay-count": 3}
    loop_msg.content_type = "application/json"
    loop_msg.message_id = str(env.event_id)
    loop_msg.correlation_id = None
    loop_msg.type = env.event_name
    loop_msg.ack = AsyncMock()
    mq._channel.declare_queue = AsyncMock(return_value=quarantine_q)
    await mq.handle_incoming_message(loop_msg, handler, retry_queue_name="authorization.domain_events")
    handler.assert_not_awaited()
    loop_msg.ack.assert_awaited_once()
    assert mq._dlx_exchange.publish.await_args.kwargs["routing_key"] == "authorization.domain_events.dlq.quarantine"


@pytest.mark.asyncio
async def test_r3_dlq_header_counter_parsing_and_tamper_quarantine() -> None:
    """Round 3 Finding 1: Strict counter parsing & safe quarantine of negative/non-int/bool/None/huge DLQ headers."""
    from common.rabbitmq import parse_message_counter

    assert parse_message_counter(None, "x-dlq-replay-count") == (0, None)
    assert parse_message_counter({"x-dlq-replay-count": 2}, "x-dlq-replay-count") == (2, None)
    assert parse_message_counter({"x-dlq-replay-count": "3"}, "x-dlq-replay-count") == (3, None)
    for bad_val in (-5, "-1", "abc", "", None, True, False, 1.5, [], 1_000_001, "²", "³", "٠", "⅕", "１２"):
        val, err = parse_message_counter({"x-dlq-replay-count": bad_val}, "x-dlq-replay-count")
        assert val == 0 and err is not None, f"Expected rejection for {bad_val!r}"

    settings = TestingSettings(RABBITMQ_MAX_DLQ_REPLAYS=2)
    mq = RabbitMQManager(settings)
    mq._exchange = MagicMock()
    mq._dlx_exchange = MagicMock()
    mq._dlx_exchange.publish = AsyncMock()
    mq._channel = MagicMock()
    mq._channel.is_closed = False
    mq._channel.default_exchange = MagicMock()
    mq._channel.default_exchange.publish = AsyncMock()
    quarantine_q = MagicMock()
    quarantine_q.bind = AsyncMock()

    tampered_msgs = []
    for idx, hdr in enumerate(
        (
            {"x-dlq-replay-count": -5},
            {"x-dlq-replay-count": "abc"},
            {"x-dlq-replay-count": None},
            {"x-dlq-replay-count": True},
            {"x-dlq-replay-count": 2_500_000},
            {"x-retry-count": -1},
            {"x-dlq-total-attempts": "NaN"},
        )
    ):
        m = MagicMock()
        m.body = b'{"event_name":"auth.user.status_changed.v1"}'
        m.headers = hdr
        m.content_type = "application/json"
        m.message_id = f"tamper-{idx}"
        m.correlation_id = None
        m.type = "auth.user.status_changed.v1"
        m.ack = AsyncMock()
        m.nack = AsyncMock()
        tampered_msgs.append(m)

    dlq_queue = MagicMock()
    dlq_queue.get = AsyncMock(side_effect=[*tampered_msgs, None])
    mq._channel.declare_queue = AsyncMock(return_value=dlq_queue)
    # replay_dlq declares: dlq, quarantine, main_queue, then 1 quarantine per tampered message
    mq._channel.declare_queue.side_effect = [dlq_queue, quarantine_q, MagicMock(), *[quarantine_q] * len(tampered_msgs)]

    res = await mq.replay_dlq("authorization.domain_events", max_messages=20)
    assert res == {"replayed": 0, "quarantined": 7, "failed": 0}
    mq._channel.default_exchange.publish.assert_not_awaited()
    assert mq._dlx_exchange.publish.await_count == 7
    for m in tampered_msgs:
        m.ack.assert_awaited_once()
        m.nack.assert_not_awaited()

    # Incoming consumer boundary: malformed/negative counters are quarantined without calling handler or crashing
    mq._dlx_exchange.publish.reset_mock()
    mq._channel.declare_queue = AsyncMock(return_value=quarantine_q)
    handler = AsyncMock()
    env = EventEnvelope(event_name="auth.user.status_changed.v1", source_service="auth", payload={"user_id": str(uuid4())})
    for bad_hdr in ({"x-dlq-replay-count": "abc"}, {"x-dlq-replay-count": -3}, {"x-retry-count": True}, {"x-dlq-replay-count": None}):
        msg = MagicMock()
        msg.body = env.model_dump_json().encode("utf-8")
        msg.headers = bad_hdr
        msg.content_type = "application/json"
        msg.message_id = str(env.event_id)
        msg.correlation_id = None
        msg.type = env.event_name
        msg.ack = AsyncMock()
        msg.nack = AsyncMock()
        await mq.handle_incoming_message(msg, handler, retry_queue_name="authorization.domain_events")
        msg.ack.assert_awaited_once()
    handler.assert_not_awaited()

    # Quarantine broker failure during incoming validation -> nack(requeue=True) & raises (never silently drops!)
    from aio_pika.exceptions import AMQPError

    mq._dlx_exchange.publish = AsyncMock(side_effect=AMQPError("dlx down"))
    mq._channel.default_exchange.publish = AsyncMock(side_effect=AMQPError("channel down"))
    recover_msg = MagicMock()
    recover_msg.body = env.model_dump_json().encode("utf-8")
    recover_msg.headers = {"x-dlq-replay-count": "abc"}
    recover_msg.ack = AsyncMock()
    recover_msg.nack = AsyncMock()
    with pytest.raises(ConnectionError):
        await mq.handle_incoming_message(recover_msg, handler, retry_queue_name="authorization.domain_events")
    recover_msg.ack.assert_not_awaited()
    recover_msg.nack.assert_awaited_once_with(requeue=True)


@pytest.mark.asyncio
async def test_task4_dlq_replay_crash_window_and_concurrent_replica_cap() -> None:
    """Task 4 unit: Repeated publish-before-ACK crashes and concurrent replicas cannot bypass RABBITMQ_MAX_DLQ_REPLAYS."""

    class _SharedTracker:
        def __init__(self) -> None:
            self.counts: dict[tuple[str, str], int] = {}
            self.quarantined: set[tuple[str, str]] = set()

        async def claim_replay_slot(
            self,
            *,
            queue_name: str,
            message_key: str,
            header_replay_count: int,
            replay_limit: int,
        ) -> DlqReplayClaim:
            key = (queue_name, message_key)
            eff = max(self.counts.get(key, 0), header_replay_count)
            if key in self.quarantined or eff >= replay_limit:
                self.counts[key] = eff
                self.quarantined.add(key)
                return DlqReplayClaim(allowed=False, next_replay_count=eff, reason="max_replays_exceeded")
            nxt = eff + 1
            self.counts[key] = nxt
            return DlqReplayClaim(allowed=True, next_replay_count=nxt)

        async def mark_quarantined(
            self,
            *,
            queue_name: str,
            message_key: str,
            reason: str,
            min_replay_count: int,
        ) -> None:
            key = (queue_name, message_key)
            self.counts[key] = max(self.counts.get(key, 0), min_replay_count)
            self.quarantined.add(key)

    tracker = _SharedTracker()
    settings = TestingSettings(RABBITMQ_MAX_DLQ_REPLAYS=2)
    eid = str(uuid4())
    body = json.dumps({"event_id": eid, "event_name": "tenant.membership.revoked.v1"}).encode("utf-8")

    # Two distinct RabbitMQManager instances simulating two replicas sharing durable tracker
    rep_a = RabbitMQManager(settings, replay_tracker=tracker)
    rep_b = RabbitMQManager(settings, replay_tracker=tracker)
    for rep in (rep_a, rep_b):
        rep._exchange = MagicMock()
        rep._dlx_exchange = MagicMock()
        rep._dlx_exchange.publish = AsyncMock()
        rep._channel = MagicMock()
        rep._channel.default_exchange = MagicMock()
        rep._channel.default_exchange.publish = AsyncMock()

    def _make_redelivered_msg(*, crash_on_ack: bool) -> MagicMock:
        m = MagicMock()
        m.body = body
        m.headers = {"x-dlq-reason": "max_retries_exceeded"}  # old replay counter = 0!
        m.content_type = "application/json"
        m.message_id = eid
        m.correlation_id = None
        m.type = "tenant.membership.revoked.v1"
        m.ack = AsyncMock(side_effect=ConnectionError("crash before ACK")) if crash_on_ack else AsyncMock()
        m.nack = AsyncMock()
        return m

    quarantine_q = MagicMock()
    quarantine_q.bind = AsyncMock()

    # Attempt 1 on Replica A: publishes (count=1), then crashes before ACK -> nacked & redelivered with count=0
    m1 = _make_redelivered_msg(crash_on_ack=True)
    dlq1 = MagicMock()
    dlq1.get = AsyncMock(side_effect=[m1, None])
    rep_a._channel.declare_queue = AsyncMock(side_effect=[dlq1, quarantine_q, MagicMock()])
    r1 = await rep_a.replay_dlq("authorization.domain_events", max_messages=10)
    assert r1 == {"replayed": 0, "quarantined": 0, "failed": 1}
    assert rep_a._channel.default_exchange.publish.await_count == 1
    assert rep_a._channel.default_exchange.publish.await_args.args[0].headers["x-dlq-replay-count"] == 1
    m1.nack.assert_awaited_once_with(requeue=True)

    # Attempt 2 on Replica B (redelivery still has header=0): publishes (count=2), crashes before ACK
    m2 = _make_redelivered_msg(crash_on_ack=True)
    dlq2 = MagicMock()
    dlq2.get = AsyncMock(side_effect=[m2, None])
    rep_b._channel.declare_queue = AsyncMock(side_effect=[dlq2, quarantine_q, MagicMock()])
    r2 = await rep_b.replay_dlq("authorization.domain_events", max_messages=10)
    assert r2 == {"replayed": 0, "quarantined": 0, "failed": 1}
    assert rep_b._channel.default_exchange.publish.await_count == 1
    assert rep_b._channel.default_exchange.publish.await_args.args[0].headers["x-dlq-replay-count"] == 2
    m2.nack.assert_awaited_once_with(requeue=True)

    # Attempt 3 on Replica A (redelivery STILL has old header=0): cap reached -> MUST quarantine, NOT publish!
    m3 = _make_redelivered_msg(crash_on_ack=False)
    dlq3 = MagicMock()
    dlq3.get = AsyncMock(side_effect=[m3, None])
    rep_a._channel.default_exchange.publish.reset_mock()
    rep_a._channel.declare_queue = AsyncMock(side_effect=[dlq3, quarantine_q, MagicMock(), quarantine_q])
    r3 = await rep_a.replay_dlq("authorization.domain_events", max_messages=10)
    assert r3 == {"replayed": 0, "quarantined": 1, "failed": 0}
    rep_a._channel.default_exchange.publish.assert_not_awaited()
    assert rep_a._dlx_exchange.publish.await_count == 1
    assert rep_a._dlx_exchange.publish.await_args.args[0].headers["x-dlq-quarantine-reason"] == "max_replays_exceeded"
    m3.ack.assert_awaited_once()
    assert derive_dlq_message_key(m3) == f"event:{eid}"


@pytest.mark.asyncio
async def test_prepublish_crash_exhausts_replay_budget_to_quarantine_unit() -> None:
    """Section 1/4 unit: Repeated crashes AFTER durable claim commit and BEFORE publish reach quarantine with 0 work publishes."""

    class _Tracker:
        def __init__(self) -> None:
            self.counts: dict[tuple[str, str], int] = {}
            self.quarantined: set[tuple[str, str]] = set()

        async def claim_replay_slot(self, *, queue_name: str, message_key: str, header_replay_count: int, replay_limit: int) -> DlqReplayClaim:
            key = (queue_name, message_key)
            eff = max(self.counts.get(key, 0), header_replay_count)
            if key in self.quarantined or eff >= replay_limit:
                self.counts[key] = eff
                self.quarantined.add(key)
                return DlqReplayClaim(allowed=False, next_replay_count=eff, reason="max_replays_exceeded")
            nxt = eff + 1
            self.counts[key] = nxt
            return DlqReplayClaim(allowed=True, next_replay_count=nxt)

        async def mark_quarantined(self, *, queue_name: str, message_key: str, reason: str, min_replay_count: int) -> None:
            key = (queue_name, message_key)
            self.counts[key] = max(self.counts.get(key, 0), min_replay_count)
            self.quarantined.add(key)

    tracker = _Tracker()
    mq = RabbitMQManager(TestingSettings(RABBITMQ_MAX_DLQ_REPLAYS=2), replay_tracker=tracker)
    mq._exchange = MagicMock()
    mq._dlx_exchange = MagicMock()
    mq._dlx_exchange.publish = AsyncMock()
    mq._channel = MagicMock()
    mq._channel.default_exchange = MagicMock()
    mq._channel.default_exchange.publish = AsyncMock(side_effect=ConnectionError("crash before publish"))
    quarantine_q = MagicMock()
    quarantine_q.bind = AsyncMock()

    eid = str(uuid4())
    body = json.dumps({"event_id": eid, "event_name": "tenant.membership.revoked.v1"}).encode("utf-8")

    def _msg():
        m = MagicMock()
        m.body = body
        m.headers = {"x-dlq-reason": "max_retries_exceeded"}
        m.content_type = "application/json"
        m.message_id = eid
        m.correlation_id = "corr-pre"
        m.type = "tenant.membership.revoked.v1"
        m.ack = AsyncMock()
        m.nack = AsyncMock()
        return m

    for _ in range(2):
        m = _msg()
        dlq = MagicMock()
        dlq.get = AsyncMock(side_effect=[m, None])
        mq._channel.declare_queue = AsyncMock(side_effect=[dlq, quarantine_q, MagicMock()])
        res = await mq.replay_dlq("authorization.domain_events", max_messages=10)
        assert res == {"replayed": 0, "quarantined": 0, "failed": 1}
        m.ack.assert_not_awaited()
        m.nack.assert_awaited_once_with(requeue=True)

    # Attempt 3 sees durable cap exhausted -> quarantines with 0 successful work-queue publications
    mq._channel.default_exchange.publish = AsyncMock()
    m_final = _msg()
    dlq_final = MagicMock()
    dlq_final.get = AsyncMock(side_effect=[m_final, None])
    mq._channel.declare_queue = AsyncMock(side_effect=[dlq_final, quarantine_q, MagicMock(), quarantine_q])
    res_q = await mq.replay_dlq("authorization.domain_events", max_messages=10)
    assert res_q == {"replayed": 0, "quarantined": 1, "failed": 0}
    mq._channel.default_exchange.publish.assert_not_awaited()
    assert mq._dlx_exchange.publish.await_count == 1
    assert mq._dlx_exchange.publish.await_args.args[0].headers["x-dlq-quarantine-reason"] == "max_replays_exceeded"
    m_final.ack.assert_awaited_once()





