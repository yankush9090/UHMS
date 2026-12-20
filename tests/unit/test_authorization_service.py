"""Unit tests for ABAC AST validator/evaluator, trust registry, batch caps, and Tenant rollout."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError

from common.authorization import AuthorizationClient, ResourceContext
from common.exceptions import ForbiddenException, ServiceUnavailableException, ValidationException
from common.security import generate_ed25519_keypair, load_ed25519_private_key, mint_resource_assertion
from services.authorization.abac_engine import evaluate_abac_ast, permission_matches_pattern, validate_abac_ast
from services.authorization.config import AuthorizationSettings
from services.authorization.schemas import (
    BatchEvaluateItem,
    BatchEvaluateRequest,
    EvaluateResourceInput,
    EvaluateSubjectInput,
)
from services.authorization.service import AuthorizationService
from services.tenant.config import TenantSettings
from services.tenant.models import Hospital, MembershipStatus, TenantMembership, TenantStatus
from services.tenant.service import TenantService
from shared.context import ActorContext

pytestmark = pytest.mark.unit


def test_abac_ast_validation_depth_nodes_and_operators() -> None:
    ast = {
        "all": [
            {"eq": ["resource.tenant_id", "subject.tenant_id"]},
            {"in": ["context.client_ip_zone", ["internal", "vpn"]]},
            {"gte": ["context.hour_of_day", 6]},
        ]
    }
    validate_abac_ast(ast)
    env = {
        "subject": {"tenant_id": "t1"},
        "resource": {"tenant_id": "t1"},
        "context": {"client_ip_zone": "internal", "hour_of_day": 14},
    }
    assert evaluate_abac_ast(ast, env) is True
    assert evaluate_abac_ast(ast, {**env, "context": {"client_ip_zone": "public", "hour_of_day": 14}}) is False

    # Disallowed operator rejected
    with pytest.raises(ValidationException):
        validate_abac_ast({"eval": ["context.x", "1"]})

    # Excessive nesting depth rejected
    deep: dict = {"eq": ["subject.a", 1]}
    for _ in range(8):
        deep = {"not": deep}
    with pytest.raises(ValidationException):
        validate_abac_ast(deep)

    # Permission wildcard pattern matching
    assert permission_matches_pattern("patient:record:read", "patient:*:*") is True
    assert permission_matches_pattern("patient:record:export", "patient:record:read") is False


def test_batch_evaluate_schema_enforces_max_50_items() -> None:
    uid = uuid4()
    items = [BatchEvaluateItem(action="patient:record:read") for _ in range(51)]
    with pytest.raises(ValidationError):
        BatchEvaluateRequest(subject=EvaluateSubjectInput(user_id=uid), items=items)


def test_blocker_c_resource_attribute_authority_enforced() -> None:
    pat_priv_pem, pat_pub_pem = generate_ed25519_keypair()
    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="authorization",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=json.dumps({"svc-patient-v1": pat_pub_pem}),
    )
    svc = AuthorizationService(settings=cfg, redis_manager=MagicMock(), internal_db_manager=MagicMock())

    tid = uuid4()
    uid = uuid4()
    res = EvaluateResourceInput(
        type="patient_record",
        id="pat-42",
        tenant_id=tid,
        owner_user_id=uid,
        classification="restricted",
    )

    # 1. Cross-service caller (`emr`) WITHOUT X-Resource-Assertion -> 403 ATTRIBUTE_AUTHORITY_DENIED
    emr_caller = ActorContext(actor_type="service", service_name="emr", tenant_id=tid, user_id=uid)
    with pytest.raises(ForbiddenException) as exc1:
        svc._validate_caller_authority(
            caller=emr_caller,
            permission_code="patient:record:read",
            resource=res,
            resource_assertion_token=None,
        )
    assert exc1.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"

    # 2. Cross-service caller (`emr`) WITH valid signed assertion from `patient` -> allowed
    valid_res_assertion = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-42",
        tenant_id=tid,
        owner_user_id=uid,
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=load_ed25519_private_key(pat_priv_pem),
        kid="svc-patient-v1",
    )
    svc._validate_caller_authority(
        caller=emr_caller,
        permission_code="patient:record:read",
        resource=res,
        resource_assertion_token=f"Bearer {valid_res_assertion}",
    )

    # 3. Cross-service unauthorized namespace (`billing` requesting `emr:clinical_note:approve`) -> 403 NAMESPACE_AUTHORITY_DENIED
    billing_caller = ActorContext(actor_type="service", service_name="billing", tenant_id=tid, user_id=uid)
    with pytest.raises(ForbiddenException) as exc2:
        svc._validate_caller_authority(
            caller=billing_caller,
            permission_code="emr:clinical_note:approve",
            resource=None,
            resource_assertion_token=None,
        )
    assert exc2.value.error_code == "NAMESPACE_AUTHORITY_DENIED"


@pytest.mark.asyncio
async def test_tenant_pdp_strict_never_falls_back_to_bootstrap_owner_on_outage() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="tenant",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        AUTHZ_ENFORCEMENT_MODE="pdp_strict",
        SERVICE_PRIVATE_KEY_PEM=priv_pem,
        TENANT_JWT_PRIVATE_KEY_PEM=priv_pem,
    )
    # Broken Authorization transport -> httpx.ConnectError inside AuthorizationClient
    def broken_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Authorization down")

    client = AuthorizationClient(
        authorization_service_url="http://authorization-service:8000",
        caller_service="tenant",
        service_private_key=load_ed25519_private_key(priv_pem),
        service_key_id="svc-tenant-v1",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(broken_handler)),
    )
    tsvc = TenantService(cfg, authorization_client=client)

    tid = uuid4()
    uid = uuid4()
    hospital = Hospital(
        id=tid,
        code="HOSP-1",
        name="H",
        legal_name="H",
        status=TenantStatus.ACTIVE,
        timezone="UTC",
        country_code="IN",
        currency_code="INR",
        subscription_tier="enterprise",
        max_branches=10,
        max_users=100,
    )
    # Even though caller HAS is_bootstrap_owner=True, strict mode MUST fail closed with 503!
    membership = TenantMembership(
        id=uuid4(),
        tenant_id=tid,
        user_id=uid,
        status=MembershipStatus.ACTIVE,
        all_branches=True,
        is_bootstrap_owner=True,
        membership_version=1,
    )
    fake_db = MagicMock()
    fake_db.scalar = AsyncMock(side_effect=[hospital, membership])
    actor = ActorContext(actor_type="user", user_id=uid, session_id=uuid4(), tenant_id=tid)

    with pytest.raises(ServiceUnavailableException):
        await tsvc._require_active_membership(
            fake_db,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:branch:create",
            resource_type="branch",
        )


def test_c1_d2_resource_assertion_binds_branch_caller_and_permission() -> None:
    pat_priv_pem, pat_pub_pem = generate_ed25519_keypair()
    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="authorization",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=json.dumps({"svc-patient-v1": pat_pub_pem}),
    )
    svc = AuthorizationService(settings=cfg, redis_manager=MagicMock(), internal_db_manager=MagicMock())

    tid = uuid4()
    bid_1 = uuid4()
    bid_2 = uuid4()
    uid = uuid4()
    emr_caller = ActorContext(actor_type="service", service_name="emr", tenant_id=tid, user_id=uid)
    res = EvaluateResourceInput(
        type="patient_record",
        id="pat-42",
        tenant_id=tid,
        branch_id=bid_1,
        owner_user_id=uid,
        classification="restricted",
    )

    # 1. Wrong `caller_service` in assertion -> rejected
    bad_caller_tok = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-42",
        tenant_id=tid,
        branch_id=bid_1,
        owner_user_id=uid,
        classification="restricted",
        caller_service="billing",
        permission="patient:record:read",
        private_key=load_ed25519_private_key(pat_priv_pem),
        kid="svc-patient-v1",
    )
    with pytest.raises(ForbiddenException) as exc1:
        svc._validate_caller_authority(
            caller=emr_caller,
            permission_code="patient:record:read",
            resource=res,
            resource_assertion_token=bad_caller_tok,
        )
    assert exc1.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"

    # 2. Wrong `branch_id` in assertion -> rejected
    bad_branch_tok = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-42",
        tenant_id=tid,
        branch_id=bid_2,
        owner_user_id=uid,
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=load_ed25519_private_key(pat_priv_pem),
        kid="svc-patient-v1",
    )
    with pytest.raises(ForbiddenException) as exc2:
        svc._validate_caller_authority(
            caller=emr_caller,
            permission_code="patient:record:read",
            resource=res,
            resource_assertion_token=bad_branch_tok,
        )
    assert exc2.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"

    # 3. Wrong `permission` in assertion -> rejected
    bad_perm_tok = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-42",
        tenant_id=tid,
        branch_id=bid_1,
        owner_user_id=uid,
        classification="restricted",
        caller_service="emr",
        permission="patient:record:export",
        private_key=load_ed25519_private_key(pat_priv_pem),
        kid="svc-patient-v1",
    )
    with pytest.raises(ForbiddenException) as exc3:
        svc._validate_caller_authority(
            caller=emr_caller,
            permission_code="patient:record:read",
            resource=res,
            resource_assertion_token=bad_perm_tok,
        )
    assert exc3.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"


@pytest.mark.asyncio
async def test_d4_break_glass_denied_when_resource_is_none() -> None:
    from common.exceptions import ConflictException
    from services.authorization.models import Permission
    from services.authorization.schemas import EvaluateRequest
    from services.authorization.service import SubjectSnapshot

    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="authorization",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
    )
    svc = AuthorizationService(settings=cfg, redis_manager=MagicMock(), internal_db_manager=MagicMock())
    tid, uid = uuid4(), uuid4()
    snap = SubjectSnapshot(
        tenant_version=1,
        subject_version=1,
        is_revoked=False,
        is_globally_deactivated=False,
        role_ids=[uuid4()],
        role_codes=["icu_bg_responder"],
        permission_codes=["authorization:break_glass:activate"],
        scoped_grants=[],
        denied_permission_codes=[],
        active_break_glass=[
            {
                "id": str(uuid4()),
                "branch_id": None,
                "target_resource_type": "patient_record",
                "target_resource_id": None,
                "expires_at": "2099-01-01T00:00:00+00:00",
            }
        ],
    )
    svc._get_or_load_snapshot = AsyncMock(return_value=snap)  # type: ignore[method-assign]
    svc._persist_decision_and_audit = AsyncMock()  # type: ignore[method-assign]

    perm_meta = Permission(
        id=uuid4(),
        tenant_id=None,
        code="patient:record:read",
        module="patient",
        resource="patient_record",
        action="read",
        is_inheritable=False,
        is_platform_only=False,
        requires_mfa=False,
        is_sensitive=True,
        break_glass_eligible=True,
    )

    class _EmptyScalars:
        def scalars(self):
            return self

        def all(self):
            return []

    fake_session = MagicMock()
    perm_res = MagicMock()
    perm_res.scalar_one_or_none.return_value = perm_meta
    fake_session.execute = AsyncMock(side_effect=[perm_res, _EmptyScalars()])

    dec = await svc.evaluate_single(
        fake_session,
        caller=ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=uid),
        payload=EvaluateRequest(
            subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
            action="patient:record:read",
            resource=None,
        ),
    )
    assert dec.allowed is False
    assert dec.reason_code == "BREAK_GLASS_RESOURCE_REQUIRED"


@pytest.mark.asyncio
async def test_d4_break_glass_rejects_idless_empty_and_mismatched_resources_and_client() -> None:
    from services.authorization.models import Permission
    from services.authorization.schemas import BreakGlassActivateRequest, EvaluateRequest
    from services.authorization.service import SubjectSnapshot

    with pytest.raises(ValidationError):
        BreakGlassActivateRequest(
            reason_code="EMERG",
            justification="Wildcard resource type attempt should be rejected.",
            target_resource_type="*",
        )

    priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="authorization",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        SERVICE_PRIVATE_KEY_PEM=priv_pem,
    )
    svc = AuthorizationService(settings=cfg, redis_manager=MagicMock(), internal_db_manager=MagicMock())
    tid, other_tid, bid, other_bid, uid = uuid4(), uuid4(), uuid4(), uuid4(), uuid4()
    snap = SubjectSnapshot(
        tenant_version=1,
        subject_version=1,
        is_revoked=False,
        is_globally_deactivated=False,
        role_ids=[uuid4()],
        role_codes=["icu_bg_responder"],
        permission_codes=["authorization:break_glass:activate"],
        scoped_grants=[],
        denied_permission_codes=[],
        active_break_glass=[
            {
                "id": str(uuid4()),
                "branch_id": str(bid),
                "target_resource_type": "patient_record",
                "target_resource_id": "pat-exact",
                "expires_at": "2099-01-01T00:00:00+00:00",
            }
        ],
    )
    svc._get_or_load_snapshot = AsyncMock(return_value=snap)  # type: ignore[method-assign]
    svc._persist_decision_and_audit = AsyncMock()  # type: ignore[method-assign]

    perm_meta = Permission(
        id=uuid4(),
        tenant_id=None,
        code="patient:record:read",
        module="patient",
        resource="patient_record",
        action="read",
        is_inheritable=False,
        is_platform_only=False,
        requires_mfa=False,
        is_sensitive=True,
        break_glass_eligible=True,
    )

    class _EmptyScalars:
        def scalars(self):
            return self

        def all(self):
            return []

    def _mock_sess():
        fs = MagicMock()
        pr = MagicMock()
        pr.scalar_one_or_none.return_value = perm_meta
        fs.execute = AsyncMock(side_effect=[pr, _EmptyScalars()])
        return fs

    caller = ActorContext(actor_type="service", service_name="patient", tenant_id=tid, user_id=uid)

    # ID=None, empty ID, missing resource tenant -> BREAK_GLASS_RESOURCE_REQUIRED
    for bad_res in (
        EvaluateResourceInput(type="patient_record", id=None, tenant_id=tid, branch_id=bid),
        EvaluateResourceInput(type="patient_record", id="   ", tenant_id=tid, branch_id=bid),
        EvaluateResourceInput(type="patient_record", id="pat-exact", tenant_id=None, branch_id=bid),
    ):
        d = await svc.evaluate_single(
            _mock_sess(),
            caller=caller,
            payload=EvaluateRequest(
                subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                action="patient:record:read",
                resource=bad_res,
            ),
        )
        assert d.allowed is False and d.reason_code == "BREAK_GLASS_RESOURCE_REQUIRED"

    # Wrong tenant -> CROSS_TENANT_DENIED
    d_xt = await svc.evaluate_single(
        _mock_sess(),
        caller=caller,
        payload=EvaluateRequest(
            subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
            action="patient:record:read",
            resource=EvaluateResourceInput(type="patient_record", id="pat-exact", tenant_id=other_tid, branch_id=bid),
        ),
    )
    assert d_xt.allowed is False and d_xt.reason_code == "CROSS_TENANT_DENIED"

    # Wrong branch or target ID mismatch -> PERMISSION_DENIED
    for mis_res in (
        EvaluateResourceInput(type="patient_record", id="pat-exact", tenant_id=tid, branch_id=other_bid),
        EvaluateResourceInput(type="patient_record", id="pat-other", tenant_id=tid, branch_id=bid),
    ):
        d_m = await svc.evaluate_single(
            _mock_sess(),
            caller=caller,
            payload=EvaluateRequest(
                subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, amr=["pwd"]),
                action="patient:record:read",
                resource=mis_res,
            ),
        )
        assert d_m.allowed is False and d_m.reason_code == "PERMISSION_DENIED"

    # Verify AuthorizationClient.evaluate(resource=None) sends `"resource": None` (no synthesized ID-less context!)
    captured_body = {}

    def _cap_handler(req: httpx.Request) -> httpx.Response:
        nonlocal captured_body
        captured_body = json.loads(req.content.decode("utf-8"))
        return httpx.Response(200, json={"data": {"allowed": True, "decision": "allow", "reason_code": "RBAC_ALLOW"}})

    ac = AuthorizationClient(
        authorization_service_url="http://authorization-service:8000",
        caller_service="patient",
        service_private_key=load_ed25519_private_key(priv_pem),
        service_key_id="svc-patient-v1",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_cap_handler)),
    )
    await ac.evaluate(actor=ActorContext(actor_type="user", user_id=uid, session_id=uuid4(), tenant_id=tid), action="patient:record:read", resource=None)
    assert captured_body["resource"] is None


@pytest.mark.asyncio
async def test_d2_branch_binding_and_redis_replay_fail_closed() -> None:
    from redis.exceptions import ConnectionError as RedisConnError
    from services.authorization.schemas import EvaluateRequest

    pat_priv_pem, pat_pub_pem = generate_ed25519_keypair()
    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="authorization",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
        SERVICE_PUBLIC_KEYS_JSON=json.dumps({"svc-patient-v1": pat_pub_pem}),
    )
    mock_redis = MagicMock()
    mock_redis.enabled = True
    mock_client = MagicMock()
    mock_client.set = AsyncMock(side_effect=RedisConnError("Redis down"))
    mock_redis.get_client.return_value = mock_client
    svc = AuthorizationService(settings=cfg, redis_manager=mock_redis, internal_db_manager=MagicMock())

    tid, bid, uid = uuid4(), uuid4(), uuid4()
    emr_caller = ActorContext(actor_type="service", service_name="emr", tenant_id=tid, user_id=uid)
    res = EvaluateResourceInput(type="patient_record", id="pat-99", tenant_id=tid, branch_id=bid, classification="restricted")

    # Missing branch_id on assertion when resource is branch-scoped -> 403 ATTRIBUTE_AUTHORITY_DENIED
    no_br_tok = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-99",
        tenant_id=tid,
        branch_id=None,
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=load_ed25519_private_key(pat_priv_pem),
        kid="svc-patient-v1",
    )
    with pytest.raises(ForbiddenException) as exc_br:
        svc._validate_caller_authority(
            caller=emr_caller,
            permission_code="patient:record:read",
            resource=res,
            resource_assertion_token=no_br_tok,
        )
    assert exc_br.value.error_code == "ATTRIBUTE_AUTHORITY_DENIED"

    # Valid branch-bound assertion fails closed 503 when Redis is unavailable for JTI replay check
    ok_tok = mint_resource_assertion(
        owner_service="patient",
        resource_type="patient_record",
        resource_id="pat-99",
        tenant_id=tid,
        branch_id=bid,
        classification="restricted",
        caller_service="emr",
        permission="patient:record:read",
        private_key=load_ed25519_private_key(pat_priv_pem),
        kid="svc-patient-v1",
    )
    with pytest.raises(ServiceUnavailableException) as exc_r:
        await svc.evaluate_single(
            MagicMock(),
            caller=emr_caller,
            payload=EvaluateRequest(
                subject=EvaluateSubjectInput(user_id=uid, tenant_id=tid, branch_id=bid, amr=["pwd"]),
                action="patient:record:read",
                resource=res,
            ),
            resource_assertion_token=ok_tok,
        )
    assert exc_r.value.error_code == "AUTHZ_DEPENDENCY_UNAVAILABLE"


@pytest.mark.asyncio
async def test_c3_shadow_mode_outage_fails_closed_when_querying_rollout() -> None:
    priv_pem, _ = generate_ed25519_keypair()
    cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="tenant",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        AUTHZ_ENFORCEMENT_MODE="bootstrap_only",
        AUTHZ_QUERY_ROLLOUT_STATE=True,
        SERVICE_PRIVATE_KEY_PEM=priv_pem,
        TENANT_JWT_PRIVATE_KEY_PEM=priv_pem,
    )
    client = AuthorizationClient(
        authorization_service_url="http://authorization-service:8000",
        caller_service="tenant",
        service_private_key=load_ed25519_private_key(priv_pem),
        service_key_id="svc-tenant-v1",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ConnectError("down")))),
    )
    tsvc = TenantService(cfg, authorization_client=client)
    tid, uid = uuid4(), uuid4()
    hospital = Hospital(
        id=tid,
        code="HOSP-SHAD",
        name="H",
        legal_name="H",
        status=TenantStatus.ACTIVE,
        timezone="UTC",
        country_code="IN",
        currency_code="INR",
        subscription_tier="enterprise",
        max_branches=10,
        max_users=100,
        authz_enforcement_mode="pdp_shadow_audit",
    )
    membership = TenantMembership(
        id=uuid4(),
        tenant_id=tid,
        user_id=uid,
        status=MembershipStatus.ACTIVE,
        all_branches=True,
        is_bootstrap_owner=True,
        membership_version=1,
    )
    fake_db = MagicMock()
    fake_db.scalar = AsyncMock(side_effect=[hospital, membership])
    actor = ActorContext(actor_type="user", user_id=uid, session_id=uuid4(), tenant_id=tid)
    with pytest.raises(ServiceUnavailableException):
        await tsvc._require_active_membership(fake_db, actor, require_bootstrap_owner=True)


@pytest.mark.asyncio
async def test_c4_role_hierarchy_cycle_and_depth_limit() -> None:
    from common.exceptions import ConflictException
    from services.authorization.models import Role, RoleCategory, RoleHierarchy, RoleStatus

    authz_priv_pem, _ = generate_ed25519_keypair()
    cfg = AuthorizationSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="authorization",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        SERVICE_PRIVATE_KEY_PEM=authz_priv_pem,
    )
    svc = AuthorizationService(settings=cfg, redis_manager=MagicMock(), internal_db_manager=MagicMock())
    tid = uuid4()
    roles = [
        Role(id=uuid4(), tenant_id=tid, code=f"r{i}", name=f"R{i}", role_category=RoleCategory.CUSTOM, status=RoleStatus.ACTIVE)
        for i in range(6)
    ]

    def _exec_for(hier_edges):
        r1 = MagicMock()
        r1.scalars.return_value.all.return_value = roles
        r2 = MagicMock()
        r2.scalars.return_value.all.return_value = hier_edges
        return AsyncMock(side_effect=[r1, r2])

    # 1. Cycle: roles[0] wants parent roles[1], while roles[1] already inherits roles[0] -> 409 ROLE_HIERARCHY_CYCLE
    sess_cycle = MagicMock()
    sess_cycle.execute = _exec_for([RoleHierarchy(tenant_id=tid, child_role_id=roles[1].id, parent_role_id=roles[0].id)])
    with pytest.raises(ConflictException) as cyc_exc:
        await svc._collect_role_hierarchy_ancestors(
            sess_cycle,
            target_role_id=roles[0].id,
            parent_role_ids=[roles[1].id],
            tenant_id=tid,
            max_depth=4,
        )
    assert cyc_exc.value.error_code == "ROLE_HIERARCHY_CYCLE"

    # 2. Depth > 4: roles[5] -> roles[4] -> roles[3] -> roles[2] -> roles[1] -> roles[0] (5 hops) -> 400 ROLE_HIERARCHY_DEPTH_EXCEEDED
    edges_deep = [
        RoleHierarchy(tenant_id=tid, child_role_id=roles[i + 1].id, parent_role_id=roles[i].id)
        for i in range(4)
    ]
    sess_deep = MagicMock()
    sess_deep.execute = _exec_for(edges_deep)
    with pytest.raises(ValidationException) as depth_exc:
        await svc._collect_role_hierarchy_ancestors(
            sess_deep,
            target_role_id=roles[5].id,
            parent_role_ids=[roles[4].id],
            tenant_id=tid,
            max_depth=4,
        )
    assert depth_exc.value.error_code == "ROLE_HIERARCHY_DEPTH_EXCEEDED"


@pytest.mark.asyncio
async def test_c3_tenant_persisted_pdp_strict_survives_restart_under_authz_outage() -> None:
    """Even if env says `bootstrap_only`, persisted `hospital.authz_enforcement_mode='pdp_strict'` fails closed (`503`)."""
    priv_pem, _ = generate_ed25519_keypair()
    cfg = TenantSettings(
        _env_file=None,
        APP_ENV="testing",
        SERVICE_NAME="tenant",
        POSTGRES_USER="u",
        POSTGRES_PASSWORD="p",
        POSTGRES_DB="d",
        AUTHZ_ENFORCEMENT_MODE="bootstrap_only",
        AUTHZ_QUERY_ROLLOUT_STATE=True,
        SERVICE_PRIVATE_KEY_PEM=priv_pem,
        TENANT_JWT_PRIVATE_KEY_PEM=priv_pem,
    )

    def broken_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Authorization down")

    client = AuthorizationClient(
        authorization_service_url="http://authorization-service:8000",
        caller_service="tenant",
        service_private_key=load_ed25519_private_key(priv_pem),
        service_key_id="svc-tenant-v1",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(broken_handler)),
    )
    tsvc = TenantService(cfg, authorization_client=client)
    tid, uid = uuid4(), uuid4()
    hospital = Hospital(
        id=tid,
        code="HOSP-STRICT",
        name="H",
        legal_name="H",
        status=TenantStatus.ACTIVE,
        timezone="UTC",
        country_code="IN",
        currency_code="INR",
        subscription_tier="enterprise",
        max_branches=10,
        max_users=100,
        authz_enforcement_mode="pdp_strict",
    )
    membership = TenantMembership(
        id=uuid4(),
        tenant_id=tid,
        user_id=uid,
        status=MembershipStatus.ACTIVE,
        all_branches=True,
        is_bootstrap_owner=True,
        membership_version=1,
    )
    fake_db = MagicMock()
    fake_db.scalar = AsyncMock(side_effect=[hospital, membership])
    actor = ActorContext(actor_type="user", user_id=uid, session_id=uuid4(), tenant_id=tid)

    with pytest.raises(ServiceUnavailableException):
        await tsvc._require_active_membership(
            fake_db,
            actor,
            require_bootstrap_owner=True,
            required_permission="tenant:branch:create",
            resource_type="branch",
        )
