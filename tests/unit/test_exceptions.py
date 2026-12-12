"""Unit tests for standard exception handling and error response envelopes."""

from __future__ import annotations

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from pydantic import BaseModel
from sqlalchemy.exc import OperationalError

from common.app import create_service_app
from common.exceptions import ExternalServiceException, NotFoundException
from config.config import TestingSettings

pytestmark = pytest.mark.unit


def _create_error_test_client(settings: TestingSettings) -> TestClient:
    router = APIRouter()

    class SampleInput(BaseModel):
        count: int

    @router.post("/validate")
    async def _validate(body: SampleInput) -> dict[str, int]:
        return {"count": body.count}

    @router.get("/not-found")
    async def _not_found() -> None:
        raise NotFoundException("Item missing")

    @router.get("/external-fail")
    async def _external_fail() -> None:
        raise ExternalServiceException("Upstream failed")

    @router.get("/db-fail")
    async def _db_fail() -> None:
        raise OperationalError("SELECT secret_table", {}, Exception("sensitive-db-detail"))

    @router.get("/crash")
    async def _crash() -> None:
        raise RuntimeError("sensitive internal stack trace info")

    app = create_service_app(settings, routers=[router])
    return TestClient(app, raise_server_exceptions=False)


def test_validation_error_returns_standard_envelope(test_settings: TestingSettings) -> None:
    with _create_error_test_client(test_settings) as client:
        resp = client.post(
            "/api/v1/validate",
            json={"count": "not-an-int"},
            headers={"X-Correlation-ID": "err-corr-1"},
        )
    assert resp.status_code == 422
    body = resp.json()
    assert body["success"] is False
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["correlation_id"] == "err-corr-1"
    assert resp.headers["X-Correlation-ID"] == "err-corr-1"


def test_domain_and_external_exceptions_return_consistent_envelopes(
    test_settings: TestingSettings,
) -> None:
    with _create_error_test_client(test_settings) as client:
        r_404 = client.get("/api/v1/not-found")
        assert r_404.status_code == 404
        assert r_404.json()["error"]["code"] == "NOT_FOUND"

        r_502 = client.get("/api/v1/external-fail")
        assert r_502.status_code == 502
        assert r_502.json()["error"]["code"] == "EXTERNAL_SERVICE_ERROR"


def test_sqlalchemy_and_unhandled_errors_do_not_leak_internals(
    test_settings: TestingSettings,
) -> None:
    with _create_error_test_client(test_settings) as client:
        r_db = client.get("/api/v1/db-fail")
        assert r_db.status_code == 503
        db_body = r_db.json()
        assert db_body["error"]["code"] == "DATABASE_ERROR"
        assert "secret_table" not in str(db_body)
        assert "sensitive-db-detail" not in str(db_body)

        r_500 = client.get("/api/v1/crash")
        assert r_500.status_code == 500
        body_500 = r_500.json()
        assert body_500["error"]["code"] == "INTERNAL_SERVER_ERROR"
        assert "sensitive internal stack trace info" not in str(body_500)
