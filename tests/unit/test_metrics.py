"""Prometheus metrics: opt-in, token-protected, low-cardinality, PHI-free, and non-invasive."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from pydantic import ValidationError

from common import metrics
from common.app import create_service_app
from config.config import TestingSettings

TOKEN = "unit-test-metrics-token-0123456789"  # gitleaks:allow (test-only value)


def _settings(**overrides: Any) -> TestingSettings:
    return TestingSettings(
        _env_file=None,
        POSTGRES_USER="uhms_test",
        POSTGRES_PASSWORD="uhms_test_password",  # gitleaks:allow (test-only value)
        POSTGRES_DB="uhms_test",
        POSTGRES_SCHEMA="base",
        REDIS_ENABLED=False,
        RABBITMQ_ENABLED=False,
        **overrides,
    )


def _app(settings: TestingSettings, checkers: dict[str, Callable[..., Any]] | None = None):
    router = APIRouter()

    @router.get("/items/{item_id}")
    async def item(item_id: str) -> dict[str, str]:
        return {"id": item_id}

    @router.get("/boom")
    async def boom() -> None:
        raise RuntimeError("boom")

    return create_service_app(settings, routers=[router], extra_health_checkers=checkers)


def _auth(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_metrics_disabled_by_default_has_no_route() -> None:
    assert _settings().METRICS_ENABLED is False
    with TestClient(_app(_settings())) as client:
        assert client.get("/metrics", headers=_auth()).status_code == 404


@pytest.mark.parametrize("token", [None, "", "too-short"])
def test_enabled_without_strong_token_fails_closed(token: str | None) -> None:
    with pytest.raises(ValidationError):
        _settings(METRICS_ENABLED=True, METRICS_BEARER_TOKEN=token)


def test_metrics_requires_valid_bearer_token() -> None:
    with TestClient(_app(_settings(METRICS_ENABLED=True, METRICS_BEARER_TOKEN=TOKEN))) as client:
        assert client.get("/metrics").status_code == 401
        wrong = _auth("wrong-token-wrong-token-wrong")
        assert client.get("/metrics", headers=wrong).status_code == 401
        basic = {"Authorization": f"Basic {TOKEN}"}
        assert client.get("/metrics", headers=basic).status_code == 401
        ok = client.get("/metrics", headers=_auth())
        assert ok.status_code == 200
        assert ok.headers["content-type"].startswith("text/plain")
        assert TOKEN not in ok.text


def test_http_metrics_use_route_templates_not_raw_paths() -> None:
    phi_like_value = "patient-12345-record"
    app = _app(_settings(METRICS_ENABLED=True, METRICS_BEARER_TOKEN=TOKEN))
    with TestClient(app, raise_server_exceptions=False) as c:
        assert c.get(f"/api/v1/items/{phi_like_value}").status_code == 200
        assert c.get("/does-not-exist-9876").status_code == 404
        assert c.get("/api/v1/boom").status_code == 500
        body = c.get("/metrics", headers=_auth()).text

    assert 'route="/items/{item_id}"' in body
    assert 'route="unmatched"' in body
    assert 'status="500"' in body
    # No raw path, identifier or header value may appear in any label.
    assert phi_like_value not in body
    assert "does-not-exist-9876" not in body
    assert "uhms_http_request_duration_seconds_bucket" in body


def test_readiness_dependency_and_pool_gauges_reflect_checks() -> None:
    async def failing() -> dict[str, Any]:
        return {"status": "unhealthy", "required": True}

    async def optional_down() -> dict[str, Any]:
        return {"status": "unhealthy", "required": False}

    async def off() -> dict[str, Any]:
        return {"status": "disabled", "required": False}

    settings = _settings(METRICS_ENABLED=True, METRICS_BEARER_TOKEN=TOKEN)
    with TestClient(_app(settings, {"bad": failing, "soft": optional_down, "off": off})) as client:
        body = client.get("/metrics", headers=_auth()).text
    svc = settings.SERVICE_NAME
    assert f'uhms_dependency_up{{check="bad",service="{svc}"}} 0.0' in body
    assert f'uhms_dependency_up{{check="soft",service="{svc}"}} 0.0' in body
    assert 'check="off"' not in body
    assert f'uhms_service_ready{{service="{svc}"}} 0.0' in body

    ready = _settings(METRICS_ENABLED=True, METRICS_BEARER_TOKEN=TOKEN)
    with TestClient(_app(ready, {"soft": optional_down})) as client:
        body = client.get("/metrics", headers=_auth()).text
    assert f'uhms_service_ready{{service="{svc}"}} 1.0' in body


def test_existing_health_endpoints_unchanged_when_metrics_enabled() -> None:
    with TestClient(_app(_settings(METRICS_ENABLED=True, METRICS_BEARER_TOKEN=TOKEN))) as client:
        assert client.get("/health/live").json()["status"] == "alive"
        assert client.get("/health/ready").status_code == 200


def test_outbox_and_consumer_helpers_count_and_never_raise() -> None:
    before_pub = _sample("uhms_outbox_events_total", service="unit", result="published")
    metrics.record_outbox_batch("unit", {"published": 3, "retried": 0, "failed": 1})
    assert _sample("uhms_outbox_events_total", service="unit", result="published") == before_pub + 3
    assert _sample("uhms_outbox_events_total", service="unit", result="failed") >= 1

    before_ok = _sample("uhms_consumer_events_total", service="unit", result="success")
    metrics.record_consumer_event("unit", success=True, duration_seconds=0.01)
    metrics.record_consumer_event("unit", success=False, duration_seconds=0.02)
    assert _sample("uhms_consumer_events_total", service="unit", result="success") == before_ok + 1
    assert _sample("uhms_consumer_events_total", service="unit", result="error") >= 1

    metrics.record_outbox_batch("unit", {"published": "not-a-number"})  # type: ignore[dict-item]


def _sample(name: str, **labels: str) -> float:
    value = metrics.REGISTRY.get_sample_value(name, labels)
    return value or 0.0
