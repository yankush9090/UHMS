"""Gateway rate-limit identity: per-client buckets, spoofed forwarding headers and the trusted-proxy boundary."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from gateway.main import create_gateway_app

from tests.unit.test_gateway_proxy import (
    _FakeRedisManager,
    _gateway_settings,
    _mint_test_access_token,
)

pytestmark = pytest.mark.unit

NGINX_IP = "172.28.40.250"  # the fixed frontend address the gateway is told to trust
ROOT = Path(__file__).resolve().parents[2]


def _app(limit: int = 2, trusted: str | None = None) -> tuple[Any, _FakeRedisManager, str]:
    token, key_store = _mint_test_access_token()
    fake_redis = _FakeRedisManager(enabled=True, available=True)
    settings = _gateway_settings()
    settings.REDIS_ENABLED = True
    settings.GATEWAY_RATE_LIMIT_MAX = limit
    mock_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": True}))
    )
    app = create_gateway_app(
        settings, http_client=mock_client, jwks_store=key_store, redis_manager=fake_redis  # type: ignore[arg-type]
    )
    if trusted is not None:
        app = ProxyHeadersMiddleware(app, trusted_hosts=trusted)
    return app, fake_redis, token


def _call(client: TestClient, token: str, **headers: str) -> int:
    return client.get("/api/v1/future/items", headers={"Authorization": f"Bearer {token}", **headers}).status_code


def _buckets(fake: _FakeRedisManager) -> set[str]:
    return {k for k in fake.get_client().counters if k.startswith("rl:gw:ip:")}  # type: ignore[union-attr]


def test_different_clients_use_separate_rate_limit_buckets() -> None:
    app, fake, token = _app(limit=2)
    with (
        TestClient(app, client=("203.0.113.5", 40000)) as a,
        TestClient(app, client=("198.51.100.9", 40001)) as b,
    ):
        assert [_call(a, token) for _ in range(3)] == [200, 200, 429]
        assert _call(b, token) == 200, "a second client must not be throttled by the first"
        assert _call(a, token) == 429
    assert _buckets(fake) == {"rl:gw:ip:203.0.113.5", "rl:gw:ip:198.51.100.9"}


def test_spoofed_forwarding_header_cannot_dodge_or_poison_buckets_without_a_trusted_proxy() -> None:
    app, fake, token = _app(limit=1, trusted=NGINX_IP)
    with TestClient(app, client=("203.0.113.5", 40000)) as attacker:  # direct, untrusted peer
        assert _call(attacker, token, **{"X-Forwarded-For": "10.0.0.1"}) == 200
        # rotating the spoofed header does not yield a fresh bucket
        assert _call(attacker, token, **{"X-Forwarded-For": "10.0.0.2"}) == 429
    assert _buckets(fake) == {"rl:gw:ip:203.0.113.5"}


def test_forwarded_address_is_honoured_only_from_the_trusted_proxy() -> None:
    app, fake, token = _app(limit=1, trusted=NGINX_IP)
    with TestClient(app, client=(NGINX_IP, 50000)) as via_nginx:
        assert _call(via_nginx, token, **{"X-Forwarded-For": "198.51.100.7"}) == 200
        assert _call(via_nginx, token, **{"X-Forwarded-For": "198.51.100.8"}) == 200  # another end user
        assert _call(via_nginx, token, **{"X-Forwarded-For": "198.51.100.7"}) == 429
    assert _buckets(fake) == {"rl:gw:ip:198.51.100.7", "rl:gw:ip:198.51.100.8"}


def test_a_client_supplied_chain_through_the_trusted_proxy_cannot_choose_its_identity() -> None:
    """Even if a header chain were appended (nginx overwrites it), the proxy's own entry is what counts."""
    app, fake, token = _app(limit=5, trusted=NGINX_IP)
    with TestClient(app, client=(NGINX_IP, 50000)) as via_nginx:
        assert _call(via_nginx, token, **{"X-Forwarded-For": "6.6.6.6, 198.51.100.7"}) == 200
    assert _buckets(fake) == {"rl:gw:ip:198.51.100.7"}


def test_production_compose_trusts_only_the_fixed_frontend_address() -> None:
    services = yaml.safe_load((ROOT / "docker-compose.prod.yml").read_text())["services"]
    command = [str(part) for part in services["gateway"]["command"]]
    assert "--proxy-headers" in command
    allowed = command[command.index("--forwarded-allow-ips") + 1]
    assert "*" not in allowed
    frontend_ip = services["frontend"]["networks"]["uhms-prod"]["ipv4_address"]
    assert allowed == frontend_ip  # same interpolated default expression
