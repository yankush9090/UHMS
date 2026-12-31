"""Shared outbox relay loop: behaviour preserved for the auth and tenant services."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from common import workers
from services.auth import main as auth_main
from services.auth.models import AuthOutboxEvent
from services.tenant import main as tenant_main
from services.tenant.models import TenantOutboxEvent


class _FakeDb:
    def __init__(self) -> None:
        self.session_kwargs: list[dict[str, Any]] = []

    @asynccontextmanager
    async def session(self, **kwargs: Any):
        self.session_kwargs.append(kwargs)
        yield "session"


def _rabbit(enabled: bool = True) -> Any:
    return SimpleNamespace(enabled=enabled)


async def _run_n_iterations(monkeypatch: pytest.MonkeyPatch, iterations: int, coro_factory: Any) -> None:
    """Run the loop, cancelling it after ``iterations`` sleeps (the sleep is the loop's only await point)."""
    sleeps = 0

    async def fake_sleep(_seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1
        if sleeps >= iterations:
            raise asyncio.CancelledError

    monkeypatch.setattr(workers.asyncio, "sleep", fake_sleep)
    with pytest.raises(asyncio.CancelledError):
        await coro_factory()


async def test_relay_called_with_model_service_and_session_kind(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, ...]] = []

    async def fake_relay(session: Any, model: Any, rabbit: Any, *, source_service: str) -> dict[str, int]:
        calls.append((session, model, source_service))
        return {}

    monkeypatch.setattr(workers, "relay_outbox_batch", fake_relay)
    db = _FakeDb()
    await _run_n_iterations(
        monkeypatch,
        2,
        lambda: workers.run_outbox_relay_loop(
            db, _rabbit(), AuthOutboxEvent, source_service="auth", label="Auth",
            logger=logging.getLogger("t"), internal_service=True,
        ),
    )
    assert calls == [("session", AuthOutboxEvent, "auth")] * 2
    assert db.session_kwargs == [{"internal_service": True}] * 2


async def test_disabled_rabbitmq_skips_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("relay must not run while RabbitMQ is disabled")

    monkeypatch.setattr(workers, "relay_outbox_batch", boom)
    db = _FakeDb()
    await _run_n_iterations(
        monkeypatch,
        1,
        lambda: workers.run_outbox_relay_loop(
            db, _rabbit(False), AuthOutboxEvent, source_service="auth", label="Auth",
            logger=logging.getLogger("t"),
        ),
    )
    assert db.session_kwargs == []


async def test_iteration_error_is_logged_without_payload_and_loop_continues(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    attempts = 0

    async def flaky(*_a: Any, **_k: Any) -> dict[str, int]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("secret-looking detail must not be logged")
        return {}

    monkeypatch.setattr(workers, "relay_outbox_batch", flaky)
    caplog.set_level(logging.WARNING, logger="t")
    await _run_n_iterations(
        monkeypatch,
        2,
        lambda: workers.run_outbox_relay_loop(
            _FakeDb(), _rabbit(), AuthOutboxEvent, source_service="auth", label="Auth",
            logger=logging.getLogger("t"),
        ),
    )
    assert attempts == 2
    messages = [r.getMessage() for r in caplog.records]
    assert messages == ["Auth outbox relay iteration failed"]
    assert caplog.records[0].error_type == "RuntimeError"
    assert "secret-looking" not in caplog.text


async def test_cancellation_is_never_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    async def cancelled(*_a: Any, **_k: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(workers, "relay_outbox_batch", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await workers.run_outbox_relay_loop(
            _FakeDb(), _rabbit(), AuthOutboxEvent, source_service="auth", label="Auth",
            logger=logging.getLogger("t"),
        )


@pytest.mark.parametrize(
    ("module", "model", "service", "internal"),
    [
        (auth_main, AuthOutboxEvent, "auth", False),
        (tenant_main, TenantOutboxEvent, "tenant", True),
    ],
)
async def test_service_wrappers_keep_their_original_session_kind(
    monkeypatch: pytest.MonkeyPatch, module: Any, model: Any, service: str, internal: bool
) -> None:
    seen: dict[str, Any] = {}

    async def fake_loop(db: Any, rabbit: Any, outbox_model: Any, **kwargs: Any) -> None:
        seen.update(model=outbox_model, **kwargs)

    monkeypatch.setattr(module, "run_outbox_relay_loop", fake_loop)
    await module._outbox_relay_loop(_FakeDb(), _rabbit(), poll_interval_seconds=7.0)
    assert seen["model"] is model
    assert seen["source_service"] == service
    assert seen.get("internal_service", False) is internal
    assert seen["poll_interval_seconds"] == 7.0
