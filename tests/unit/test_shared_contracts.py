"""Unit tests for shared API envelopes and RabbitMQ event contracts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from shared.events import EventEnvelope, validate_event_name
from shared.schemas import error_response, success_response

pytestmark = pytest.mark.unit


def test_success_and_error_envelopes() -> None:
    ok = success_response({"ok": True}, correlation_id="c1", service="base", version="0.1.0")
    assert ok.success is True
    assert ok.data == {"ok": True}
    assert ok.error is None
    assert ok.meta is not None and ok.meta.service == "base"

    err = error_response(code="BAD_INPUT", message="Invalid", correlation_id="c2")
    assert err.success is False
    assert err.data is None
    assert err.error is not None and err.error.code == "BAD_INPUT"


def test_event_envelope_validates_event_naming_convention() -> None:
    valid = EventEnvelope(
        event_name="platform.base.heartbeat.v1",
        source_service="base",
        correlation_id="corr-1",
        payload={"status": "ok"},
    )
    assert valid.event_name == "platform.base.heartbeat.v1"

    for bad_name in ("heartbeat", "Platform.Base.Created.v1", "a.b.c", "a.b.c.v0"):
        with pytest.raises((ValidationError, ValueError)):
            validate_event_name(bad_name)
        with pytest.raises(ValidationError):
            EventEnvelope(event_name=bad_name, source_service="base")
