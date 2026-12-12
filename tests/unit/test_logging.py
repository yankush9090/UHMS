"""Unit tests for structured logging, correlation IDs, and PII/secret redaction."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient

from common.logging import REDACTED_VALUE, StructuredJsonFormatter, redact_sensitive_data

pytestmark = pytest.mark.unit


def test_redact_sensitive_data_masks_credentials_and_phi() -> None:
    payload = {
        "password": "my-secret-password",
        "token": "abc123",
        "patient_name": "Jane Doe",
        "diagnosis": "Confidential clinical note",
        "nested": {"api_key": "secret-key", "safe_field": "ok"},
        "dsn": "postgresql+asyncpg://uhms:supersecret@localhost:5432/uhms",
        "auth_header": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
    }
    sanitized = redact_sensitive_data(payload)

    assert sanitized["password"] == REDACTED_VALUE
    assert sanitized["token"] == REDACTED_VALUE
    assert sanitized["patient_name"] == REDACTED_VALUE
    assert sanitized["diagnosis"] == REDACTED_VALUE
    assert sanitized["nested"]["api_key"] == REDACTED_VALUE
    assert sanitized["nested"]["safe_field"] == "ok"
    assert "supersecret" not in sanitized["dsn"]
    assert REDACTED_VALUE in sanitized["dsn"]
    assert "eyJhbGciOiJIUzI1NiJ9" not in sanitized["auth_header"]


def test_structured_json_formatter_outputs_expected_fields() -> None:
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="uhms.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Connecting to postgresql+asyncpg://user:secretpw@db:5432/uhms",
        args=(),
        exc_info=None,
    )
    record.service = "base"
    record.correlation_id = "corr-123"
    record.password = "should-be-masked"

    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["service"] == "base"
    assert parsed["correlation_id"] == "corr-123"
    assert "secretpw" not in parsed["message"]
    assert parsed["extra"]["password"] == REDACTED_VALUE


def test_correlation_id_header_propagated_and_generated(base_client: TestClient) -> None:
    r1 = base_client.get("/health/live", headers={"X-Correlation-ID": "trace-abc-999"})
    assert r1.status_code == 200
    assert r1.headers["X-Correlation-ID"] == "trace-abc-999"

    r2 = base_client.get("/health/live")
    assert r2.status_code == 200
    assert r2.headers.get("X-Correlation-ID")
