"""Static checks of the monitoring stack: loopback-only, no embedded credentials, and only real metrics are referenced."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from common.metrics import REGISTRY
from config.config import TestingSettings
from gateway.config import GatewaySettings
from gateway.routes import _resolve_upstream

ROOT = Path(__file__).resolve().parents[2]
MON = ROOT / "deploy" / "monitoring"
BACKEND_SERVICES = ("gateway", "base-service", "auth-service", "tenant-service", "authorization-service", "platform-service")
# Metrics supplied by RabbitMQ's own rabbitmq_prometheus plugin (queue_coarse_metrics family).
RABBITMQ_METRICS = {"rabbitmq_detailed_queue_messages_ready", "rabbitmq_detailed_queue_messages_unacked"}


def _yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _known_metrics() -> set[str]:
    names: set[str] = {"up"} | RABBITMQ_METRICS
    for family in REGISTRY.collect():
        names.add(family.name)
        for suffix in ("_total", "_bucket", "_count", "_sum", "_created"):
            names.add(family.name + suffix)
    return names


def _metric_names(expr: str) -> set[str]:
    return set(re.findall(r"\b(uhms_[a-z0-9_]+|rabbitmq_[a-z0-9_]+)\b", expr)) | (
        {"up"} if re.search(r"\bup\{", expr) else set()
    )


def _alert_exprs() -> list[tuple[str, str]]:
    doc = _yaml(MON / "prometheus" / "alerts.yml")
    return [(r["alert"], r["expr"]) for g in doc["groups"] for r in g["rules"]]


def _dashboard_exprs() -> list[tuple[str, str]]:
    out = []
    for f in sorted((MON / "grafana" / "dashboards").glob("*.json")):
        for panel in json.loads(f.read_text(encoding="utf-8"))["panels"]:
            out.extend((f"{f.name}:{panel['title']}", t["expr"]) for t in panel["targets"])
    return out


def test_monitoring_compose_publishes_only_on_loopback_and_embeds_no_credentials() -> None:
    text = (ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8")
    compose = yaml.safe_load(text)
    for name, svc in compose["services"].items():
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name} publishes {port} beyond loopback"
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc.get("mem_limit"), f"{name} needs a memory limit"
        assert not svc["image"].endswith(":latest") and ":" in svc["image"]
    env = compose["services"]["grafana"]["environment"]
    assert env["GF_AUTH_ANONYMOUS_ENABLED"] == "false" and env["GF_USERS_ALLOW_SIGN_UP"] == "false"
    # Credentials come from the env files and are mandatory (`:?`), never defaulted in the repository.
    assert "GRAFANA_ADMIN_PASSWORD:?" in env["GF_SECURITY_ADMIN_PASSWORD"]
    assert "METRICS_BEARER_TOKEN:?" in compose["services"]["prometheus"]["environment"]["METRICS_BEARER_TOKEN"]
    assert re.search(r"GRAFANA_ADMIN_PASSWORD:-|METRICS_BEARER_TOKEN:-", text) is None


def test_prometheus_scrapes_exactly_the_backend_services_with_a_token_file() -> None:
    config = _yaml(MON / "prometheus" / "prometheus.yml")
    jobs = {j["job_name"]: j for j in config["scrape_configs"]}
    services = jobs["uhms-services"]
    targets = {t for sc in services["static_configs"] for t in sc["targets"]}
    assert targets == {f"{name}:8000" for name in BACKEND_SERVICES}
    assert services["authorization"]["credentials_file"] == "/tmp/metrics_token"
    assert "credentials" not in services["authorization"]
    assert "password" not in (MON / "prometheus" / "prometheus.yml").read_text(encoding="utf-8").lower()
    compose_services = set(_yaml(ROOT / "docker-compose.yml")["services"])
    assert {t.split(":")[0] for t in targets} <= compose_services


def test_alerts_and_dashboards_reference_only_existing_metrics() -> None:
    known = _known_metrics()
    for name, expr in [*_alert_exprs(), *_dashboard_exprs()]:
        used = _metric_names(expr)
        assert used, f"{name}: no metric found in {expr!r}"
        assert used <= known, f"{name} references unknown metrics {sorted(used - known)}"


def test_alerts_cover_the_required_failure_modes() -> None:
    alerts = {name for name, _ in _alert_exprs()}
    assert {
        "ServiceDown",
        "ServiceNotReady",
        "HighHttp5xxRatio",
        "HighRequestLatencyP95",
        "ConsumerEventFailures",
        "OutboxEventsFailed",
        "RabbitMQQueueBacklog",
        "DeadLetterQueueGrowing",
        "DatabasePoolNearExhaustion",
    } <= alerts


def test_no_metric_label_can_carry_an_identifier() -> None:
    allowed = {"service", "method", "route", "status", "version", "check", "state", "worker", "result", "le"}
    for family in REGISTRY.collect():
        for sample in family.samples:
            assert set(sample.labels) <= allowed, f"{sample.name} has labels {sorted(sample.labels)}"
    forbidden = {"user", "user_id", "tenant", "tenant_id", "branch", "patient", "patient_id", "email", "path"}
    assert not forbidden & allowed


def test_dev_compose_passes_metrics_settings_without_values_and_prod_has_no_token() -> None:
    dev = _yaml(ROOT / "docker-compose.yml")["services"]
    for name in BACKEND_SERVICES:
        env = dev[name]["environment"]
        assert "METRICS_ENABLED" in env and "METRICS_BEARER_TOKEN" in env, name
        assert env["METRICS_BEARER_TOKEN"] in (None, ""), f"{name} must not hard-code the token"
    prod = (ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "METRICS_BEARER_TOKEN" not in prod  # production wiring is not implemented yet (documented)


def test_gateway_never_forwards_to_a_root_metrics_endpoint() -> None:
    settings = GatewaySettings(_env_file=None, POSTGRES_USER="u", POSTGRES_PASSWORD="p", POSTGRES_DB="d")
    for path in ("metrics", "../metrics", "internal/metrics"):
        try:
            _service, _url, target = _resolve_upstream(path, settings)
        except Exception:  # traversal / internal paths are rejected outright
            continue
        assert target == f"{settings.API_V1_PREFIX}/{path}"
        assert target != "/metrics"


@pytest.mark.parametrize("flag", [True, False])
def test_metrics_flag_is_the_only_switch(flag: bool) -> None:
    kwargs: dict[str, Any] = {"METRICS_ENABLED": flag}
    if flag:
        kwargs["METRICS_BEARER_TOKEN"] = "x" * 24  # gitleaks:allow (test-only value)
    settings = TestingSettings(
        _env_file=None, POSTGRES_USER="u", POSTGRES_PASSWORD="p" * 12, POSTGRES_DB="d", **kwargs
    )
    assert settings.METRICS_ENABLED is flag
