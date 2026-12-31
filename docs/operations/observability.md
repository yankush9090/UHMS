# Observability: health, metrics, Prometheus, Grafana, alerts

## 1. Health versus metrics

| Endpoint | Purpose | Fails when |
|---|---|---|
| `GET /health/live` | **Liveness** — the process runs. Never queries dependencies. | process is wedged (orchestrator restarts it) |
| `GET /health/ready` | **Readiness** — safe to receive traffic: required PostgreSQL/Redis/RabbitMQ checks and required background workers (`outbox_worker`, `consumer_worker`) | a required dependency/worker is unhealthy → `503` |
| `GET /health` | Aggregate dependency summary (same checks) | as readiness |
| `GET /metrics` | **Metrics** for Prometheus (optional, token-protected) | — |

A temporary Redis/RabbitMQ outage therefore makes a service *not ready* but never *not alive*, so it is not restarted in a
loop. These contracts are unchanged by the metrics work.

## 2. Enabling and securing `/metrics`

`/metrics` is **disabled by default** (the route does not exist: `404`). To enable it, set in `backend/.env` (development)
or as secret/env in production:

```text
METRICS_ENABLED=true
METRICS_BEARER_TOKEN=<random, at least 24 characters>     # python -c "import secrets; print(secrets.token_urlsafe(32))"
```

- Enabled without a token of ≥ 24 characters, the service **refuses to start**.
- Requests need `Authorization: Bearer <token>` (constant-time comparison); otherwise `401`.
- The endpoint is served on the service's own port. It is **not** routed by the gateway (the gateway only forwards
  `/api/v1/...`) and **not** proxied by nginx (`/metrics` on the frontend falls through to the SPA). Do not publish
  service ports to untrusted networks; in production only the internal Prometheus should reach them.
- Metrics contain no secrets, request bodies, tokens or PHI. Labels are limited to constants: service, HTTP method, route
  *template* (for example `/items/{item_id}`, never the raw path), status code, check/worker name, result. Tenant, user,
  patient and branch identifiers are never labels. Unknown URLs are collapsed into `route="unmatched"`.
- When disabled there is no middleware and no overhead. When enabled, request instrumentation is a pure-ASGI middleware
  (no body buffering); dependency checks run only at scrape time (2 s timeout each) so health probes are not duplicated
  per request.
- Production: deliver the token through a Docker secret file named `METRICS_BEARER_TOKEN` (loaded via `UHMS_SECRETS_DIR`,
  like every other secret). **`docker-compose.prod.yml` does not yet wire this secret or a Prometheus**; production
  monitoring needs an operator decision (where Prometheus runs, how the token is distributed) before it is added.

## 3. Metrics reference

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `uhms_http_requests_total` | counter | service, method, route, status | requests handled |
| `uhms_http_request_duration_seconds` | histogram | service, method, route | latency |
| `uhms_http_requests_in_progress` | gauge | service | in-flight requests |
| `uhms_service_info` | gauge | service, version | constant 1 |
| `uhms_service_ready` | gauge | service | 1 if all required readiness checks pass |
| `uhms_dependency_up` | gauge | service, check | 1/0 per readiness check (postgres, redis, rabbitmq, outbox_worker, consumer_worker; disabled checks are omitted) |
| `uhms_db_pool_connections` | gauge | service, state | primary pool: `checked_out`, `idle`, `overflow` |
| `uhms_db_pool_capacity` | gauge | service | `DB_POOL_SIZE + DB_MAX_OVERFLOW` |
| `uhms_worker_up` | gauge | service, worker | 1 while the outbox/consumer task runs |
| `uhms_outbox_events_total` | counter | service, result | relay results: `published`, `retried`, `failed` |
| `uhms_consumer_events_total` | counter | service, result | handler results: `success`, `error` (an error is retried, then dead-lettered) |
| `uhms_consumer_event_duration_seconds` | histogram | service | handler duration |
| `rabbitmq_detailed_queue_messages_ready` / `_unacked` | gauge | queue, vhost | per-queue backlog **from RabbitMQ's own `rabbitmq_prometheus` plugin** (includes `*.dlq`) |

Plus Prometheus's own `up`. Python process metrics are intentionally not exported.

## 4. Local monitoring stack

`docker-compose.monitoring.yml` (project `uhms-monitoring`) runs Prometheus and Grafana on the application network.

```bash
# 1. backend/.env: METRICS_ENABLED=true and METRICS_BEARER_TOKEN=<token>;  root .env: GRAFANA_ADMIN_PASSWORD=<password>
# 2. recreate services so they pick the settings up (rebuild is needed once to include prometheus-client):
docker compose --env-file .env --env-file backend/.env up -d --build
# 3. start monitoring
docker compose --env-file .env --env-file backend/.env -f docker-compose.monitoring.yml up -d
```

- Prometheus `http://127.0.0.1:9090` (Status → Targets), Grafana `http://127.0.0.1:3001` (login with
  `GRAFANA_ADMIN_USER`, default `admin`, and `GRAFANA_ADMIN_PASSWORD`). Both listen on **127.0.0.1 only**; ports via
  `PROMETHEUS_PORT` / `GRAFANA_PORT`.
- No credential is stored in the repository: the Grafana password and the scrape token come from your env files. Anonymous
  Grafana access and sign-up are off.
- Containers run unprivileged with `cap_drop: ALL`, `no-new-privileges`, a read-only Prometheus filesystem and memory
  limits (Prometheus 512 MiB, Grafana 384 MiB). Data lives in the named volumes `uhms_prometheus_data` (15-day retention)
  and `uhms_grafana_data`.
- Scrape targets are in `deploy/monitoring/prometheus/prometheus.yml`: the six services (`:8000` inside the network) with
  the bearer token, and RabbitMQ's `/metrics/detailed?family=queue_coarse_metrics` on port 15692 (the plugin is enabled
  in the official `rabbitmq:*-management` image).
- Dashboards (folder **UHMS**, provisioned read-only from `deploy/monitoring/grafana/dashboards/`):
  *Service overview* (targets, readiness, request rate, 5xx ratio, p95 latency, status codes, DB pool, dependency checks)
  and *Events and workers* (outbox/consumer rates, handler latency, worker tasks, queue backlog, dead-letter queues).
- Stop: `docker compose -f docker-compose.monitoring.yml down` (add `-v` to delete the stored data).

## 5. Alert rules

Defined in `deploy/monitoring/prometheus/alerts.yml`; validate with
`docker run --rm --entrypoint promtool -v "$PWD/deploy/monitoring/prometheus:/p:ro" prom/prometheus:v3.5.0 check rules /p/alerts.yml`.
Alerts are evaluated by Prometheus only; **no Alertmanager/notification channel is configured** — add one for real use.

| Alert | Condition | For | Severity | Tune |
|---|---|---|---|---|
| ServiceDown | `up{job="uhms-services"} == 0` | 2m | critical | — |
| ServiceNotReady | `uhms_service_ready == 0` | 5m | critical | — |
| DependencyDown | `uhms_dependency_up == 0` | 5m | warning | — |
| HighHttp5xxRatio | 5xx ratio > 5% and > 0.1 req/s | 5m | critical | **ratio and minimum traffic** |
| HighRequestLatencyP95 | p95 > 1 s | 10m | warning | **to the latency SLO** |
| ConsumerEventFailures | any handler error in 10 min | 10m | warning | error budget per consumer |
| OutboxEventsFailed | any permanently failed outbox row in 15 min | — | critical | — |
| BackgroundWorkerStopped | `uhms_worker_up == 0` | 2m | critical | — |
| RabbitMQQueueBacklog | ready messages > 1000 (non-DLQ) | 10m | warning | **per queue throughput** |
| DeadLetterQueueNotEmpty | any `*.dlq` message | 5m | warning | — |
| DeadLetterQueueGrowing | `*.dlq` grows by > 10 in 15 min | — | critical | **to real failure rates** |
| DatabasePoolNearExhaustion | checked-out / capacity > 0.9 | 5m | warning | pool sizes |

The numeric thresholds are conservative starting points chosen without production traffic data; tune them in staging.

## 6. Troubleshooting

| Symptom | Check |
|---|---|
| Target `DOWN`, `404` | `METRICS_ENABLED` is false or the container was not recreated/rebuilt after enabling |
| Target `DOWN`, `401` | token in `backend/.env` differs from what Prometheus was started with — recreate Prometheus after changing it |
| Target `DOWN`, connection refused | service not running; check `docker compose ps` |
| Compose error `METRICS_BEARER_TOKEN must be set` | run with `--env-file .env --env-file backend/.env` |
| Network `uhms_uhms-network` not found | start the application stack first, or set `UHMS_NETWORK` to its network name |
| RabbitMQ target `DOWN` | scraping needs the `rabbitmq_prometheus` plugin (enabled in the official image) and a reachable `rabbitmq:15692`; on very small hosts raise `scrape_timeout` |
| Grafana panels empty | Prometheus datasource uid must be `uhms-prometheus` (provisioned); check Targets first |

## 7. Limitations

- `/metrics` is opt-in and only wired into the development Compose; production wiring is **not implemented** (needs a
  decision on Prometheus placement and token distribution).
- The `route` label is the router-relative template (the `/api/v1` prefix is not part of it).
- DB pool metrics cover each service's primary pool only (services with a second *internal* pool are not covered).
- `uhms_consumer_events_total{result="error"}` counts every failed attempt, including attempts that are retried.
- Metrics are per process and unpersisted in the service; counters reset on restart (Prometheus handles this).
- RabbitMQ and PostgreSQL server-level metrics (beyond the queue gauges above) are not collected; no log aggregation or
  tracing is included.
