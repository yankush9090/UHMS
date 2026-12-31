# Verified TLS to PostgreSQL, Redis and RabbitMQ

Directory mounted **read-only** at `/run/tls` in every backend container (`UHMS_TLS_PATH`, default `./deploy/tls`).
Put **public CA certificates only** here (PEM). Never put private keys in this directory. The files themselves are
git-ignored.

## How it works

When TLS is enabled for a datastore the client always verifies the server certificate chain **and** host name
(TLS 1.2 or newer). There is deliberately no "skip verification" / `sslmode=require`-style setting.

| Setting (per datastore) | Meaning |
|---|---|
| `POSTGRES_TLS_ENABLED` / `REDIS_TLS_ENABLED` / `RABBITMQ_TLS_ENABLED` | Use TLS (`asyncpg ssl=`, `rediss://`, `amqps://`). |
| `POSTGRES_TLS_CA_FILE` / `REDIS_TLS_CA_FILE` / `RABBITMQ_TLS_CA_FILE` | CA bundle used to verify the server. Empty = the image's system trust store (public CAs). |
| `*_TLS_CLIENT_CERT_FILE` + `*_TLS_CLIENT_KEY_FILE` | Optional mutual TLS. Must be set together. |
| `DATASTORE_TLS_REQUIRED` | Fail closed: every enabled datastore must have TLS enabled, and any URL override must use `rediss://` / `amqps://`. |

The host name you configure in `POSTGRES_HOST` / `REDIS_HOST` / `RABBITMQ_HOST` must appear in the server
certificate (SAN).

Start-up **fails** (the process exits before serving) when:
- `DATASTORE_TLS_REQUIRED=true` and a datastore does not have TLS enabled;
- a configured CA / client certificate / key file does not exist or is not readable;
- only one of a client certificate / key is given;
- an explicit `REDIS_URL` / `RABBITMQ_URL` uses a plaintext scheme while TLS is enabled or required.

## Production compose defaults

`docker-compose.prod.yml` sets `DATASTORE_TLS_REQUIRED` to **true** by default and each `*_TLS_ENABLED` follows it.
Typical external setup:

```
# .env.production
POSTGRES_HOST=db.example.internal
POSTGRES_TLS_CA_FILE=/run/tls/postgres-ca.pem      # file: deploy/tls/postgres-ca.pem
REDIS_HOST=redis.example.internal
REDIS_TLS_CA_FILE=/run/tls/redis-ca.pem
RABBITMQ_HOST=mq.example.internal
RABBITMQ_PORT=5671
RABBITMQ_TLS_CA_FILE=/run/tls/rabbitmq-ca.pem
```

The bundled `infra` profile (local/test only) is **plaintext**; run it with `DATASTORE_TLS_REQUIRED=false`.

## Client certificates (mutual TLS)

Client private keys are secrets and must not live in this shared directory. Mount them as Compose secrets in an
override file for the services that need them, e.g.

```yaml
# docker-compose.mtls.yml  (docker compose -f docker-compose.prod.yml -f docker-compose.mtls.yml up)
services:
  auth-service:
    environment:
      POSTGRES_TLS_CLIENT_CERT_FILE: /run/secrets/pg_client_cert
      POSTGRES_TLS_CLIENT_KEY_FILE: /run/secrets/pg_client_key
    secrets: [pg_client_cert, pg_client_key]
```
