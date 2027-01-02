# Production secrets

`docker-compose.prod.yml` reads every credential and private key from **files** (Docker secrets, mounted at
`/run/secrets/<NAME>` and loaded by the services through pydantic `secrets_dir`). Nothing secret is placed in
`environment:`, in an env file, or in an image.

Put the files in `$UHMS_SECRETS_PATH` (default `./deploy/secrets`, git-ignored). **Never commit them.**
One file per secret, content only (a trailing newline is stripped). Use a directory readable only by the deploy
user; the files themselves must be readable by the container user (non-swarm Compose cannot set per-secret
owners), so use mode `0444` inside a `0700` directory.

## Files and who receives them

| File | Content | Mounted in (as env-var-named file) |
|---|---|---|
| `postgres_admin_password` | admin DB login password | `*-migrate` (incl. `base-migrate`), `postgres` (infra). No serving process receives it. |
| `redis_password` | Redis `requirepass` | auth, tenant, authorization, platform, gateway, base, `redis` (infra) |
| `rabbitmq_password` | broker password | auth, tenant, authorization, platform, base, `rabbitmq` (infra) |
| `service_public_keys_json` | JSON registry of **public** service keys | auth, tenant, authorization, platform |
| `base_db_password` | role `svc_base` (login + USAGE on schema `base`, nothing else) | `base-migrate` (as `BASE_DB_PASSWORD`), `base-service` (as `POSTGRES_PASSWORD`) |
| `auth_db_password` | role `svc_auth` | `auth-migrate` (as `AUTH_DB_PASSWORD`), `auth-service` (as `POSTGRES_PASSWORD`) |
| `auth_jwt_private_key_pem` | Ed25519 PKCS8 PEM, user tokens | `auth-service` |
| `auth_outbox_encryption_key` | base64url 32 bytes (AES-256-GCM) | `auth-service` |
| `auth_mfa_encryption_key` | base64url 32 bytes (AES-256-GCM) | `auth-service` |
| `tenant_runtime_db_password` / `tenant_internal_db_password` | roles `svc_tenant_runtime` / `svc_tenant_internal` | `tenant-migrate`, `tenant-service` |
| `tenant_jwt_private_key_pem` | Ed25519 PEM, tenant-context tokens | `tenant-service` |
| `tenant_service_private_key_pem` | Ed25519 PEM, tenant service identity | `tenant-service` |
| `authz_runtime_db_password` / `authz_internal_db_password` / `authz_platform_db_password` | three authorization roles | `authorization-migrate`, `authorization-service` |
| `authz_service_private_key_pem` | Ed25519 PEM | `authorization-service` |
| `platform_runtime_db_password` / `platform_internal_db_password` | roles `svc_platform_runtime` / `svc_platform_internal` | `platform-migrate`, `platform-service` |
| `platform_service_private_key_pem` | Ed25519 PEM | `platform-service` |
| `gateway_service_private_key_pem` | Ed25519 PEM | `gateway` (which receives **no** database or broker secrets) |

Rules enforced by the services in production: every role password above must be present, role passwords must be
distinct, and the Platform role passwords must additionally be at least 12 characters and must not be known
development placeholders. Missing signing keys or secrets stop the service at start-up (fail closed).
`service_public_keys_json` must register the public half of the four service keys, e.g.

```json
{"svc-gateway-v1": {"public_key": "<PEM>", "service": "gateway"},
 "svc-tenant-v1": {"public_key": "<PEM>", "service": "tenant"},
 "svc-authorization-v1": {"public_key": "<PEM>", "service": "authorization"},
 "svc-platform-v1": {"public_key": "<PEM>", "service": "platform"}}
```

## Creating the values (examples)

```bash
umask 077; mkdir -p deploy/secrets && cd deploy/secrets
for n in postgres_admin_password redis_password rabbitmq_password base_db_password auth_db_password \
         tenant_runtime_db_password tenant_internal_db_password authz_runtime_db_password \
         authz_internal_db_password authz_platform_db_password platform_runtime_db_password \
         platform_internal_db_password; do openssl rand -base64 36 | tr -d '\n=+/' > "$n"; done   # all distinct
for n in auth_outbox_encryption_key auth_mfa_encryption_key; do openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$n"; done
for n in auth_jwt_private_key_pem tenant_jwt_private_key_pem tenant_service_private_key_pem \
         authz_service_private_key_pem platform_service_private_key_pem gateway_service_private_key_pem; do
  openssl genpkey -algorithm ed25519 -out "$n"; done
# derive public keys:  openssl pkey -in tenant_service_private_key_pem -pubout   -> build service_public_keys_json
chmod 0444 *   # readable by the container user; keep the directory itself 0700
```

## External PostgreSQL / Redis / RabbitMQ

Set `POSTGRES_HOST/PORT`, `REDIS_HOST/PORT`, `RABBITMQ_HOST/PORT/VHOST` in `.env.production` and start **without**
`-f docker-compose.prod.infra.yml`. For an external PostgreSQL run `database/scripts/init_schemas.sql` once as the admin user
(the infra overlay does this automatically for the bundled database). The admin password is used by the one-shot
`*-migrate` containers, which create the per-service roles from the role-password secrets.

## Behaviour notes

* An environment variable with a secret's name would **override** the secret file (even if empty), so the compose
  file never sets one.
* Migration containers run with `PROCESS_ROLE=migrate`: they need only the admin login and the role passwords, no
  signing/encryption keys, and can never serve requests.
* Rotate a secret by replacing its file and recreating the affected containers
  (`docker compose ... up -d --force-recreate <service>`); rotating a *role* password also requires re-running the
  matching `*-migrate` container (migrations re-apply `ALTER ROLE ... PASSWORD`).
* TLS to external PostgreSQL, Redis, and RabbitMQ is supported through verified-TLS
  settings (`DATASTORE_TLS_REQUIRED`, `*_TLS_ENABLED`, `*_TLS_CA_FILE`). See
  [deploy/tls/README.md](../tls/README.md) before pointing production at managed
  datastores.
