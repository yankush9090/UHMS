#!/usr/bin/env bash
# Validate Alembic migrations for every UHMS service against a DISPOSABLE PostgreSQL.
#
# For each service: upgrade head -> downgrade base -> upgrade head (proves both directions and re-runnability).
# NEVER point this at a development or production database: it downgrades schemas to base.
#
# Required: a reachable PostgreSQL whose admin role may create schemas and roles.
# Configuration (all have disposable-CI defaults; override via environment):
#   CI_PG_HOST (default: localhost)  CI_PG_PORT (5432)  CI_PG_USER (ci_admin)
#   CI_PG_PASSWORD (ci_admin_pw)     CI_PG_DB (uhms_ci)
# Usage (from repository root, with backend dependencies installed):
#   scripts/ci/check_migrations.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

PG_HOST="${CI_PG_HOST:-localhost}"
PG_PORT="${CI_PG_PORT:-5432}"
PG_USER="${CI_PG_USER:-ci_admin}"
PG_PASSWORD="${CI_PG_PASSWORD:-ci_admin_pw}"
PG_DB="${CI_PG_DB:-uhms_ci}"

# Safety guard: refuse anything that does not look like a disposable CI database.
case "$PG_DB" in
  *ci* | *test*) ;;
  *) echo "Refusing to run: CI_PG_DB='$PG_DB' does not look disposable (must contain 'ci' or 'test')." >&2; exit 2 ;;
esac

export PYTHONPATH="${PYTHONPATH:-}:$REPO_ROOT/backend"
export APP_ENV=testing
export POSTGRES_HOST="$PG_HOST" POSTGRES_PORT="$PG_PORT" POSTGRES_USER="$PG_USER" \
       POSTGRES_PASSWORD="$PG_PASSWORD" POSTGRES_DB="$PG_DB"
export REDIS_ENABLED=false RABBITMQ_ENABLED=false
export MIGRATION_DATABASE_URL="postgresql+asyncpg://${PG_USER}:${PG_PASSWORD}@${PG_HOST}:${PG_PORT}/${PG_DB}"

# Dummy, mutually distinct role passwords (several services reject duplicates). Not real credentials.
export BASE_DB_PASSWORD="ci-base-role-pw"
export AUTH_DB_PASSWORD="ci-auth-role-pw"
export TENANT_DB_PASSWORD="ci-tenant-legacy-pw" TENANT_RUNTIME_DB_PASSWORD="ci-tenant-runtime-pw" \
       TENANT_INTERNAL_DB_PASSWORD="ci-tenant-internal-pw"
export AUTHZ_RUNTIME_DB_PASSWORD="ci-authz-runtime-pw" AUTHZ_INTERNAL_DB_PASSWORD="ci-authz-internal-pw" \
       AUTHZ_PLATFORM_DB_PASSWORD="ci-authz-platform-pw"
export PLATFORM_RUNTIME_DB_PASSWORD="ci-platform-runtime-pw" PLATFORM_INTERNAL_DB_PASSWORD="ci-platform-internal-pw"

SERVICES=(base auth tenant authorization platform)
failed=0

for svc in "${SERVICES[@]}"; do
  ini="backend/services/${svc}/alembic.ini"
  echo "=== ${svc}: upgrade head"
  alembic -c "$ini" upgrade head || { failed=1; echo "FAIL: ${svc} upgrade" >&2; continue; }
  echo "=== ${svc}: current"
  alembic -c "$ini" current
  echo "=== ${svc}: downgrade base"
  alembic -c "$ini" downgrade base || { failed=1; echo "FAIL: ${svc} downgrade" >&2; continue; }
  echo "=== ${svc}: upgrade head (re-apply)"
  alembic -c "$ini" upgrade head || { failed=1; echo "FAIL: ${svc} re-upgrade" >&2; continue; }
done

if [ "$failed" -ne 0 ]; then
  echo "Migration validation FAILED." >&2
  exit 1
fi
echo "Migration validation passed for: ${SERVICES[*]}"
