#!/usr/bin/env bash
# Run the UHMS integration test suite on an ISOLATED stack (own PostgreSQL, Redis, RabbitMQ).
# Never touches the development stack. The stack is always torn down (containers, networks, volumes).
#
# Usage (from anywhere):
#   scripts/test-integration.sh                                  # full suite: pytest -v -rs tests
#   scripts/test-integration.sh tests/integration/test_postgres.py -v   # custom pytest arguments
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
COMPOSE=(docker compose -f docker-compose.test.yml)

cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    # Teardown destroys the containers, so surface their logs first to make failures diagnosable.
    echo "=== test run failed (exit ${rc}); container logs (last 100 lines each) ===" >&2
    "${COMPOSE[@]}" logs --no-color --tail=100 >&2 || true
  fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT

"${COMPOSE[@]}" build
if [ "$#" -gt 0 ]; then
  "${COMPOSE[@]}" run --rm test-runner pytest "$@"
else
  "${COMPOSE[@]}" run --rm test-runner
fi
