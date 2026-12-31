# ADR-0012: TLS requirements for datastores

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

PostgreSQL, Redis and RabbitMQ hold credentials, tokens and clinical-adjacent data; plaintext inside a network is not an acceptable default for production.

## Decision

Per-datastore TLS settings (`*_TLS_ENABLED`, `*_TLS_CA_FILE`, optional client cert/key) and `DATASTORE_TLS_REQUIRED`. The client context always verifies certificates and hostnames, requires TLS 1.2+, and has no skip-verify option. Production defaults to required; start-up fails closed if incomplete. Migrations use the same TLS path.

## Alternatives considered

- Network-level encryption only (VPN/mesh): protects transport but not misconfiguration visibility.
- Optional verification flag: rejected as a footgun.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Misconfiguration is detected at start-up.
- **Not yet validated against live TLS-enabled servers** (unit tests with real handshakes and a fail-closed check against plaintext only); certificate provisioning and rotation are operator tasks.

## Security implications

Prevents silent downgrade to plaintext and man-in-the-middle acceptance of untrusted certificates.
