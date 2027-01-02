# ADR-0014: Frontend production serving through nginx

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

The SPA needs a hardened static server and a single browser-facing origin so the gateway is never exposed directly.

## Decision

A multi-stage `frontend/Dockerfile` builds the bundle and serves it with unprivileged nginx. `nginx.conf` sets security headers (CSP, HSTS, frame/referrer/permissions policies), serves hashed assets with long cache, falls back to `index.html` and reverse-proxies only `/api/` to the gateway, overwriting `X-Forwarded-For`.

## Alternatives considered

- Serve from the gateway: couples static hosting to the API edge.
- CDN/object storage: fine for assets, still needs an API proxy and TLS.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Small, non-root, read-only static server; same-origin API calls (no CORS in production).
- TLS and caching policy depend on the operator's front proxy.

## Security implications

The nginx address is the only trusted forwarder of client IPs; `/metrics`, service docs and internal routes are not proxied.
