# ADR-0002: React and TypeScript single-page frontend

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

A multi-hospital SaaS needs a rich, type-safe browser client that is independent of the backend release cycle.

## Decision

`frontend/` is a React 18 + TypeScript + Vite SPA (Tailwind, React Router, TanStack Query, Zustand, React Hook Form + Zod, Axios). Tests use Vitest and Testing Library. Node.js 20 is required.

## Alternatives considered

- Server-rendered templates: simpler hosting, weaker interactive UX and offline-friendly behaviour.
- Next.js: adds a Node server to operate; not needed while the gateway already provides the API.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Static bundle, trivially served and cached (ADR-0014); strong typing end to end.
- All `VITE_*` configuration is public; client state must be treated as untrusted.

## Security implications

No secrets in the bundle; strict CSP and security headers from nginx; the browser never talks to internal services, only through the gateway.
