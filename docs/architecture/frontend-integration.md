# Frontend Integration Guide

## 1. Frontend architecture

`frontend/` is a React 18 + TypeScript + Vite single-page application (Tailwind CSS, React Router, TanStack Query,
Zustand, React Hook Form + Zod, Axios, Vitest + Testing Library). It is a **foundation**: application shell, design-system
components, an Axios API client (adds `X-Correlation-ID` and the bearer token, normalises errors), a system-status page and
an in-memory auth/tenant context store. Sign-in, token refresh, tenant selection and clinical screens are **not yet
implemented** (the sign-in route is a placeholder). It holds no secrets: everything in
`frontend/.env` is `VITE_*` and is **public** (shipped to every browser).

| Target (`frontend/Dockerfile`) | Used by | Behaviour |
|---|---|---|
| `dev` | `docker-compose.yml` | Vite dev server on port 5173 with hot reload |
| `build` | CI / `prod` | `npm ci`, typecheck, `vite build` |
| `prod` | `docker-compose.prod.yml` | nginx-unprivileged serving the static bundle on 8080 and proxying `/api/` to the gateway |

## 2. Base URLs, proxying and CORS

- Browsers call **only the gateway**: `http://localhost:8080/api/v1` in development (`VITE_API_BASE_URL`,
  `GATEWAY_PORT`). In production the SPA calls its own origin; `frontend/nginx.conf` forwards `/api/` to the gateway and
  overwrites `X-Forwarded-For` so per-client rate limiting cannot be spoofed.
- Direct service ports (for example BASE on 8000) are published in development for debugging only and are not part of
  the client contract.
- Add each browser origin to `CORS_ORIGINS` in `backend/.env` (development defaults include `http://localhost:5173`).
  Allowed request headers include `Authorization`, `Content-Type`, `X-Correlation-ID` and `X-Tenant-Context`.

## 3. Request and response contract (what the backend requires of a client)

1. Protected calls need `Authorization: Bearer <access token>` (the API client attaches the token from its auth store).
   Tokens live 15 minutes and are refreshed with `POST /api/v1/auth/refresh`.
2. After login choose a hospital with `POST /api/v1/tenant/context/select` and send the returned token as
   `X-Tenant-Context` on tenant-scoped calls.
3. Optionally send `X-Correlation-ID`; the response always carries one (header and body) — log it for support.
4. Parse the `ApiResponse` envelope: `success`, `data`, and on failure `error.code` / `error.message` /
   `error.details` ([api-standards.md](api-standards.md)).
5. Treat `503` with a `*_DEPENDENCY_UNAVAILABLE` code as "retry later"; do not discard the session.

## 4. Quality gates

`npm run typecheck`, `npm test`, `npm run build` (run in CI by `.github/workflows/frontend.yml`) and `npm run lint` — see
[setup.md](../development/setup.md). Node.js 20 is required (`frontend/.nvmrc`).
