# Frontend Integration Guide

## 1. Repository Inspection Note

At the time the `base` backend foundation was implemented, the workspace and `https://github.com/yankush9090/UHMS.git` repository were empty and contained **no existing `frontend/` files**. A placeholder `frontend/.gitkeep` directory was preserved in accordance with PRD 00 without adding UI code or mock business data.

Once the existing frontend application is added to `frontend/`, no UI rewrite is required — connect it to the backend using the conventions below.

## 2. Base URLs & CORS

- **API Gateway (recommended single entry URL for frontend):** `http://localhost:8080/api/v1` (configurable via `GATEWAY_PORT`)
- **BASE Service (direct foundation service):** `http://localhost:8000/api/v1` (configurable via `BASE_SERVICE_PORT`)
- **CORS Configuration:** Add the frontend dev/production origin(s) (e.g., `http://localhost:3000`, `http://localhost:5173`) to `CORS_ORIGINS` in `.env`.
  - Allowed headers include `Authorization`, `Content-Type`, and `X-Correlation-ID`.
  - Credentials support is controlled via `CORS_ALLOW_CREDENTIALS`.

## 3. Request & Response Contract

All frontend HTTP clients (e.g., `fetch` / `axios`) should:

1. **Send & log `X-Correlation-ID`:** Optionally attach a UUID `X-Correlation-ID` header per request (the backend also generates one and returns it in the `X-Correlation-ID` response header and JSON body for troubleshooting).
2. **Parse the standard `ApiResponse` envelope:**
   - Check `response.success` (`boolean`).
   - On success (`2xx`), read `response.data`.
   - On error (`4xx`/`5xx`), read `response.error.code`, `response.error.message`, and `response.error.details` (field-level validation errors on HTTP `422`).
3. **Check backend availability:** Poll `GET /health/ready` (`200` when ready, `503` when backing dependencies are unavailable).

## 4. Future Business Endpoints

Authentication (`auth`), tenant/hospital switching (`tenant`), patients, appointments, billing, pharmacy, notifications, and AI endpoints will be exposed behind the API Gateway under `/api/v1/<domain>/...` as their respective branches are merged into `develop`.
