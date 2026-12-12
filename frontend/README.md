# UHMS Frontend Foundation

Enterprise multi-hospital SaaS frontend built with **React**, **TypeScript**, **Vite**, **Tailwind CSS**, **React Router**, **TanStack Query**, **Zustand**, **React Hook Form**, **Zod**, **Lucide React**, and **Vitest + React Testing Library**.

## Setup & Commands

1. Copy environment variables:
   ```bash
   cp .env.example .env
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run development server (`http://localhost:5173`):
   ```bash
   npm run dev
   ```
4. Typecheck, test, and build:
   ```bash
   npm run typecheck
   npm test
   npm run build
   ```

## Environment Variables

| Variable | Description | Default |
|---|---|---|
| `VITE_APP_NAME` | Display title for the application shell | `UHMS` |
| `VITE_APP_ENV` | `development`, `testing`, `staging`, or `production` | `development` |
| `VITE_API_BASE_URL` | FastAPI backend origin (without trailing `/api/v1`) | `http://localhost:8000` |
| `VITE_API_TIMEOUT_MS` | HTTP request timeout in milliseconds | `15000` |

> Never put secrets, database credentials, or private keys in `VITE_*` variables.

## Architecture Summary

- `src/app/`: Root `App.tsx`, `providers.tsx` (QueryClient, ErrorBoundary, ToastContainer), `router.tsx`, `RouteGuard.tsx`
- `src/config/`: Zod-validated `env.ts` and `navigation.ts`
- `src/services/api/`: Axios client (`X-Correlation-ID`, optional in-memory Bearer token, `ApiResponse` unwrapping, normalized `ApiClientError`)
- `src/services/endpoints/`: Backend endpoint modules (`system.ts` targeting `/health/live`, `/health/ready`, `/api/v1/info`, `/api/v1/ping`)
- `src/stores/`: Client-only Zustand state (`uiStore.ts` and in-memory `authContextStore.ts`)
- `src/components/`: Design system (`ui/`), page headers & breadcrumbs (`common/`), and loading/error/empty/toast states (`feedback/`)
- `src/layouts/`: `AuthLayout` and responsive `DashboardLayout`
