# syntax=docker/dockerfile:1
# UHMS frontend image with three explicit targets. Build context: ./frontend
#
#   dev   - Vite dev server with hot reload (used by docker-compose.yml with the source bind mount).
#   build - production compilation (`tsc --noEmit && vite build`) into /app/dist.
#   prod  - non-root nginx serving the static bundle and proxying /api to the gateway.
#
# Keep the Node major in sync with .nvmrc and package.json "engines".
# NOTE: there is intentionally no default target. Always pass `--target`; compose files do.

ARG NODE_IMAGE=node:20.20.2-alpine
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.28.2-alpine

FROM ${NODE_IMAGE} AS dev
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
EXPOSE 5173
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "5173"]


FROM dev AS build
# All VITE_* values are compiled into the public bundle: NEVER pass secrets here.
# VITE_API_BASE_URL must be the public origin the browser uses to reach THIS nginx (same origin, so that
# `/api/...` requests hit the reverse proxy below). It must be an absolute URL.
ARG VITE_APP_NAME=UHMS
ARG VITE_APP_ENV=production
ARG VITE_API_BASE_URL=http://localhost:8080
ARG VITE_API_TIMEOUT_MS=15000
ENV VITE_APP_NAME=${VITE_APP_NAME} \
    VITE_APP_ENV=${VITE_APP_ENV} \
    VITE_API_BASE_URL=${VITE_API_BASE_URL} \
    VITE_API_TIMEOUT_MS=${VITE_API_TIMEOUT_MS}
RUN npm run build


FROM ${NGINX_IMAGE} AS prod
# The unprivileged image already runs as uid 101 (nginx) and listens on 8080.
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=5s \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
