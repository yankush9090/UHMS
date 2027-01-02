# syntax=docker/dockerfile:1
# UHMS backend image (all services: base, auth, tenant, authorization, platform, gateway).
# Build context: repository root. The service is chosen by the compose `command`.
#
# Stage 1 (builder): resolve and install the pinned dependency closure into a virtualenv.
# Stage 2 (runtime): python:3.12.16-slim + that virtualenv + application code only.
#                    No build tooling, no tests, no requirement/constraint files, non-root, root-owned read-only code.

ARG PYTHON_IMAGE=python:3.12.16-slim

FROM ${PYTHON_IMAGE} AS builder
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY backend/requirements.txt backend/constraints.txt /tmp/build/
# Exact pins for the full closure (see scripts/update_constraints.sh).
RUN /opt/venv/bin/pip install -r /tmp/build/requirements.txt -c /tmp/build/constraints.txt


FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PATH=/opt/venv/bin:$PATH

# Fixed non-root identity (uid/gid 10001) so volume / securityContext policies are predictable.
RUN addgroup --system --gid 10001 uhms && \
    adduser --system --uid 10001 --ingroup uhms --no-create-home --shell /usr/sbin/nologin uhms

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
# Application code only. Owned by root and not writable by the service user, which also lets
# production run with `read_only: true`.
COPY backend/common ./common
COPY backend/config ./config
COPY backend/gateway ./gateway
COPY backend/services ./services
COPY backend/shared ./shared

USER uhms:uhms
EXPOSE 8000

CMD ["uvicorn", "services.base.main:app", "--host", "0.0.0.0", "--port", "8000"]
