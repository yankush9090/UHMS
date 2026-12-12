# UHMS — Universal Hospital Management System (BASE Foundation)

Enterprise multi-hospital, multi-branch SaaS backend foundation built with **FastAPI**, **SQLAlchemy 2.0**, **PostgreSQL**, **Alembic**, **Pydantic v2**, **Redis**, **RabbitMQ**, and **Docker Compose**.

> **Scope Notice:** This `base` branch provides ONLY the shared technical foundation (configuration, logging, error handling, health probes, database/Redis/RabbitMQ plumbing, gateway skeleton, Docker Compose, tests, and architecture standards). Business modules (`auth`, `tenant`, `patient`, `appointment`, `billing`, `pharmacy`, `notification`, `ai`) are implemented in their own dedicated branches.

## Repository Structure

```text
UHMS/
├── frontend/                   # Preserved space for the frontend application
├── backend/
│   ├── common/                 # Reusable infra: app factory, DB, Redis, RabbitMQ, logging, errors, health
│   ├── config/                 # Centralized Pydantic v2 environment configuration
│   ├── gateway/                # API Gateway foundation service
│   ├── shared/                 # Cross-service DTO envelopes & RabbitMQ event contracts
│   └── services/
│       └── base/               # Foundation FastAPI service + isolated Alembic migrations
├── database/
│   └── scripts/                # PostgreSQL initialization scripts
├── docs/
│   ├── architecture/           # Microservice, DB schema, messaging, and frontend integration standards
│   └── development/            # Local setup, Docker, Alembic, and Pytest guides
├── tests/
│   ├── unit/                   # Isolated unit tests
│   └── integration/            # Live PostgreSQL, Alembic, Redis, and RabbitMQ tests
├── docker-compose.yml
├── pyproject.toml
├── .env.example
└── .gitignore
```

## Quick Start (Docker Compose)

1. Create your local environment file from the template:
   ```bash
   cp .env.example .env
   ```
2. Start the foundation stack (PostgreSQL, Redis, RabbitMQ, BASE service, Gateway):
   ```bash
   docker compose up --build -d
   ```
3. Verify health endpoints:
   - BASE Service Liveness: `http://localhost:8000/health/live`
   - BASE Service Readiness: `http://localhost:8000/health/ready`
   - BASE OpenAPI Docs: `http://localhost:8000/docs`
   - Gateway Info: `http://localhost:8080/api/v1/gateway/info`

## Documentation

- [Development & Operations Setup](docs/development/setup.md)
- [Architecture Overview & Microservice Standards](docs/architecture/overview.md)
- [Database Schema Ownership & Migration Standards](docs/architecture/database-schemas.md)
- [RabbitMQ Messaging, Retry & DLQ Standards](docs/architecture/messaging-standards.md)
- [Frontend Integration Guide](docs/architecture/frontend-integration.md)
