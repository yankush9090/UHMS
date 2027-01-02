# ADR-0010: Environment and secret isolation

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Several services share one repository and one Compose file. A leaked or over-broad variable (a private key, a database password) must not reach unrelated services or the browser.

## Decision

Three files by owner: root `.env` (Compose and shared infrastructure), `backend/.env` (backend settings, development only), `frontend/.env` (public `VITE_*`). No container uses `env_file:`; each lists exactly the variables it needs. Production uses Docker secrets (files) and ignores dotenv. `scripts/check_env_isolation.py` and gitleaks run in CI. Both env files are required on the Compose command line and fail closed if missing.

## Alternatives considered

- One shared `.env`: simplest, leaks everything everywhere.
- A secrets manager (Vault/cloud KMS): stronger rotation and audit, requires infrastructure not yet chosen.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Least privilege by construction; mistakes caught by a script and CI.
- More files and a longer command line; secret rotation is manual.

## Security implications

Directly reduces blast radius. Secret files are mode 0444 in a restricted directory (Compose limitation); an external secret manager is future work.
