# ADR-0013: Dependency pinning and supply-chain checks

- **Status:** Accepted — documents the architecture as implemented. A formal approval record (date, approver) is not available in the repository.
- **Date:** 2026-12-31 (date this record was written)

## Context

Unpinned transitive dependencies make builds irreproducible and hide vulnerabilities.

## Decision

`backend/requirements*.txt` hold ranges; `backend/constraints*.txt` (pip-tools) pin the full closure and are applied at build time. Base images are pinned by tag. Dependabot, `pip-audit`, `npm audit` and gitleaks run in CI; actions are pinned by commit SHA.

## Alternatives considered

- Ranges only: drift between builds.
- Hash-pinning every artifact: stronger, higher maintenance; possible later.

> The repository does not preserve the original discussion; these alternatives are reconstructed to explain the trade-off, not as a historical minute.

## Consequences

+ Reproducible builds and reviewable upgrades (`scripts/update_constraints.sh`).
- Regular update toil; pins must be refreshed for security fixes.

## Security implications

Known-vulnerable versions are detected in CI; the pin files are the audit surface.
