## Summary

<!-- What does this PR change, and why? Keep it short and accurate. -->

## Type of change

- [ ] Feature / module
- [ ] Bug fix
- [ ] Infrastructure / CI
- [ ] Documentation
- [ ] Refactor (no behaviour change)

## Validation

<!-- Paste the exact commands you ran and their results. -->

- [ ] Backend unit tests pass (`pytest tests/unit`)
- [ ] Integration tests pass (`INTEGRATION_TESTS=1 pytest tests`)
- [ ] Frontend typecheck and tests pass (`cd frontend && npm run typecheck && npm test`)
- [ ] New migrations (if any) upgrade and downgrade cleanly (`scripts/ci/check_migrations.sh`)

## Security checklist

- [ ] No secrets, keys or real credentials committed (only `.env.example` placeholders)
- [ ] No existing, already-applied migration was edited (new migration used instead)
- [ ] Authentication, authorization, RLS, tenant isolation and gateway security behaviour are unchanged (or the change is explained above)
- [ ] Frontend configuration contains public values only (`VITE_*`)

## Notes for reviewers

<!-- Risks, follow-ups, anything the reviewer should look at first. -->
