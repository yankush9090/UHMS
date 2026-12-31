#!/usr/bin/env python3
"""Verify environment isolation and configuration-file ownership. Checks variable *names* only, never values
(values are compared for equality in one place, the infrastructure mirrors, and never printed).

Configuration sources (see docker-compose.yml header and docs/development/environment.md):
  .env           root      Compose interpolation + shared infrastructure + host port mappings
  backend/.env             backend application configuration (development only; never read in production)
  frontend/.env            public VITE_* variables only

What is verified
  Files (the real files when present, otherwise the committed `.example` templates; `--templates` forces them)
    * root .env holds only root-owned names (infrastructure credentials/ports, host ports)
    * backend/.env holds no VITE_*, no root-only host-port names, never APP_ENV=production
    * names mirrored in root and backend (infrastructure connection values) are equal
    * frontend/.env holds only VITE_* names and nothing secret-looking
  Compose (`docker compose config --format json`, run with both env files)
    * no service uses `env_file`
    * secret-bearing variables only reach the containers allowed to hold them
    * a service-prefixed variable (AUTH_*, TENANT_*, ...) only reaches its owning service
    * the gateway and the frontend hold no database credentials; the frontend only VITE_*/CHOKIDAR_*

Usage:
    python scripts/check_env_isolation.py                 # runs docker compose itself
    python scripts/check_env_isolation.py --templates     # validate only committed templates (CI)
    python scripts/check_env_isolation.py --list          # also print the variables each service receives
    docker compose config --format json | python scripts/check_env_isolation.py -
Exit code 0 = isolated, 1 = violations.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BACKEND_RUNTIME = {
    "base-service",
    "auth-service",
    "tenant-service",
    "authorization-service",
    "platform-service",
    "gateway",
}
DB_SERVICES = BACKEND_RUNTIME - {"gateway"}
MIGRATE = {f"{n}-migrate" for n in ("base", "auth", "tenant", "authorization", "platform")}

# variable-name regex -> services allowed to receive it
RULES: list[tuple[str, set[str]]] = [
    # admin database credentials
    (r"^POSTGRES_(USER|PASSWORD|DB)$", {"postgres", *DB_SERVICES, *MIGRATE}),
    # private signing keys: only the owning service
    (r"^AUTH_JWT_PRIVATE_KEY_PEM$", {"auth-service"}),
    (r"^AUTH_(OUTBOX|MFA)_ENCRYPTION_KEY$", {"auth-service"}),
    (r"^TENANT_JWT_PRIVATE_KEY_PEM$", {"tenant-service"}),
    (r"^GATEWAY_SERVICE_PRIVATE_KEY_PEM$", {"gateway"}),
    (r"^SERVICE_PRIVATE_KEY_PEM$", {"tenant-service", "authorization-service", "platform-service"}),
    # per-service role passwords
    (r"^BASE_DB_PASSWORD$", {"base-service", "base-migrate"}),
    (r"^AUTH_DB_PASSWORD$", {"auth-service", "auth-migrate"}),
    (r"^TENANT_(RUNTIME|INTERNAL)_DB_PASSWORD$", {"tenant-service", "tenant-migrate"}),
    (r"^TENANT_DB_PASSWORD$", {"tenant-migrate"}),
    (r"^AUTHZ_(RUNTIME|INTERNAL|PLATFORM)_DB_PASSWORD$", {"authorization-service", "authorization-migrate"}),
    (r"^PLATFORM_(RUNTIME|INTERNAL)_DB_PASSWORD$", {"platform-service", "platform-migrate"}),
    (r"^MIGRATION_DATABASE_URL$", set(MIGRATE)),
    # message brokers
    (r"^RABBITMQ_(USER|PASSWORD)$", {"rabbitmq", *DB_SERVICES}),
    (r"^REDIS_PASSWORD$", {"redis", *BACKEND_RUNTIME}),
    # frontend variables never reach the backend
    (r"^VITE_", {"frontend"}),
]

# Service-prefixed settings belong to one service. Cross-service names are listed explicitly (the exceptions come
# first and are the only way a foreign service may receive a prefixed name). Order matters: first match wins.
OWNERSHIP: list[tuple[str, set[str]]] = [
    # explicit, documented cross-service variables (public / non-secret by nature)
    (r"^(AUTH|TENANT|AUTHORIZATION|PLATFORM|BASE)_SERVICE_URL$", set(BACKEND_RUNTIME)),
    (r"^AUTH_JWT_(ISSUER|AUDIENCE)$", {"auth-service", "gateway"}),
    (r"^AUTH_JWKS_URL$", {"gateway"}),
    (r"^TENANT_JWT_(ISSUER|AUDIENCE)$", {"tenant-service", "gateway"}),
    (r"^TENANT_JWKS_URL$", {"gateway"}),
    (r"^AUTH_MFA_FRESHNESS_SECONDS$", {"auth-service", "platform-service"}),
    (r"^AUTHZ_(ENFORCEMENT_MODE|QUERY_ROLLOUT_STATE)$", {"tenant-service", "authorization-service"}),
    # ownership by prefix
    (r"^BASE_DB_", {"base-service", "base-migrate"}),
    (r"^AUTH_", {"auth-service", "auth-migrate"}),
    (r"^TENANT_", {"tenant-service", "tenant-migrate"}),
    (r"^AUTHZ_", {"authorization-service", "authorization-migrate"}),
    (r"^PLATFORM_", {"platform-service", "platform-migrate"}),
    (r"^GATEWAY_", {"gateway"}),
]

# names that must never reach these services at all
FORBIDDEN = {
    "gateway": r"^(POSTGRES_|DATABASE_URL$|MIGRATION_DATABASE_URL$|.*_DB_(USER|PASSWORD)$|RABBITMQ_(USER|PASSWORD|URL)$)",
    "frontend": r"(PASSWORD|PRIVATE_KEY|SECRET|ENCRYPTION_KEY|DATABASE_URL|POSTGRES_)",
}
FRONTEND_ALLOWED = r"^(VITE_|CHOKIDAR_)"

# ---- configuration files -----------------------------------------------------------------------------------------
ROOT_OWNED = re.compile(
    r"^(POSTGRES_(USER|PASSWORD|DB|PORT)|REDIS_(PASSWORD|PORT)|RABBITMQ_(USER|PASSWORD|VHOST|PORT|MANAGEMENT_PORT)"
    r"|GATEWAY_PORT|FRONTEND_PORT|[A-Z]+_SERVICE_PORT|COMPOSE_[A-Z_]+)$"
)
ROOT_ONLY = re.compile(r"^(RABBITMQ_MANAGEMENT_PORT|GATEWAY_PORT|FRONTEND_PORT|[A-Z]+_SERVICE_PORT|COMPOSE_[A-Z_]+)$")
# infrastructure connection values that appear in both files and must be identical
MIRRORED = (
    "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "POSTGRES_PORT",
    "REDIS_PASSWORD", "REDIS_PORT",
    "RABBITMQ_USER", "RABBITMQ_PASSWORD", "RABBITMQ_VHOST", "RABBITMQ_PORT",
)
SECRETISH = re.compile(r"(PASSWORD|SECRET|PRIVATE|TOKEN|ENCRYPTION|CREDENTIAL|API_?KEY)", re.I)

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


def parse_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        m = _LINE.match(raw)
        if m:
            out[m.group(1)] = m.group(2).strip().strip("\"'")
    return out


def pick(real: str, template: str, templates_only: bool) -> tuple[Path | None, str]:
    r, t = ROOT / real, ROOT / template
    if not templates_only and r.is_file():
        return r, real
    if t.is_file():
        return t, template
    return None, real


def check_files(templates_only: bool) -> tuple[list[str], list[Path]]:
    problems: list[str] = []
    root_p, root_label = pick(".env", ".env.example", templates_only)
    be_p, be_label = pick("backend/.env", "backend/.env.example", templates_only)
    fe_p, fe_label = pick("frontend/.env", "frontend/.env.example", templates_only)
    for label, p in ((root_label, root_p), (be_label, be_p)):
        if p is None:
            problems.append(f"{label}: file not found (copy it from its .example template)")
    root = parse_env(root_p) if root_p else {}
    be = parse_env(be_p) if be_p else {}
    fe = parse_env(fe_p) if fe_p else {}

    for name in sorted(root):
        if not ROOT_OWNED.match(name):
            problems.append(f"{root_label}: '{name}' is backend-owned configuration; move it to backend/.env")
    for name in sorted(be):
        if name.startswith("VITE_"):
            problems.append(f"{be_label}: '{name}' is a frontend variable; it belongs only in frontend/.env")
        if ROOT_ONLY.match(name):
            problems.append(f"{be_label}: '{name}' is Compose/host configuration; it belongs only in the root .env")
    if be.get("APP_ENV", "").lower() == "production":
        problems.append(f"{be_label}: APP_ENV=production is not allowed here (production never reads backend/.env)")
    for name in MIRRORED:
        if name in root and name in be and root[name] != be[name]:
            problems.append(f"{root_label} vs {be_label}: '{name}' differs (infrastructure mirror values must be equal)")
        if name in root and name not in be and name in ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"):
            problems.append(f"{be_label}: '{name}' is missing (needed to run backend processes on the host)")
    for name, value in sorted(fe.items()):
        if not name.startswith("VITE_"):
            problems.append(f"{fe_label}: '{name}' is not a VITE_* variable; the frontend file is public configuration only")
        if SECRETISH.search(name) or "-----BEGIN" in value:
            problems.append(f"{fe_label}: '{name}' looks secret; VITE_* values are shipped to every browser")
    used = [p for p in (root_p, be_p) if p is not None]
    print(f"  files checked: {root_label}, {be_label}, {fe_label if fe_p else 'frontend/.env (absent: ok)'}")
    return problems, used


def load(env_files: list[Path]) -> dict:
    if len(sys.argv) > 1 and sys.argv[1] == "-":
        return json.load(sys.stdin)
    cmd = ["docker", "compose"]
    for f in env_files:
        cmd += ["--env-file", str(f)]
    out = subprocess.run([*cmd, "config", "--format", "json"], check=True, capture_output=True, text=True, cwd=ROOT).stdout
    return json.loads(out)


def check_compose(services: dict) -> list[str]:
    problems: list[str] = []
    for name, svc in sorted(services.items()):
        if svc.get("env_file"):
            problems.append(f"{name}: uses env_file (forbidden; list variables explicitly)")
        env = svc.get("environment") or {}
        for var in env:
            for pattern, allowed in RULES:
                if re.search(pattern, var) and name not in allowed:
                    problems.append(f"{name}: must not receive {var}")
            for pattern, allowed in OWNERSHIP:
                if re.search(pattern, var):
                    if name not in allowed:
                        problems.append(f"{name}: must not receive {var} (owned by {', '.join(sorted(allowed))})")
                    break
        forbidden = FORBIDDEN.get(name)
        if forbidden:
            problems.extend(f"{name}: must not receive {v}" for v in env if re.search(forbidden, v))
        if name == "frontend":
            problems.extend(f"{name}: must not receive {v} (public VITE_* only)" for v in env if not re.search(FRONTEND_ALLOWED, v))
    return problems


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "-"]
    templates_only = "--templates" in args
    print("configuration files:")
    problems, env_files = check_files(templates_only)
    from_stdin = "-" in sys.argv[1:]
    print("\ncompose services:")
    try:
        services: dict = load(env_files)["services"]
    except subprocess.CalledProcessError as exc:
        print((exc.stderr or "").strip() or f"docker compose config failed ({exc.returncode})")
        return 1
    problems += check_compose(services)
    for name in sorted(services):
        env = services[name].get("environment") or {}
        set_n = sum(1 for v in env.values() if v is not None)
        print(f"  {name:24s} {len(env):3d} allowed ({set_n} set, {len(env) - set_n} optional/unset)")
        if "--list" in args:
            for var in sorted(env):
                print(f"      {var}{'' if env[var] is not None else '  (optional, unset)'}")
    if problems:
        print("\nENV ISOLATION VIOLATIONS:")
        print("\n".join(f"  - {p}" for p in sorted(set(problems))))
        return 1
    print("\nenv isolation OK" + (" (compose config from stdin)" if from_stdin else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
