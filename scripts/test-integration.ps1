# Run the UHMS integration test suite on an ISOLATED stack (own PostgreSQL, Redis, RabbitMQ).
# Never touches the development stack. The stack is always torn down (containers, networks, volumes).
#
# Usage (from anywhere):
#   scripts\test-integration.ps1                                       # full suite: pytest -v -rs tests
#   scripts\test-integration.ps1 tests/integration/test_postgres.py -v # custom pytest arguments
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

$compose = @("compose", "-f", "docker-compose.test.yml")
$exitCode = 1
try {
    & docker @compose build
    if ($LASTEXITCODE -ne 0) { throw "docker compose build failed" }
    if ($args.Count -gt 0) {
        & docker @compose run --rm test-runner pytest @args
    } else {
        & docker @compose run --rm test-runner
    }
    $exitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = "Continue"
    & docker @compose down -v --remove-orphans *> $null
}
exit $exitCode
