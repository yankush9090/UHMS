#!/usr/bin/env bash
# Regenerate backend/constraints.txt and backend/constraints-dev.txt in a Linux Python 3.12 container.
#   bash scripts/update_constraints.sh                      # keep existing pins; only add/remove what requirements*.txt need
#   bash scripts/update_constraints.sh --upgrade            # deliberately re-resolve everything to latest allowed
#   bash scripts/update_constraints.sh --upgrade-package X  # upgrade one package
# Review the diff for major-version jumps before committing.
set -euo pipefail
cd "$(dirname "$0")/.."
PY_IMAGE="python:3.12.16-slim"   # keep in sync with backend/Dockerfile
EXTRA="$*"
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd)/backend:/b" -w /b "$PY_IMAGE" sh -c "
  pip install -q --no-cache-dir 'pip-tools>=7.4,<8' >/dev/null &&
  pip-compile --quiet --strip-extras --no-emit-index-url --no-header $EXTRA --output-file=constraints.txt requirements.txt &&
  pip-compile --quiet --strip-extras --no-emit-index-url --no-header $EXTRA --output-file=constraints-dev.txt requirements-dev.txt &&
  echo 'constraints regenerated'"
