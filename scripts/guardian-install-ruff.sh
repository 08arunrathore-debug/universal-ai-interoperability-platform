#!/usr/bin/env bash
# Trusted workflow installs only a hash-verified binary wheel.
set -euo pipefail
dir="$RUNNER_TEMP/guardian-ruff"
test ! -e "$dir"
python -m venv "$dir"
"$dir/bin/python" -m pip --isolated install --disable-pip-version-check \
  --index-url https://pypi.org/simple --require-hashes --only-binary=:all: \
  --no-deps -r .github/review/ruff-requirements.txt
export GUARDIAN_RUFF_BIN="$dir/bin/ruff"
python scripts/guardian_ruff_smoke.py
printf 'GUARDIAN_RUFF_BIN=%s\n' "$GUARDIAN_RUFF_BIN" >> "$GITHUB_ENV"
