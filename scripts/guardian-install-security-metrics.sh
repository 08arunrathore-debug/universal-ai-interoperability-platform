#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="$(mktemp -d "$RUNNER_TEMP/guardian-security-metrics.XXXXXX")"
python -m venv "$dir"
"$dir/bin/python" -m pip --isolated install --disable-pip-version-check \
  --index-url https://pypi.org/simple --require-hashes --only-binary=:all: \
  --no-deps -r .github/review/security-metrics-requirements.txt
"$dir/bin/python" -m pip check
export GUARDIAN_BANDIT_BIN="$dir/bin/bandit"
export GUARDIAN_RADON_BIN="$dir/bin/radon"
python scripts/guardian_security_metrics_smoke.py
printf 'GUARDIAN_BANDIT_BIN=%s\nGUARDIAN_RADON_BIN=%s\n' "$GUARDIAN_BANDIT_BIN" "$GUARDIAN_RADON_BIN" >> "$GITHUB_ENV"
