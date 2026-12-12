#!/usr/bin/env bash
set -euo pipefail
dir="$(mktemp -d "$RUNNER_TEMP/uaip-ollama.XXXXXX")"
export OLLAMA_MODELS="$dir/models"
curl --fail --location --silent --show-error --retry 3 --max-time 300 https://github.com/ollama/ollama/releases/download/v0.40.22/ollama-linux-amd64.tar.zst -o "$dir/ollama.tar.zst"
echo "6145ff43ff5238ad5ff4ddec271f45ab87e6f068dd6be8c288b95417e78c4bc2  $dir/ollama.tar.zst" | sha256sum -c -
tar --zstd -xf "$dir/ollama.tar.zst" -C "$dir"
binary="$dir/bin/ollama"
test -x "$binary"
"$binary" serve > "$dir/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; rm -rf "$dir"' EXIT
ready=0
for attempt in $(seq 1 60); do
  if curl --fail --silent http://127.0.0.1:11434/api/tags >/dev/null; then
    ready=1
    break
  fi
  kill -0 "$server"
  sleep 1
done
test "$ready" = 1
"$binary" pull "$UAIP_INJECTION_MODEL"
python - <<'PY'
import json,os,urllib.request
with urllib.request.urlopen("http://127.0.0.1:11434/api/tags",timeout=5) as r:
    models=json.load(r)["models"]
matches=[m for m in models if m["name"]==os.environ["UAIP_INJECTION_MODEL"]]
assert len(matches)==1 and matches[0]["digest"]==os.environ["UAIP_INJECTION_MODEL_DIGEST"]
PY
python scripts/run_required_integration.py test_prompt_injection_evaluation.py --minimum 2

# Run the native PG consent-to-result flow against the same real local model.
export POSTGRES_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(24))')"
echo "::add-mask::$POSTGRES_PASSWORD"
trap 'docker rm -f uai-postgres-dispatch >/dev/null 2>&1 || true; kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; rm -rf "$dir"' EXIT
docker run --detach --name uai-postgres-dispatch \
  --env POSTGRES_PASSWORD --env POSTGRES_USER=uai_ci_owner \
  --env POSTGRES_DB=uai_ci_test --publish 127.0.0.1::5432 \
  pgvector/pgvector:0.8.2-pg16@sha256:00ba258a66dac104fd5171074a0084462a64a1369d8513f3d0a634e2f24d15bc
ready=0
for attempt in $(seq 1 60); do
  if docker exec uai-postgres-dispatch pg_isready -h 127.0.0.1 -U uai_ci_owner -d uai_ci_test >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
test "$ready" = 1
port="$(docker port uai-postgres-dispatch 5432/tcp | sed -n 's/^127\.0\.0\.1://p')"
[[ "$port" =~ ^[0-9]+$ ]]
export UAI_TEST_POSTGRES_DB=uai_ci_test UAI_TEST_POSTGRES_ROLE=uai_ci_owner
export UAI_TEST_POSTGRES_DSN="host=127.0.0.1 port=$port dbname=uai_ci_test user=uai_ci_owner password=$POSTGRES_PASSWORD sslmode=disable connect_timeout=5"
echo "::add-mask::$UAI_TEST_POSTGRES_DSN"
export UAI_TEST_POSTGRES_RUNTIME_ROLES=1 UAI_TEST_POSTGRES_LIVE_MODEL=1
python - <<'PY'
import sys,unittest
suite=unittest.defaultTestLoader.discover("tests",pattern="test_postgres_persistence.py")
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() and not result.skipped and result.testsRun>0 else 1)
PY
