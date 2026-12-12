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
