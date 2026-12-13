#!/usr/bin/env bash
# Reuse the already reviewed, checksum-pinned Ollama release and model.
set -euo pipefail
dir="$(mktemp -d "$RUNNER_TEMP/guardian-ollama.XXXXXX")"
export OLLAMA_MODELS="$dir/models"
server=''
setup_complete=0
cleanup() {
  local rc=$?
  trap - EXIT
  if [[ "$rc" != 0 && "$setup_complete" == 0 ]]; then
    python scripts/pr_guardian.py setup-failed || true
  fi
  if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; fi
  rm -rf "$dir"
}
trap cleanup EXIT
env -u GH_TOKEN curl --fail --location --silent --show-error --retry 3 --max-time 300 https://github.com/ollama/ollama/releases/download/v0.40.22/ollama-linux-amd64.tar.zst -o "$dir/ollama.tar.zst"
echo "6145ff43ff5238ad5ff4ddec271f45ab87e6f068dd6be8c288b95417e78c4bc2  $dir/ollama.tar.zst" | sha256sum -c -
tar --zstd -xf "$dir/ollama.tar.zst" -C "$dir"
binary="$dir/bin/ollama"
test -x "$binary"
env -u GH_TOKEN -u GITHUB_TOKEN "$binary" serve > "$dir/server.log" 2>&1 &
server=$!
ready=0
for attempt in $(seq 1 60); do
  if curl --fail --silent http://127.0.0.1:11434/api/tags >/dev/null; then ready=1; break; fi
  kill -0 "$server"
  sleep 1
done
test "$ready" = 1
env -u GH_TOKEN -u GITHUB_TOKEN "$binary" pull llama3.2:latest >/dev/null 2>&1
# Python independently verifies the pinned model digest before review.
setup_complete=1
python scripts/pr_guardian.py review
