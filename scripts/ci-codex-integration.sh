#!/usr/bin/env bash
set -euo pipefail
dir="$(mktemp -d "$RUNNER_TEMP/uaip-codex.XXXXXX")"
curl --fail --location --silent --show-error --retry 3 --max-time 180 https://github.com/openai/codex/releases/download/rust-v0.177.3/codex-npm-linux-x64-0.177.3.tgz -o "$dir/codex.tgz"
echo "1f073be2c74e5e2377e7e0590ba428b1638f38e22939bc1796f8d9040187c008  $dir/codex.tgz" | sha256sum -c -
tar -xzf "$dir/codex.tgz" -C "$dir"
binary="$(find "$dir" -type f -name codex -print -quit)"
test -n "$binary"
test -x "$binary"
"$binary" --version
echo "CODEX_MCP_HOST_BINARY=$binary" >> "$GITHUB_ENV"
