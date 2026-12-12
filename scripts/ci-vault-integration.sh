#!/usr/bin/env bash
set -euo pipefail
dir="$(mktemp -d "$RUNNER_TEMP/uaip-vault.XXXXXX")"
curl --fail --location --silent --show-error --retry 3 --max-time 180 https://releases.hashicorp.com/vault/2.2.2/vault_2.2.2_linux_amd64.zip -o "$dir/vault.zip"
echo "5700edf139113609962fe371af7d2a53de8ecb720d545dc39b43de204515d3c4  $dir/vault.zip" | sha256sum -c -
unzip -q "$dir/vault.zip" -d "$dir"
test -x "$dir/vault"
"$dir/vault" version
echo "UAIP_VAULT_BINARY=$dir/vault" >> "$GITHUB_ENV"
