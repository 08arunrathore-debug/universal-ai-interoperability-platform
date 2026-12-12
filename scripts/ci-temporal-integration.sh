#!/usr/bin/env bash
set -euo pipefail
dir="$(mktemp -d "$RUNNER_TEMP/uaip-temporal.XXXXXX")"
curl --fail --location --silent --show-error --retry 3 --max-time 180 https://github.com/temporalio/sdk-java/releases/download/v1.42.0/temporal-test-server_1.42.0_linux_amd64.tar.gz -o "$dir/server.tar.gz"
echo "ccef8814fe9207483ffd21db3588455f85f5cbf47b53c43e66e87d7afd0fd334  $dir/server.tar.gz" | sha256sum -c -
tar -xzf "$dir/server.tar.gz" -C "$dir"
binary="$(find "$dir" -type f -name temporal-test-server -print -quit)"
test -n "$binary"
test -x "$binary"
echo "UAIP_TEMPORAL_TEST_SERVER=$binary" >> "$GITHUB_ENV"
