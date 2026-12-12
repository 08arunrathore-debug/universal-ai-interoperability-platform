#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update
sudo apt-get install -y --no-install-recommends bubblewrap apparmor-utils
/usr/bin/bwrap --version
if ! /usr/bin/bwrap --unshare-user --unshare-pid --ro-bind / / -- /usr/bin/true; then
  # Ubuntu 24.04 restricts unprivileged user namespaces via AppArmor.
  # Targeted profile on the ephemeral runner, not a global sysctl bypass.
  printf '%s\n' 'abi <abi/4.0>,' 'include <tunables/global>' 'profile uaip-ci-bwrap /usr/bin/bwrap flags=(unconfined) {' '  userns,' '}' | sudo tee /etc/apparmor.d/uaip-ci-bwrap >/dev/null
  sudo apparmor_parser -r /etc/apparmor.d/uaip-ci-bwrap
fi
/usr/bin/bwrap --unshare-user --unshare-pid --ro-bind / / -- /usr/bin/true
