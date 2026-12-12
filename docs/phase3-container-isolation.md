# Phase 3 container isolation

`ContainerCodingRuntime` is an optional replacement for `IsolatedCodingRuntime` in the trusted coding-action handler. Instantiate it with an operator-selected immutable image digest; approved command arguments must use binaries available in that image. There is no request-controlled image selection, host mount, network switch or host execution fallback.

The runtime requires a local Linux Docker engine with cgroup v2, memory/swap/CPU/PID controls and default seccomp. It uses an empty private Docker configuration and the fixed local socket, ignores caller environment credentials, and never pulls images during execution. Operators must separately acquire and verify an image before configuring its digest.

Each job has a fresh UUID container, unprivileged UID/GID, read-only root, no capabilities, no-new-privileges, default seccomp, no network, 512 MiB aggregate memory without extra swap, one CPU and 64 PIDs. Bounded temporary filesystems hold the workspace and scratch files. Only the trusted worker helper is mounted read-only; the checkout, database, home and Docker socket are absent. Existing input/output content checks, size bounds, approval requirements and untrusted-result labels remain in force. Deadline and cancellation cleanup removes only the generated job container.

Verification:

```sh
UAIP_RUN_CONTAINER_TESTS=1 \
UAIP_CONTAINER_IMAGE='python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7' \
.venv/bin/python -m unittest discover -s tests -p test_container_runtime.py -v
```

Four tests passed locally, including actual kernel cgroup/seccomp/no-new-privileges checks, offline execution, a read-only root, deadline and cancellation cleanup. The image digest above is the tested image, not a signature or provenance attestation.

P3.07 and P3.08 remain partial: this is a local container boundary sharing the host kernel. Dedicated worker hosts, a production scheduler, daemon access isolation, host-level egress enforcement for other connectors, escape testing and independent assessment remain outstanding. The Docker daemon and operator-selected image are trusted. This runtime does not establish microVM isolation or image supply-chain verification.

## Hosted CI acceptance gate

The `docker-runtime-integration` job runs the same four tests, including
both previously opt-in real Docker tests, on an ephemeral GitHub-hosted Linux
VM for PRs and main. It pulls the official Python 3.13 slim Bookworm AMD64
fixture image by exact manifest digest
`sha256:1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6`
([Docker Hub manifest](https://hub.docker.com/layers/library/python/3.13-slim-bookworm/images/sha256-1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6)).
The runtime itself still prohibits pulling images during execution. The
fixture is for CI, not a reviewed production workload image. Pinning is not
a vulnerability scan or signature verification. No repository secrets are
passed to the job, no credentials are persisted in checkout, and the
workflow has read-only repository permissions.

The dedicated job fails for any skipped test, failed isolation check,
or leftover generated container; its final step removes only leaked
`uaip-code-` containers on the disposable runner. Ordinary Python and
dependency-audit jobs retain opt-in guards. Never enable this workflow on
a shared or self-hosted runner; access to the Docker socket is host-level
authority. Passing this gate does not certify the host kernel or production
sandbox against all escapes.
