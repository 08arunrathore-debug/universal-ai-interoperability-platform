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
