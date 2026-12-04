# Initial isolated coding runtime

`IsolatedCodingRuntime` executes explicitly approved commands in a fresh Linux Bubblewrap namespace. It never mounts the host checkout, database, home, credentials, Docker socket or caller-supplied host paths. Only the system runtime under `/usr` and a read-only platform helper are exposed. User, PID, network and other namespaces are isolated; capabilities are dropped and environment variables are rebuilt from a fixed allowlist.

The root and device mounts are read-only. Writable memory filesystems have explicit limits: workspace 16 MiB, temporary files 4 MiB, home 1 MiB. Each process has a 512 MiB address-space limit, CPU deadline, 64-process limit, 1 MiB per-file size limit, 64 file descriptors and disabled core dumps. The host enforces an additional wall deadline (maximum 90 seconds plus cleanup allowance), bounded stream capture and namespace termination on cancellation. These are initial per-process limits, not aggregate cgroup memory/CPU quotas.

Inputs are at most 64 UTF-8 files totaling 1 MiB, normalized relative paths, bounded command arguments and standard input. Outputs are untrusted text: at most 64 files totaling 1 MiB plus bounded stdout/stderr. Symlinks, special files, multiply linked files, invalid text, excessive directory entries and recognized secrets are rejected. The sandbox helper cannot confer authority on its output. No generated output is automatically installed, committed, pushed or published.

The operator supplies trusted absolute Bubblewrap/prlimit binary paths. The runtime fails closed if Linux namespaces or binaries are unavailable; there is no host execution fallback. No HTTP endpoint exposes arbitrary execution. The calling workflow must bind the exact files and command to an authenticated approval before invoking this trusted worker interface. The [approved action API](phase2-approved-actions.md) now binds coding files, command, stdin and timeout to explicit approval before execution.

## Validation

```sh
UAIP_RUN_SANDBOX_TESTS=1 .venv/bin/python -m unittest discover -s tests -p test_coding_runtime.py
```

Real tests on the development host cover successful code/file generation, blocked host files and inherited credentials, external network denial, read-only root, workspace storage exhaustion, unsafe symlink exports, output overflow, timeout and cancellation. Default CI runs validation/fail-closed checks and explicitly skips namespace-dependent tests unless opted in. This is not a production hostile-code service: seccomp policy, aggregate cgroups, dedicated worker hosts, hardened runtime images and independent escape testing remain Phase 3 work.
