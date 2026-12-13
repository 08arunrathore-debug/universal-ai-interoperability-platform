# Required hosted integration checks

Five independent jobs cover the eight remaining original opt-in tests. They run
on disposable GitHub-hosted VMs on PRs and main, without repository secrets
or persistent credentials. The helper requires a successful result, the
minimum expected test count and zero skips in each targeted suite. Existing
default-suite guards remain intact; no test is substituted with a fixture.

| Job | Real tests | Target |
| --- | ---: | --- |
| bubblewrap-integration | 4 | Distribution Bubblewrap on Ubuntu 24.04; scoped AppArmor profile only if required |
| temporal-server-integration | 1 | Temporal test server 1.42.0, locked SDK/LangGraph |
| codex-host-integration | 1 | Codex 0.177.3, offline app-server |
| vault-integration | 1 | Vault 2.2.2, loopback temporary TLS server |
| ollama-injection-integration | 1 | Ollama 0.40.22, pinned Llama 3.2 digest |

Official binary release assets are SHA-256 pinned in the workflow. Ubuntu
packages are acquired through the distribution's signed package repository.
The test server is provided explicitly to the SDK, avoiding dynamic download.
The Ollama daemon is loopback-only and the model manifest digest must match
the existing local evidence. Only the public model is downloaded; no API keys
or remote inference. A mutable tag resolving to a different digest fails.
Binary pins need deliberate review/refresh; hashes alone are not signature
verification, vulnerability scans or independent production acceptance.

The PostgreSQL gate additionally reuses the same pinned Codex binary for a
credential-free native stdio interoperability scenario; the Docker gate is
unchanged. This adds actual host protocol evidence, not a model turn or
multi-product acceptance. Generic CI
may still show skips; use the independent jobs to establish actual coverage.
The jobs are bounded and fail on missing prerequisites, not silently skip.
Bubblewrap uses a scoped namespace policy on the disposable VM; no global
AppArmor or user namespace bypass. Codex is credential-free but is not an OS
sandbox. The local model test verifies authorization boundaries, not general
prompt-injection resistance. Vault dev mode and Temporal time-skipping
server are test-only, not production infrastructure. No live customer data.
