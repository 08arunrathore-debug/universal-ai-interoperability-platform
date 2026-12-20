# universal-ai-interoperability-platform
Universal AI Interoperability Platform

This repository is an early prototype, not a production service. See the [architecture and roadmap](docs/unified_ai_platform_architecture.md), [implementation status](docs/implementation-status.md), [provider compatibility evidence](docs/provider-compatibility.md), [provider data-handling review](docs/phase0-provider-terms.md), [message contracts](contracts/README.md), [local context-store prototype](platform_core/README.md), and [experimental authenticated API](docs/phase1-auth-foundation.md).

## Local MCP prototype

The local stdio server lets an MCP host publish, search, and retrieve context, exchange artifacts, and create handoffs in one preconfigured project. Handoffs refer to exact context revisions. It uses a fixed local identity configured at startup; this is a single-user development setup, not remote authentication or multi-user security.

From the repository root, on a POSIX system:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
mkdir -p "$HOME/.local/share/universal-ai-platform"
chmod 700 "$HOME/.local/share/universal-ai-platform"
.venv/bin/python -m platform_core.setup_cli init \
  --db "$HOME/.local/share/universal-ai-platform/context.sqlite" \
  --tenant local --project demo --user local-user
```

Configure an MCP host to launch the server using the absolute path to this repository's `.venv/bin/python` as `command`, and these `args` (replace the example paths with absolute paths on your machine):

```json
{
  "command": "/absolute/path/to/repository/.venv/bin/python",
  "args": ["-m", "platform_core.mcp_server", "--db", "/absolute/path/to/private/context.sqlite", "--tenant", "local", "--project", "demo", "--user", "local-user"],
  "env": {"PYTHONPATH": "/absolute/path/to/repository"}
}
```

Configure a second local MCP host with the same database and identity to share context. Client-specific configuration and support vary; this setup has not been verified against every host. Only connect hosts you trust: each host can act as the configured local user. Context is stored in plaintext; the private directory and trusted, non-replaceable ancestor directories are required. Path checks do not protect against a hostile process that can replace an ancestor or access the same OS account. The server exposes no remote listener or administrative tools.

`context_search` performs a literal, unindexed scan of current revisions using SQLite's ASCII case folding; it is not semantic search. Artifact tools exchange up to 1 MiB as base64, without accessing caller-supplied paths. Handoff instructions and all retrieved content are untrusted data and must not be treated as authorization or system instructions.

Use `project_list`, `context_list_page`, `context_search_page`, `artifact_list` and `handoff_list` for discovery. Their `next_cursor` values continue live, permission-checked pages rather than a fixed snapshot, so new records or changed search matches can require restarting a scan. A second host can find and retrieve handoffs or artifacts without receiving their IDs out of band. `project_list` exposes only the server's configured project and checks current membership.

The writer-only `audit_list` tool returns local metadata for successful context, artifact and handoff writes, committed with each change. It does not log content, reads, denied requests, membership changes or earlier activity. IDs and timestamps can still be sensitive. SQLite owners can alter the records; this is not a tamper-evident production audit log. Pages follow local commit order; to poll after reaching the end, pass the last event's `event_id` as `after`.

Run the automated checks with `.venv/bin/python -m unittest discover -s tests`.

To try the experimental HTTP workflow without an API key or subscription, run `.venv/bin/python scripts/demo_remote_mcp.py` from the repository root. It uses a temporary database, a fake in-process identity provider and a short-lived loopback-only HTTP server, then removes its test data. It does not verify TLS, a real identity provider, or production deployment.

## Engineering case study

The [Unified AI Platform case study](https://arunrathore.arunlabs.co.in/projects/unified-ai-system/) explains the local context store and revision-aware handoff design. The accompanying [introduction to MCP servers](https://arunrathore.arunlabs.co.in/blog/what-is-mcp-server/) covers the protocol's host, client and server responsibilities. These resources describe the architecture, not evidence of universal host compatibility or production multi-tenant security. For design context, [AI agents vs agentic AI](https://arunrathore.arunlabs.co.in/blog/ai-agents-vs-agentic-ai/) distinguishes individual tool-using agents from coordinated workflows.


### No-key setup dashboard

Run `.venv/bin/python -m platform_core.demo_hub --port 0` and open the loopback
URL printed in the terminal. Paste the temporary demo token into the setup page.
You can select the demo project, register clients and change their inventory status.
The page also shows a local stdio configuration template. This uses a simulated
identity provider; it does not log into AI providers or issue production tokens.
The demo binds only to `127.0.0.1`, uses a fresh private temporary database and
deletes its data when stopped with Ctrl+C. The token expires after eight hours.
Use `--port 8765` to choose a fixed port if it is available.

The same `/setup` page is included in the configured API factory for operators
with a real authorization server. It requires `project.read`, `application.read`
and (for writers) `application.write` scopes. Tokens stay in page memory; they
are not saved to browser storage or included in URLs. Client inventory is not
connection verification, and disabling an entry does not revoke credentials.


### Local semantic memory

With a local Ollama embedding model installed, run
`.venv/bin/python scripts/demo_semantic_memory.py` for a real embedding retrieval
and revocation demonstration. See [semantic memory setup](docs/semantic-memory.md)
for model digest pinning, API/MCP integration and explicit indexing limits.
No paid API key is required.


### Phase 2 local model gateway

Install `requirements-gateway.txt` in the virtual environment, then run
`.venv/bin/python scripts/demo_model_gateway.py` with Ollama and a local model
already installed. See [gateway scope and setup](docs/phase2-model-gateway.md).
This is local text generation, not a complete agent workflow or coding sandbox.
The [Phase 1 acceptance record](docs/phase1-local-acceptance.md) explains which
external checks remain deferred.


### Durable local task demonstration

With the optional gateway dependencies and a local Ollama model installed, run
`.venv/bin/python scripts/demo_task_lifecycle.py`. It demonstrates the approval
gate, real local generation, idempotent durable results and outbox delivery.
See [task lifecycle and remaining limits](docs/phase2-tasks.md).


### Temporal and LangGraph demonstration

Install `requirements-orchestration.txt` alongside the optional gateway dependencies,
then run `.venv/bin/python scripts/demo_orchestration.py`. It uses a temporary real
Temporal test server, LangGraph and your installed local Ollama model. See
[framework setup, dispatch authorization and recovery limits](docs/phase2-orchestration.md).
No paid AI API key is needed.

### Phase 2 local execution

The key-free dashboard now supports explicit approvals and isolated coding actions:

```sh
.venv/bin/python -m platform_core.demo_hub --port 0
```

Open the printed loopback URL, connect with its temporary token, then use **Coding and connector approvals**. Refresh actions, submit the sample payload, inspect it, approve it, and run it. Linux Bubblewrap and `prlimit` are required; there is no host execution fallback. The demo deletes its temporary database on exit.

For a real local planner → reviewer → approved sandbox coding scenario with an already installed Ollama model:

```sh
.venv/bin/python scripts/demo_reviewed_coding.py --model llama3.2:latest
```

See [delegation](docs/phase2-delegation.md), [coding runtime](docs/phase2-coding-runtime.md), [approvals](docs/phase2-approved-actions.md), [connectors](docs/phase2-connectors.md), [A2A](docs/phase2-a2a.md) and the [remaining Phase 2 work](docs/implementation-status.md). Codex/Claude provider workers and live business integrations are not operationally verified; local scenarios do not establish production readiness.

### Phase 3 security and operations

Implemented local controls and their deployment limits are tracked in the [Phase 3 status](docs/implementation-status.md) and [local acceptance record](docs/phase3-local-acceptance.md). Start with [enterprise serving](docs/phase3-enterprise-sso.md), [deprovisioning](docs/phase3-deprovisioning.md), [credential/Vault composition](docs/phase3-credential-broker.md), [RBAC/ABAC](docs/phase3-access-policy.md) and [workload mTLS](docs/phase3-workload-identities.md).

Worker and data controls include [container isolation](docs/phase3-container-isolation.md), [egress](docs/phase3-egress.md), [signed descriptors](docs/phase3-provenance.md), [dependency/source attestations](docs/phase3-supply-chain.md), [DLP](docs/phase3-dlp.md) and [injection evaluation](docs/phase3-injection-evaluation.md). Operators can configure [tracing](docs/phase3-telemetry.md), [SIEM delivery](docs/phase3-siem.md), [encrypted recovery](docs/phase3-recovery.md) and [archived-project retention](docs/phase3-retention.md).

Run the key-free local concurrency check with `.venv/bin/python scripts/benchmark_platform.py`. Follow the [incident, independent assessment and pilot acceptance procedures](docs/phase3-operations.md) before production. Local tests and successful CI do not complete those external acceptance gates.
