# Optional Temporal and LangGraph integration

This slice connects the existing approved local text-task lifecycle to real
Temporal Workflows/Activities and a real LangGraph coordinator. It does not
implement autonomous multi-agent coding, external connectors or a coding sandbox.

## No-key verification

Install the optional dependencies and use an already installed local Ollama model:

```sh
.venv/bin/python -m pip install -r requirements-gateway.txt -r requirements-orchestration.txt
.venv/bin/python scripts/demo_orchestration.py
```

On 2026-12-04 this passed with Temporal Python SDK 1.37.0, LangGraph 1.2.25,
LiteLLM 1.112.1 and local `llama3.2:latest`. A real SDK test server and Worker
dispatched a signed request; the graph checked the approved task, the runner
invoked local LiteLLM and returned `READY`. The workflow returned status metadata,
while generated text remained in the authorized SQLite task store. The temporary
server stopped and temporary project data was deleted. This establishes a local
integration smoke test, not the Phase 2 coding/business-automation exit scenarios.

The Temporal SDK may download its public test-server binary on first use. No
provider model is downloaded by this script. The test server is ephemeral and not
a production service or a persistence/recovery benchmark. Its legacy heartbeat
capability warning means the smoke test does not establish production-server
heartbeat-failure compatibility; task status/results remain in SQLite independently.

## Boundaries

- [Workflow definition](../platform_core/temporal_workflow.py): deterministic orchestration only; no model, filesystem or database access in workflow code.
- [LangGraph coordinator and Activity](../platform_core/orchestration.py): validate the queued task, run the existing local runner and project only status metadata into graph/workflow output. Automatic LangSmith tracing is disabled for these graph invocations.
- [Execution grants](../platform_core/execution_grant.py): HMAC-SHA256 binds tenant, project, requester, task ID, expected revision, runtime and issuance time. The worker rejects tampering, unsigned requests and grants older than five minutes (30-second future-clock allowance). It still rechecks current project membership and agent/model enablement.
- [Worker CLI](../platform_core/orchestration_worker.py): loads an existing private initialized database and private signing-key file. It uses a single Activity slot by default and connects only to a literal loopback Temporal host/port.

Long-lived signing keys and user bearer tokens are not written to workflow
history. History does contain identifiers and the short-lived signed dispatch
capability: treat it as sensitive until expiry and protect Temporal access. An
untrusted Temporal caller cannot mint a valid grant, but malicious Temporal
operators can still inspect metadata, disrupt scheduling or cause denial of
service. Temporal infrastructure and workers remain trusted. The local signing key
must be shared privately between the trusted API dispatcher and the trusted worker.
It is an application key generated locally, not a paid provider API key.

Token expiry or identity-binding revocation does not retroactively cancel an
already accepted task. Workers authorize the stored requester against current
project membership and agent/model state; they do not reuse or introspect the
original user bearer token. Revoke project membership, disable the deployment or
cancel the task to fence execution/results. Enterprise identity deprovisioning
and comprehensive workload identities remain Phase 3 work.

## Worker and API configuration

Use a private directory outside the repository for the signing key:

```sh
.venv/bin/python -m platform_core.orchestration_worker generate-key /PRIVATE/dispatch.key
.venv/bin/python -m platform_core.orchestration_worker run --db /PRIVATE/context.sqlite --signing-key /PRIVATE/dispatch.key --server 127.0.0.1:7233
```

The parent directory must already be owned by the operator and private; key files
are mode 0600, contain 32 random bytes and are never overwritten. Key bytes are
never printed. The database must already be initialized with projects, identities,
model deployments, agents and tasks. The CLI does not enroll users or invent model
configuration. Provide an operator-managed local Temporal server; the CLI does not
start or expose one. Remote Temporal/TLS deployment, key rotation and vault
integration are outside this initial profile.

For a configured API, construct `ExecutionGrants` from the private key,
`TemporalTaskDispatcher(tasks, client, grants)` and pass it as
`orchestrator=dispatcher` alongside the existing gateway on `create_app`. The
objects must share the same context store. The helper `connect_local_temporal`
connects to an explicit loopback address. A manually supplied SDK Client is trusted
operator configuration, not a client-selected endpoint.

- `POST /v1/projects/{project}/tasks/{task}/dispatch` accepts `expected_revision`, requires `task.execute`, current writer membership and ownership of a queued approved task, and returns HTTP 202 with workflow ID/dispatch metadata.
- `GET .../tasks/{task}/workflow` requires `task.read` and current membership; it returns workflow status metadata, not generated output.
- `GET .../tasks/{task}` remains the authorized source for durable task results.

The existing `/run` route remains an explicit local execution path. Choosing both
paths cannot generate twice: the SQLite claim fences execution. The workflow ID
is derived from the immutable task ID and rejects reuse. A lost start response can
be retried while the task remains queued; a running/completed task is inspected
through its durable record/status rather than rerun.

## Recovery limits

The Workflow permits one Activity attempt, heartbeats execution and waits for
Activity cancellation cleanup. It does **not** automatically retry inference after
an unknown outcome. Temporal history survives according to the operator's server
configuration; the demonstration's test server does not persist after exit.
LangGraph itself has no separate durable checkpointer here; the task store owns
execution state/results and Temporal owns workflow history.

A dispatch has a five-minute workflow execution bound and a short-lived grant.
Expired/failed dispatch before a claim can leave the task queued; inspect workflow
status, cancel the queued task or deliberately choose a new approved request.
Do not assume a new dispatch automatically refreshes authority or repeats a failed
model call. A crashed running task still uses the documented explicit expired-task
recovery and unknown-outcome state. State cancellation fences late results but does
not guarantee immediate cessation of model-service work in another process.

## Tests

The normal suite runs signature/expiry tests and private key-file tests without
framework dependencies. With optional dependencies installed, it also runs actual
LangGraph and Temporal Activity-environment tests. CI has a separate optional-
framework job for those tests. The real server test is opt-in:

```sh
UAIP_RUN_TEMPORAL_TESTS=1 .venv/bin/python -m unittest discover -s tests -p test_orchestration.py
```

`UAIP_TEMPORAL_TEST_SERVER` can point to an existing SDK-compatible test-server
binary to avoid a download. Local execution on 2026-12-04 passed all four framework
tests including the real server/worker. This does not substitute for production
Temporal recovery testing, broker integration or external-provider validation.

Primary framework references: [Temporal Python testing](https://docs.temporal.io/develop/python/best-practices/testing-suite),
[LangGraph Graph API](https://docs.langchain.com/oss/python/langgraph/quickstart).
