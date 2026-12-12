# Initial durable local text tasks

This slice adds a durable [TaskStore](../platform_core/task_store.py), explicit
[local runner](../platform_core/task_runner.py) and transactional
[outbox publisher](../platform_core/task_outbox.py). It is the state foundation for the separate [Temporal/LangGraph integration](phase2-orchestration.md); the store itself is not an implementation of those frameworks.

## Lifecycle and authorization

```mermaid
stateDiagram-v2
    [*] --> approval: validated submission
    approval --> queued: explicit approval
    approval --> cancelled: deny or cancel
    queued --> running: requester claims expected revision
    queued --> cancelled: cancel
    running --> completed: bounded result and current authorization
    running --> failed: execution error, revocation, timeout or recovery
    running --> cancelled: cancel; late results are fenced
```

The server generates IDs, trace ID, requester identity, policy version and a
reference to a stored authorization-decision snapshot. Callers cannot supply a
tenant, requester, source identity, status, parent task, trace or authorization
reference. The source client is explicitly unattributed. An agent descriptor is
not a workload identity. The snapshot is historical metadata, never a bearer
credential or a replacement for current authorization checks.

A submission requires current writer membership, an enabled project agent/model
and a capability subset. Context references pin exact revisions in the same
project. At most 16 references, a 16-KiB objective, 4096 output tokens (or the lower
deployment limit) and 90 seconds are accepted. The initial local budget's token
limit caps output, not total prompt/completion usage. Only local models are
supported; `max_cost_usd` is fixed to zero as a routing restriction, not proof of
zero operating cost or a completed budget ledger. Cost reservations and monetary
reconciliation are **not implemented**.

Idempotency keys are scoped to tenant/project/requester and bound to a canonical
request digest. Repeating the same request returns its current durable record,
including its result, without requeueing it. Reusing a key for a changed request
returns 409. Requests enter `approval` after validation. Explicit decisions name
the expected task revision. `task.approve` scope and writer membership are required;
the approver is recorded. This is an explicit authenticated approval decision,
not proof of a physical human interaction or separation of duties. Production
identity policy must control who can obtain that scope.

Only the original requester may run an approved task. Claiming is transactional;
concurrent claims cannot both win. The runner includes pinned context as untrusted
text and invokes only the registered local text model. It never executes generated
commands, edits a repository or publishes externally. Authorization, agent/model
state, runtime budget and an opaque claim token fence completion. Cancellation
invalidates the claim, so late results cannot overwrite a cancelled task. Results
are stored as untrusted text under current project access controls.

## API

Configure the existing model gateway on `create_app` to enable task routes:

| Operation | Required OAuth scope |
|---|---|
| `POST /v1/projects/{project}/tasks` | `task.submit` |
| `GET /v1/projects/{project}/tasks`, `GET .../tasks/{task}`, `GET .../task-events` | `task.read` |
| `POST .../tasks/{task}/decision` | `task.approve` |
| `POST .../tasks/{task}/run` | `task.execute` |
| `POST .../tasks/{task}/cancel` | `task.cancel` |
| `POST .../tasks/{task}/recover` | `task.manage` |

Mutations additionally require current writer membership. Task-read routes require
current membership. Execution authorization is scoped to an already approved task;
it is independent of generic `model.generate` permission. Submission fields are
`agent_id`, `objective`, `idempotency_key`, `capabilities`, `context_refs` and optional
`max_tokens`/`max_runtime_seconds`. References use `{context_id, version}` objects.
The returned envelope projects those pins as `context_id@version` identifiers and
satisfies the existing TaskEnvelope schema. The response wraps the envelope with
`revision`, timestamps, `approval_by` and `result`.

Decision bodies require `approved` (strict boolean) and `expected_revision`.
Run/cancel/recover bodies require `expected_revision` (strict integer). Listing
uses `limit` and `after`/`next_cursor`; pages are live, not snapshots. Read events
in commit order; use the last event ID to continue polling at the tail.

## Failure recovery and events

Accepted task mutations, their audit metadata and their outbox event commit in
one SQLite transaction. Outbox payloads contain only task/state/revision/actor
metadata, not objectives, context or generated text. The trusted publisher leases
pending events, invokes an operator-owned asynchronous transport callback and
acknowledges only its current lease. Callbacks must durably accept events before
returning and deduplicate by event ID. Delivery is **at least once**: a crash after
publication but before acknowledgement can redeliver an event. Concurrent
publishers can deliver revisions out of order; consumers must use revision numbers
and reject stale updates. A local publisher is not a distributed message broker.

A crashed worker can leave a task running. After its runtime deadline plus a
30-second grace interval, a `task.manage` writer may mark it failed with
`unknown_outcome`. The old claim cannot finalize after recovery. There is no
automatic inference retry: an unknown outcome may already have consumed compute.
To request another attempt, submit a new idempotency key and obtain a new approval.
This is an intentional initial safety limit; bounded retry and full budget
reservation/reconciliation remain separate work.

A cancel operation fences state but does not guarantee immediate cancellation of
model service work in another process. HTTP-run coroutine cancellation reaps its
local child worker; server crashes and local Ollama generation can still leave
work in flight until their bounds apply. Deadline recovery uses the trusted host's
wall clock. The store and outbox remain subject to the private SQLite host trust
boundary; there is no distributed consensus or tamper-resistant audit claim.

## Real no-key demonstration

```sh
.venv/bin/python scripts/demo_task_lifecycle.py
```

On 2026-12-04 this passed with the installed local llama3.2 model through LiteLLM:
unapproved execution was blocked, a deliberate demonstration approval enabled a
real `READY` completion, duplicate submission returned the same result without
re-execution, and four outbox events were delivered and acknowledged. Temporary
data was removed. This is one local text-task workflow, **not** the roadmap's
multi-agent coding and business-automation exit scenarios. The separate [framework integration](phase2-orchestration.md) now covers a local Temporal/LangGraph path. A2A, provider coding adapters, external connectors, secure coding isolation and the execution dashboard remain outstanding.

## Signed point-to-point delivery

See [event delivery](phase2-event-delivery.md) for the durable receiver, signed HTTP adapter and opt-in isolated publisher. Distributed broker acceptance remains outstanding.

## Automatic recovery sweeps

See [task recovery](phase2-task-recovery.md) for the opt-in foreground recovery worker, shared fencing transition and bounded authorized sweeps. Unknown work is never automatically replayed.
