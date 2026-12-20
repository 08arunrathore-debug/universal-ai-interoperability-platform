# Bounded native workflow claim worker

The opt-in `PostgresWorkflowWorker` polls one immutable workflow pin
(verified workload principal, tenant, project, workflow ID and graph digest).
Trusted host code supplies the already configured native scheduler with
separate execution and outbox roles. It must authenticate the workload
independently, pin database identity, configure finite connection timeouts
and enforce the existing runtime profiles. There is no automatic deployment.

Example using an existing operator-configured scheduler and principal:

```python
from threading import Event
from platform_core.postgres_workflow_worker import PostgresWorkflowWorker, WorkflowWorkerPin

pin = WorkflowWorkerPin(principal, project_id, workflow_id, graph_digest)
stop = Event()  # Set from the host's shutdown handler.
worker = PostgresWorkflowWorker(scheduler, pin, max_polls=60, interval_seconds=1)
status = worker.run(stop=stop)
```

The worker polls serially, waits interruptibly between idle polls and
returns when a claim is acquired, when a prior claim needs inspection,
when the entire workflow is completed, on graceful stop or when the poll
limit is reached. Bounds are 1–3600 polls and 0.1–60 seconds between idle
polls. An in-flight database operation is allowed to finish on shutdown;
the resulting durable claim is reported. No hard cancellation of a native
transaction is attempted.

`POST /v1/projects/{project_id}/workflows/{workflow_id}/schedule/worker-step`
on the opt-in workload scheduler listener accepts only `expected_digest`.
It uses the same workload authentication, scopes and project policy as
claim-next. Each step checks the verified graph and the assigned worker's
existing claim state, returning only claim/task/event metadata (no execution
binding or task result). A restarted worker sees unfinished, expired, unknown
or cancelled claims and returns inspection_required, rather than acquiring
another. The final serializable claim transaction rechecks this guard to
avoid races between worker-step callers. It is a per-workflow, per-worker
guard for this interface; independent task and legacy scheduler APIs are
not changed. Unknown outcomes require operator inspection; the worker does
not retry any failed or ambiguous transaction.

A successful claim ends this invocation before further polling. A separately
authorized reviewer still must approve the exact local dispatch payload.
After the claim has a verified completed outcome, the operator can invoke
the worker again; it reconstructs state from PostgreSQL, not local memory.
The existing outbox is read without consuming global delivery receipts.
There is no provider execution, automatic admission or dispatch approval,
automatic adjudication of unknown claims, global worker capacity constraint,
external service manager or production activation in this slice.
