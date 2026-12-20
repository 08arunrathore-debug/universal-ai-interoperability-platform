# Opt-in native multi-workflow supervision

The trusted host can supervise an explicit ordered set of 1–32 independently pinned workflow identities using the existing PostgreSQL scheduler and separate execution and outbox roles. All pins must share a verified workload principal and project. Duplicate workflow IDs, even with different digests, are rejected. The supervisor never discovers or enrolls new workflows automatically.

```python
from threading import Event
from platform_core.postgres_workflow_worker import WorkflowWorkerPin
from platform_core.postgres_workflow_supervisor import PostgresWorkflowSupervisor

pins = [
    WorkflowWorkerPin(principal, project_id, workflow_a, digest_a),
    WorkflowWorkerPin(principal, project_id, workflow_b, digest_b),
]
stop = Event()
supervisor = PostgresWorkflowSupervisor(scheduler, pins, max_rounds=10, interval_seconds=1)
report = supervisor.run(stop=stop)
```

Each bounded round calls the native worker step serially in the configured order. Completed workflows are skipped for the rest of this run. The first new claim or existing inspection barrier stops the entire invocation and reports its metadata, including a claim committed during graceful shutdown. Otherwise the run ends when all workflows complete, stop is signaled, or the round limit is reached. The limit is 1–60 rounds (at most 1,920 steps); the interval is 0.1–60 seconds. The host must enforce finite database connection/statement timeouts. Shutdown is cooperative, not hard transaction cancellation.

The thread-safe `status()` method returns run-local aggregate metrics: state, workflow count, rounds entered, steps started and finished, counts of native outcomes, errors and whether a step is in flight. It returns no identifiers, task data, execution grants or exception details. This is process-level status, not database liveness, durable telemetry or an HTTP monitoring endpoint. A failed step may have committed: errors propagate, the instance becomes permanently failed and cannot be reused. An operator must resolve ambiguous outcomes before a new run. Other completed runs are also single-use.

The supervisor is not a global concurrency or capacity fence: another instance or independent task API may act concurrently, and a barrier on a later pin is not preflighted before earlier pins. Configure the ordered set with that in mind. Existing per-workflow native checks, approval, claim and dispatch fences remain authoritative. No new admission, consent, provider invocation, retries, automatic recovery, API credentials, migration or production deployment is needed.
