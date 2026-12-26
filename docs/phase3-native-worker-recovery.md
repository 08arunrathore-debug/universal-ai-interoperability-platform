# Native multi-worker recovery (partial)

`PostgresWorkerRecovery` provides a bounded operator recovery inventory for
claims assigned to multiple independently authenticated workers in one native
tenant/project. Use an existing verified restricted
`ExecutionAttemptRuntimeRole` connection. This is a trusted Python
composition, not an HTTP endpoint, a worker lease or an automatic failover
agent. Existing single-claim recovery remains unchanged.

## Inspect, then consent

```python
from platform_core.postgres_worker_recovery import PostgresWorkerRecovery

recovery = PostgresWorkerRecovery(verified_attempt_database)
workers = ["worker-a", "worker-b"]
preview = recovery.preview(authenticated_human, project_id, workers)
# Inspect every returned claim, deadline and state; explicitly confirm the
# exact inventory only after checking the workers and uncertain effects.
result = recovery.quarantine(
    authenticated_human, project_id, workers,
    expected_review_digest=preview["review_digest"], consent=True,
)
```

The input is an explicit unique list of up to 32 worker IDs. Claims remain
tenant/project scoped; the authenticated actor must be a current human with
recovery, task-read and per-task visibility. An inaccessible or invalid
claim aborts the inventory rather than returning a partial authorized
batch. The bounded scan accepts at most 64 pending claims; if exceeded,
inspect smaller worker scopes or individually resolve claims. Active and
expired claims are displayed with task/claim IDs, worker, deadline and
whether an attempt has started. No objectives, outputs, credentials or
provider usage are returned. Do not expose this report publicly.

The digest binds operator, scope, canonical worker set, exact current task
revision/binding, claim/deployment binding, reservation, attempt identity,
deadline and observed state. Confirmation re-reads the entire inventory
using the database clock in one serializable transaction. Changed state,
scope, expiry, visibility, attempts or newly acquired claims require an
updated preview. Only claims expired at the observed snapshot are
quarantined; active claims remain untouched. Unknown terminal outcomes
and their audit/outbox effects commit together or roll back together.
A second concurrent confirmer cannot create duplicate outcomes; conflict
and ambiguous commit errors require inspection, never automatic retry.

Expiry alone does not release the existing cooperating scheduler's
project/workload claim fence. After authorized terminal quarantine it
no longer counts those claims as pending, so independently approved
different tasks may be claimed. Original claims, attempts, reservations
and historical audit records remain intact. An unknown outcome does not
prove a remote effect did not occur and never authorizes replay. No refund,
admission, fresh claim, compensation, provider dispatch or result
fabrication is performed.

## Acceptance

```sh
PYTHONPATH=.:tests python -m unittest test_postgres_worker_recovery
```

Eight SQL-shaped tests cover multi-worker recovery, active/expired claims,
stale inventories, human and per-task authorization, corrupt attempts,
bounded scan, no replay and atomic rollback on audit failure. The existing
required disposable PostgreSQL claim-race fixture now additionally
synchronizes two real restricted-role recovery transactions after their
inventory reads. One commits both unknown outcomes; the other conflicts.
The fixture checks retained reservations, claims, audit and absence of
dispatch. Hosted CI must pass before reporting real PostgreSQL acceptance.

This does not implement automatic reassignment, distributed heartbeat
leases, global pool capacity, a durable broker, multi-region failover,
or remote provider recovery. Existing cooperating scheduler fences still
do not universally constrain unguarded callers. No schema migration,
CI weakening, paid API or production activation is introduced.
