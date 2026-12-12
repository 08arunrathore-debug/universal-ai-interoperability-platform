# Automatic expired-task recovery (P2.16)

The task store now supports bounded recovery sweeps in one explicitly configured
tenant/project. A trusted local worker may run a single sweep or foreground
periodic recovery, with current writer membership and task.manage permission.
It does not impersonate the requester or bypass inherited document restrictions.

```sh
python -m platform_core.task_recovery_worker --db /PRIVATE/hub.sqlite \
  --tenant tenant --project project --user recovery-service --limit 50
python -m platform_core.task_recovery_worker --db /PRIVATE/hub.sqlite \
  --tenant tenant --project project --user recovery-service --limit 50 --interval 15
```

Use an existing initialized private database and provision a dedicated service
principal using trusted administration. If project policy is enabled, grant
only required operations and clearance; hidden tasks are not recovered by that
principal. No service, timer or startup configuration is installed automatically.
The worker reports counts only and stops on authorization or database errors.
An operator must monitor it and investigate failures or hidden expired tasks.

Each transaction captures server time, selects up to 100 visible running tasks
whose runtime deadline plus the existing 30-second grace period has elapsed,
and fences each claim. It marks the result unknown_outcome, clears the claim
and deadline, retains unknown cost reservations, writes one failed-state event
and records audit metadata. All mutations roll back together on failure.
The existing per-task revision-checked recovery uses the same transition.
Concurrent sweeps serialize through SQLite; late worker completion cannot
overwrite the fenced record. Queued, cancelled and completed tasks are not
recovered or requeued. No provider call, external action, inference retry or
automatic reconciliation is performed. A stale worker may still be running
outside the database; fence it operationally before any newly approved attempt.

The default limit of 50 and optional 5–300 second interval are local operator
choices, not a distributed scheduler. Time is the trusted host wall clock.
The batch bounds mutations, not every possible scan cost. A failed batch stops
rather than silently bypassing audit or accounting errors. Unknown cost
reconciliation still requires trusted evidence. External approved actions
require their existing explicit recovery procedure; no safe universal action
deadline or automatic external-effect replay is introduced.

Tests cover deadline/grace, isolation, document inheritance, policy and
membership revocation, concurrent recovery, transactional rollback, late
completion fencing and the real one-shot CLI. Distributed worker heartbeats,
provider-side cancellation confirmation, remote crash drills, monitoring and
safe retry policies remain outstanding.
