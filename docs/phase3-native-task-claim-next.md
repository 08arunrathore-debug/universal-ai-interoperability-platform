# Native task claim-next (controlled cohort)

The private native task workload listener can opt in by setting both
`require_project_claim_fence: true` and `enable_task_claim_next: true` in its
trusted configuration. The latter is false by default and forbidden on human
and other service profiles; both flags must be actual booleans. No additional
database grants, schema migrations or provider credentials are required on the
supported native v18/v19 deployment.

An authenticated assigned mTLS worker with `task.read` and
`task.execution.claim` can send:

```http
POST /v1/projects/{project_id}/execution/claim-next
Content-Type: application/json

{"task_ids":["first-task-id","second-task-id"]}
```

The caller supplies and orders 1–32 unique, valid task IDs in a single project.
This is a bounded, explicitly selected cohort, not discovery or a global queue.
Missing or differently assigned admissions are ignored without returning their
identifiers. Verified completed claims may be skipped; any included unknown
claim or changed recorded state requires operator inspection. The first
remaining assigned admission is selected, not bypassed on a stale approval,
model, worker, dependency, policy or budget binding. The complete cohort is
inspected before a claim is inserted.

The existing project/worker unresolved-claim fence runs before selection and
again in the shared claim path. An expired claim still blocks until reviewed
terminal recovery; an explicitly quarantined unknown task is never replayed.
After quarantine, an operator may select different independent tasks by
excluding the unknown task from the cohort. All checks and the single claim
insert, audit and outbox emission occur in one serializable transaction.
Conflicts fail closed; there is no automatic retry.

A successful response is `{"state":"claim_acquired","claim":{...},"dispatch_enabled":false}`
with the same claim metadata as the existing known-ID claim. No eligible
admission returns `{"state":"idle","claim":null,"dispatch_enabled":false}`.
An unresolved or stale state returns the existing generic 409; malformed input
returns 422. The human listener and default workload configuration do not
expose the endpoint.

Claiming does not create an admission, reserve additional tokens, start an attempt,
grant dispatch consent, run inference, return results or execute external actions.
The independent reviewer must still preview and approve the specific claim before
the assigned worker may run it. Operators should use the separate controlled
workflow service for graph scheduling and graph closure rather than using this
endpoint as a workflow scheduler.

SQL-shaped tests exercise validation, identity, expiry, completion, quarantine,
stale approval and atomic rollback. The required disposable PostgreSQL/TLS
supervised fixture exercises the route and ordered selection, unchanged
reservation/attempt/consent inventories, listener separation, and explicit recovery.
Hosted CI must pass before claiming real-service acceptance. Continuous polling,
cross-host queue coordination, automatic dispatch, production operation and
live-provider acceptance remain separate work.
