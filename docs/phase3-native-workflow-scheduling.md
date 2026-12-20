# Native consent-bound workflow scheduling

This stage connects registered workflow identities to the existing native task
admission and claim fence. It is opt-in and does not change schema, privileges,
deployment or provider configuration.

## Human listener

POST /v1/projects/{project_id}/workflows/{workflow_id}/schedule/preview
requires task.read, context.read and task.execution.approve. Input is the
independently pinned expected_digest and a worker identity. The scheduler
validates workflow ownership, canonical graph membership, current task and
context access for all parties, and verified predecessor outcomes. It selects
the first ready task in canonical topological order with task ID tie-breaking.
The response contains the chosen task, agent, requested token allowance,
native execution binding and workflow schedule_binding, not task objectives
or result bodies.

POST /v1/projects/{project_id}/workflows/{workflow_id}/schedule/approve
takes the same input plus schedule_binding and explicit consent=true.
It reselects the candidate and recomputes both bindings in the *same*
serializable transaction that appends the existing execution admission,
reserves the cumulative token budget and records audit evidence. If graph,
candidate, authority or binding changed, the request fails closed. Ordinary
task approval and a separate human execution reviewer remain mandatory.

## Verified workload listener

POST /v1/projects/{project_id}/workflows/{workflow_id}/schedule/claim
requires task.read, context.read, task.execution.claim, verified mTLS peer
metadata and matching OAuth service binding. The body includes expected_digest,
task_id and the native admission binding. It revalidates membership,
prerequisites, reviewer and worker visibility, then uses the same native
transactional claim fence as direct task claims.

The durable records are the existing task-global admission and single-use
claim, unique on tenant/project/task. No second scheduler queue can bypass
those constraints. Audit events for workflow.admit and workflow.claim are in
the same transaction as the corresponding native event. Unknown commits are
never automatically replayed. The consent envelope binds a preview to the
specific workflow identity, digest, task, reviewer and worker. The stored
admission is intentionally task-global rather than an exclusive workflow
reservation; a separately authorized normal task claim can use it subject to
the same prerequisite and worker checks. Multiple registered workflows may
reference the same task; none can claim it twice.

## Boundaries and verification

The explicit preview/approve/claim cycle is a one-task-at-a-time scheduler
step, not unattended orchestration or a daemon. It grants no dispatch consent,
does not invoke models, and returns dispatch_enabled=false. Native v18 is
the disposable real-PG acceptance target; v19 candidate privileges remain
additive but no production deployment is enabled. If an earlier schema role
cannot verify outcomes, scheduling must fail closed.

SQL-shaped regressions exercise deterministic selection, stale consent,
workflow and digest mismatch, audit rollback, independent approval, cancellation
before claim, and duplicate native and scheduler claim rejection after process
restart. The native v18 fixture exercises restricted role OAuth previews and
admission plus verified workload cancellation rejection and bearer-only rejection.

Next: explicitly authorized cross-agent result handoffs, idempotent workflow
lifecycle management, and a durable autonomous scheduling/outbox integration
with independently approved dispatch policy.
