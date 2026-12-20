# Consent-bound native workflow execution and interrupted claim recovery

The opt-in workflow execution listener reuses the existing native dispatch
and attempt roles on the same operator-verified PostgreSQL database. It is
separate from the task and scheduling listeners and is not automatically
deployed. The workload principal and human reviewer are independently
verified using the existing identity controls.

Routes under
`/v1/projects/{project_id}/workflows/{workflow_id}/tasks/{task_id}`:

- Human POST `/dispatch/preview` and `/dispatch/approve`: require
  task.local_dispatch.approve, task.read and context.read, the pinned
  expected_digest and claim_id. Approve also requires the preview's
  dispatch_binding and explicit consent true.
- Verified workload POST `/dispatch/run`: requires task.local_dispatch.run,
  task.read and context.read, the same digest, claim ID and dispatch binding.
  Returns outcome metadata only; authorized native task reads retain output.
- Human POST `/recovery/inspect` and `/recovery/quarantine`: require
  task.execution.recover, task.read and context.read, the digest and claim ID.
  Quarantine additionally requires explicit consent true and an expired,
  nonterminal claim; the native terminal unknown outcome is irreversible
  and does not authorize replay. Inspection returns metadata only.

The workflow binding domain separates each graph identity and digest from
unscoped task dispatch consent; no approval can be reused across workflows
or between these interfaces. The existing immutable task-global consent
record and single-attempt fence prevent duplicate provider invocation. The
same transaction that reviews, records an attempt, prepares provider input
or commits results revalidates current graph membership, visibility,
dependencies, authorizations, deployment and consent.

Closing prevents new workflow dispatch and input preparation; closing
during an already-started provider call does not recall it or prevent a
valid completion by itself. Any other revocation or changed dependency
still fails closed. An interrupted attempt or uncertain commit is not
automatically replayed. Once the deadline has elapsed an authorized human
may explicitly quarantine it, even when the workflow is closed. If graph
authorization is no longer available, the separate existing task-scoped
recovery API remains available subject to its own permissions. Unknown
claims require operator adjudication/new independently approved tasks.

No migration, new grants, paid API, automatic approval, background model
execution, provider fallback or production activation is introduced.
