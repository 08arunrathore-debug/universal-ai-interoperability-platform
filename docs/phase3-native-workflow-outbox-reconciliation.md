# Native workflow outbox reconciliation

The v14+ execution outbox already records an immutable admission notification
in the same database transaction as each native task admission. The native
workflow scheduler now optionally accepts an explicit, separate outbox runtime
role pointed at the same operator-verified database. No role grants, schema,
migration or automatic provider dispatch are added.

When that role is configured on the verified workload scheduler listener,
POST /v1/projects/{project_id}/workflows/{workflow_id}/schedule/pending-claim
and POST .../schedule/claim-next take only the independently pinned
`expected_digest`. Both require task.execution.claim, task.read, context.read
and task.outbox.deliver OAuth scopes and current native policy. Human listeners
do not expose them. Each poll checks current graph, owner and worker eligibility,
dependency completion, closure and assigned native admissions. It chooses at
most one admitted task in canonical graph order, and reads its immutable
execution.admitted event using the existing restricted outbox role. Missing
events fail closed. Pending-claim returns event metadata only, not a binding.

Claim-next rechecks native graph, closure, permissions, admission binding,
reviewer, deployment and cumulative budget in the existing serializable claim
transaction. It acquires the normal single-use task claim fence. An empty
candidate returns null event and claim. Simultaneous consumers may conflict;
uncertain commit results must be inspected, never automatically replayed. A
new scheduler instance can poll the same graph after restart without memory
state. Direct task-global admission remains supported: workflow registration
does not provide additional execution authority or exclusive ownership.

The outbox read is a reconciliation hint, not a delivery lease or execution
grant. It does not acknowledge, defer, or mutate notifications used by
other consumers, including already acknowledged events. There is no
background polling daemon, automatic admission, external broker, automatic
provider execution, or recovery of an ambiguous/abandoned claim in this slice.
Subsequent dispatch still requires the existing separate consent and payload fence.
