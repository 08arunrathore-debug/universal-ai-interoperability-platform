# PostgreSQL configuration-bound execution admission (partial)

Migration 12 adds an immutable project cumulative output-token allowance,
append-only admission records and single-use claim fences. No dispatch.
ExecutionBudgetAdmin is owner-only; an explicit cap is required. Reservations
consume the cap permanently in this slice, even if a task is cancelled or
claim fails. No actual input-token, monetary, runtime or provider usage
accounting, release, replenishment or override. Serializable aggregate reads
and inserts are intended to prevent concurrent overbooking; serialization
conflicts are not retried automatically. A real parallel-race acceptance test
remains required.

ExecutionAdmissionRuntimeRole reads current task intents, pinned context,
policies and registry; it may append admissions, claims and audit only.
Existing runtime profiles deny these three tables. It cannot modify tasks,
registry or budget. No tenant RLS. Preview binds the exact approved intent,
deployment revisions, reviewer, assigned worker, token/runtime request and
cap. Consent must be explicit; original intent approval, original reviewer,
independent execution reviewer, requester and service worker are revalidated.
Only a single immutable claim is permitted per task. Claim rechecks current
authorization, pinned source integrity, cancellation and deployment binding.
No automatic replay or expiry/reassignment. Unknown commit outcomes require
operator inspection. Snapshot authorization cannot recall already disclosed
data. The claim ID is a durable future fence, not a bearer authorization.

All returned records explicitly set dispatch_enabled=False. No provider
invocation, completion, attempt results, action persistence, outbox delivery,
lease renewal, recovery or transport activation. A later service must enforce
claim identity, deadlines, token limits, current source/deployment/approval
and external side-effect policy at dispatch and result commit. The disposable
real PostgreSQL gate also checks the new role and the admission/claim smoke
path; production activation remains separate.
