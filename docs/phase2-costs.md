# Phase 2 cost accounting

Every newly submitted task receives a durable reservation in the same SQLite transaction as its task envelope and outbox event. Local deployments reserve and reconcile **zero provider cost**; token usage is recorded when supplied by the gateway. This is not an electricity, hosting, or subscription bill.

Amounts use integer micro-USD. Trusted operator account limits include settled spending and both active and unknown reservations. Competing reservations serialize under the task write transaction. The ledger refuses an amount above the remaining limit and refuses an actual cost above its reservation. Paid model execution remains disabled; provisioning a positive limit does not enable it.

Approval rejection and cancellation before execution release the hold. Cancellation during execution, expiry, interruption, or a call without a trustworthy result retains an unknown reservation. Late results cannot overwrite cancellation or silently release the hold. A trusted operator may call `CostLedger.reconcile_unknown` only after obtaining evidence of actual cost and optional usage; HTTP clients have no settlement endpoint. Identical reconciliation is idempotent and conflicting settlement fails.

`GET /v1/projects/{project_id}/tasks/{task_id}/cost` requires `task.read` plus current project membership. It returns reservation state and measured usage, never provider credentials. Older tasks are not backfilled with invented usage and return 404 for missing accounting.

Tests cover concurrent budget exhaustion, lifecycle settlement/release, cancellation fencing, unknown reconciliation, role revocation and atomic rollback with task events. Paid-provider prices, currency conversion, invoices and external billing reconciliation require a future provider integration and verification.
