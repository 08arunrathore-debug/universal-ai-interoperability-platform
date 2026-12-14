# Native execution usage reporting (partial)

The supervised human task listener exposes
GET /v1/projects/{project_id}/execution-usage.
It requires the existing service audience and base scope, task.read and
the new task.usage.read OAuth scope, plus live native task.read and
audit.read policy (writer) and explicit human identity. The worker
listener has no such route. An absent/unauthorized project or unconfigured
budget is unavailable. The existing attempt role reads its existing
metadata in one read-only serializable transaction; no new grants.

Counters describe the immutable cumulative **output-token allowance**:
token_limit, reserved_output_tokens, remaining_output_tokens, and
reservation counts and token totals for admitted, claimed, started,
completed and unknown outcomes. State names describe durable records,
not live provider status; an expired claim stays in its recorded state
until authorized quarantine. All admissions retain their reservation,
including completed, cancelled, and unknown execution. No refund or
automatic retry occurs.

reported_completed_output_tokens sums unverified output-token reports
for completed attempts, including trusted record-only attempts. It does
not establish actual model usage. Unknown outcomes retain the full
reserved allowance and are not counted as zero-cost executions.
No prompt-token history, provider pricing, currency, invoice, billing
reconciliation, usage limits per user, or date-window data is inferred.
The response explicitly states billing_status=not_accounted.

No task IDs, objectives, source documents, result text, actor names,
credentials or deployment identifiers are returned. Queries include
tenant and project in every join and use fixed-size aggregate results.
Aggregate inconsistencies fail closed; this is not independent cryptographic
attestation of all underlying attempt records. Existing runtime roles,
schema, mutation routes, and cumulative budget enforcement remain unchanged.
A future FinOps dashboard and independently verified provider accounting
remain separate. Real TLS fixtures cover the empty budget, admission,
claim and completion; HTTP tests verify scope and route restrictions.
