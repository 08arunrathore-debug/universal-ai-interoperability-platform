# Native worker recovery console

This is a human-operator browser surface for the existing atomic
`PostgresWorkerRecovery` service, not a new recovery algorithm or scheduler.
It is mounted only on the existing opt-in private TLS human task listener.
The worker listener and browser-disabled task applications expose neither
the console nor its aliases. Existing single-claim recovery APIs are unchanged.

## Review and confirm

1. Open `/worker-recovery` on the provisioned human task listener. Enter a
   short-lived task-service token, one exact project ID and 1–32 unique
   worker IDs (one per line). The token stays in page memory.
2. Inspect the bounded pending cohort (up to 64 claims). The console shows
   the claim and task IDs, assigned worker, deadline, observed state and
   whether an attempt started. It never shows task content, provider
   credentials, payloads, results or executable bindings.
3. When at least one claim is expired, consciously select the confirmation
   checkbox and submit. The browser submits the exact observed digest and
   cohort, not a reconstructed list of claims. Active claims are included
   in the review but are never quarantined.
4. The native attempt store reobserves the entire scoped inventory inside
   one serializable transaction. If current authority, task visibility,
   binding, observed expiry or inventory changed, it refuses the operation.
   A successful confirmation records only unknown terminal outcomes for the
   expired claims, with their native audit/outbox records and reservations
   preserved. No model invocation, replay, refund or dispatch is triggered.
5. Inspect again before any further action. If a response is lost, a
   transaction might have committed; do not retry blindly.

The two same-origin POST aliases are `/v1/worker-recovery/preview` and
`/v1/worker-recovery/quarantine`. Preview accepts project and workers.
Confirmation additionally requires the reviewed SHA-256 digest and strict
boolean consent. Both require the normal task-service audience,
`platform.access`, `task.read` and `task.execution.recover`, a mapped live
human principal and current native per-task/project authorization. The
existing suspension, classified-content, recovery-hold and role gates
remain authoritative. Exact loopback Host/Origin and no-store/CSP
controls apply; no arbitrary external URL is accepted.

The UI clears the digest and consent on edits, errors and disconnect.
It suppresses stale asynchronous responses and does not automatically retry.
The server, not the browser time, determines expiration. A successful
unknown outcome is not proof that an external action did not happen.

## Verification and limits

The focused SQL-shaped HTTP fixtures cover scope, origin, malformed or
oversized cohort, active claims, stale inventory, actor binding, strict consent,
atomic two-worker quarantine, replay denial and preserved allowance.
The mandatory supervised PostgreSQL/TLS fixture reuses an expired fenced
claim, performs explicit browser quarantine in Chromium when required, checks
the recorded outcome and verifies the next independent claim is permitted.
Existing two-worker real serializable race acceptance remains unchanged.

No new database schema, runtime grants, paid inference or CI workflow changes.
The console does not provide unbounded inventory discovery, external-effect
reconciliation, connector recovery, automatic worker failover or live
production acceptance. Cross-browser and accessibility acceptance remain open.
