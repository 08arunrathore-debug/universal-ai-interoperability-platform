# Native v19 atomic execution token accounting

The trusted PostgresLocalDispatch constructor supports explicit
accounting_version=19. Existing native task listeners still construct the
default v18 service. No public request parameter enables accounting mode.

The v19 path requires the token ledger and actual SELECT/INSERT privileges
before any provider invocation. The same checks run again during consent
and terminal revalidation. The local provider response must include strict
bounded integer prompt and completion counts. The completion count must
remain within the immutable execution reservation.

The completed outcome, completion audit event, outbox event and execution-
bound usage record are appended in one existing serializable transaction.
Usage metadata binds the tenant, project, task, claim, attempt, outcome,
dispatch consent and revalidated pinned model. A failed usage append rolls
back the terminal outcome and its events. The already committed attempt
cannot be replayed; recovery can record an unknown outcome after expiration.
No refund, duplicate provider call, retry or historical backfill is performed.
Provider-reported counts are not verified billing or actual financial charges.

SQL-shaped tests cover the exact usage record, append failure, missing
privileges, replay rejection and existing consent/revocation/deadline
behavior. Required hosted PostgreSQL CI extends the v19 archive rehearsal
with a real restricted dispatch role on the disposable independent reference
after all reference verification has finished. It tests exact model and
token bindings, one-shot invocation, failure after a real usage insertion
and atomic outcome/outbox rollback. Removing the ledger INSERT grant
blocks inference before an attempt begins. Fixture CONNECT is revoked
after the drill. No production credentials or model endpoint are used.

The remaining deployment step must explicitly coordinate the v19 owner
ledger, runtime grant inventory, readiness checks, native task API wiring
and recovery gate selection before enabling a v19 listener. Model-level
reporting and provider billing reconciliation remain separate.
