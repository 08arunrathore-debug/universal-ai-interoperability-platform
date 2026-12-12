# PostgreSQL transactional execution outbox (partial)

Migration 14 captures new task intent, admission, claim, local attempt and
terminal outcome inserts using same-transaction AFTER INSERT triggers. No
historical backfill or automatic replay of pre-migration events. The event
is minimal metadata (tenant/project/task/event ID, kind, creation time);
no objective, context, result, claim token, credentials or execution grant.
The trigger uses SECURITY INVOKER, a fixed pg_catalog search path and
qualified relations; PUBLIC execute is revoked after creation. Task-intent,
admission and attempt roles receive INSERT only on the outbox; they remain
trusted producers and direct SQL could fabricate metadata. Delivery role
cannot insert events or mutate task records. Schema owner must inspect
triggers, functions and grants during deployment; stop old writers and
configure new profiles before restarting. No schema-owner execution
privilege is granted to the trigger or runtime.

PostgresExecutionOutbox claims one currently visible event at a time for an
authenticated service writer with task.outbox.deliver and task.read, including
task label, source visibility and DLP. Claims and receipts are append-only,
scoped by tenant/project/event and latest attempt; database clock controls
30-second leases. A unique attempt key and serializable transactions fence
competing workers. Acknowledgement/defer is accepted only from the current
worker, exact lease token, before expiry. Acknowledgement is terminal.
Explicit failure defers with exponential backoff capped at 300 seconds;
expired unacknowledged leases can be reclaimed with a fresh token.
No silent retry of ambiguous database commits. A worker must inspect before
repeating unknown database operations. No strict FIFO or causal delivery;
consumer must tolerate out-of-order events and deduplicate by event_id.

The async publish helper accepts an operator-owned async callback and bounded
batch; timeout 10 seconds. It acknowledges only after callback returns,
defers ordinary exceptions, and leaves cancelled/failed commit leases for
expiry. Callback must durably accept/deduplicate within its own transaction;
a crash between consumer commit and receipt can redeliver. At-least-once
under continued authorized service availability, not exactly-once side effects.
No actual external broker, consumer ledger, automatic scheduling, transport
exposure, replay of task execution, or external dispatch. No guarantee
against already-disclosed metadata after policy change. Hidden events remain
undelivered; operators need monitoring and a retention/cleanup policy.
Candidate batches are bounded but total scan work can grow. No automatic
dead-letter deletion. Existing budget reservations and recovery unchanged.

Real PostgreSQL CI checks new migrations, grants, six captured events,
metadata-only receipts and rollback of a source insert. SQL-shaped fixtures
test expiry, stale acknowledgement, backoff, authorization and rollback.
Concurrent claim stress, real broker integration, durable consumer
deduplication and production security acceptance remain pending.
