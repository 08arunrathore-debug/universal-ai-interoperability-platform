# PostgreSQL durable task intents (partial)

Migration 10 adds non-executable task intent records, pinned context refs,
append-only consent/cancellation events and extends document labels to tasks.
Previous checksums remain unchanged. TaskIntentRuntimeRole can append intents,
refs, events and audit, and read project policy and pinned contexts. Other
runtime profiles deny all three tables. No context writes or arbitrary task
event mutation/deletion is granted. This is not a database tenant boundary.

PostgresTaskIntentStore.submit records a bounded objective, local capability
names, requested target agent ID (not resolved), runtime/token limits,
idempotency key and exact source input binding. The source is revalidated on
reads and approval. Explicit human-classified independent reviewer consent
requires current writer, task.approve, task.read and context permissions,
the expected revision and binding. Approval also checks the requester remains
authorized to submit and read. Rejection/cancellation are terminal. Revision
keys serialize concurrent state changes; no retry after ambiguous commit.
Events and audit append atomically. List checks current policy, DLP, labels
and exact references before returning metadata and visible cursors.

The status 'approved' is intentionally NOT the executable TaskEnvelope
'queued' status. All records explicitly return executable=False. This service
does not implement the executable task envelope, resolve agent/model
deployments, reserve costs, acquire worker claims, execute actions or deliver
events. Its immutable intent events are a foundation for a separate outbox,
not a delivery guarantee. There is no transport exposure or provider access.
The next slice must implement native registries, budget reservation,
execution approval revalidation and claim/fencing before any dispatch;
subsequent action, outbox delivery lease and unknown-outcome recovery are
required. No automatic transfer of consent to a new execution configuration.
Current policy restoration may restore visibility; there is no physical erase
or source purge workflow. In-flight snapshots cannot be revoked retroactively.
Tests use SQL-shaped fixtures only, not live PostgreSQL constraints or races.
