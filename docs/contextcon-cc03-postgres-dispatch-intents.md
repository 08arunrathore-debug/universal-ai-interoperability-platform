# CC.03u — Durable native Meko dispatch intents (candidate)

The trusted PostgreSQL dispatch gate now offers `reserve_export` and
`reserve_delete`. Each recomputes the exact current authorized target using
the same native checks as the read-only gate, in one serializable write
transaction. It inserts a unique append-only intent keyed by tenant, project,
namespace, scope, operation and effect kind. Only a committed transaction
returns the immutable snapshot. Export and deletion are independent effects.

The intent references the exact journal claim revision and binds the claim
digest and a domain-separated hash of the approved target metadata. It stores
neither raw claim, payload, review identifier nor provider document ID. A
duplicate reservation, including after restart or a competing worker commit,
fails closed. Revoked reviews, invalid claims, lost authority, retention holds,
missing schema and database errors cannot return an authorized reservation.
The isolated role has SELECT/INSERT only, never UPDATE/DELETE.

## Rehearsal

Provision `DISPATCH_SCHEMA` only in the disposable PostgreSQL rehearsal after
`JOURNAL_SCHEMA`. No supported migration, production grant or network path is
introduced. The SQL-shaped fixture covers restart, scope/claim denial, revoked
review, independent effects, hold, failed commit and missing schema. The
TLS PostgreSQL CI rehearsal races two independently composed workers for the
same claim, checks one winner, deletion reservation and append-only privileges.

## Remaining boundary

A reservation is not a transferable permit, external idempotency guarantee
or proof of provider execution. Read-only preparation/recheck remains available
for diagnostics and fresh authorization only. A future trusted gateway must
reserve once, recheck at egress, never retry after an ambiguous result, and use
the existing uncertainty/reviewed reconciliation process. The snapshot must
not be handed to agents or reused. A process crash can leave an intent without
a remote effect; that is intentionally fail-closed, not automatically reclaimed.
Provider gateway wiring, externally enforced fencing, independently verified
outcome semantics, supported deployment and actual two-agent Meko acceptance
are still required.
