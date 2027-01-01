# CC.03j: isolated PostgreSQL native export-review candidate

This increment adds durable, append-only Meko export approval and revocation
records, using the existing PostgreSQL promotion authority from
[CC.03i](contextcon-cc03-postgres-authority.md). It does not start dispatch,
enable an API, create credentials, change native role privileges, or add a
migration to either supported chain.

## Schema and role gate

`platform_core.postgres_meko_review.REVIEW_SCHEMA` is a fixed, unnumbered
candidate DDL tuple for a fresh, disposable, independently reviewed PostgreSQL
database containing the existing native knowledge schema. It is deliberately
not part of the v18/v19 supported migrations or the separate v20 candidates.
Do not apply it to an existing deployment. A future activation PR must
review migration ordering, catalog/role inventory, backups and recovery,
exact statement/constraint behavior on a real PostgreSQL server, and
least-privilege service composition. No automatic schema creation occurs
when constructing the review authority.

The reviewed isolated role must have the existing native promotion
authorization reads, scoped native audit insert, and only SELECT/INSERT
on the two candidate tables. It must not have UPDATE, DELETE, TRUNCATE,
DDL, owner or grant authority on the candidate tables. Separate trusted
database authentication and deployment role verification are required.
This module receives a trusted database composition, not caller-provided
credentials. Direct privileged database access remains a trusted boundary.

## Review and revocation

```python
from platform_core.postgres_meko import PostgresMekoAuthority
from platform_core.postgres_meko_review import PostgresMekoExportReviews

authority = PostgresMekoAuthority(review_database, export_scope)
reviews = PostgresMekoExportReviews(authority)
preview = authority.preview_export(authenticated_human, promotion_id)
# Independently inspect the exact native promoted source before consenting.
review_id = reviews.review_export(
    authenticated_human, promotion_id,
    expected_payload_hash=preview["payload_hash"],
    request_key="unique-review-request",
    consent=True,
)
# A future independently wired worker must pass the full exact staged row.
# The callback is only an authority check, not a dispatch operation.
allowed = reviews.authorize_export(export_scope, {
    **preview, "review_id": review_id, "reviewer": authenticated_human.user_id,
})
reviews.revoke(authenticated_human, review_id, expected_revision=1)
```

Creation uses a serializable native write transaction: current independent
human authority, worker rights, native immutable source, retention,
classification, DLP and exact canonical envelope are checked together.
The approval stores only opaque scope/operation/promotion/content/payload
bindings, reviewer identity, hashed request key and current approver,
reviewer namespace grant, worker namespace grant and namespace revisions.
It records the actual human actor and review ID in native knowledge audit
within the same transaction. No title, content, provider credentials or
raw request key is persisted.

The scoped request key is unique per reviewer. Repeating the same current
request returns the original review ID without a second audit record;
changing the promotion, pinned revision, payload or replaying a revoked
request conflicts. A fresh explicit consent with a fresh key is required.
An uncertain transaction outcome should be inspected using the exact same
request key rather than blindly retrying with new IDs.

Revocation adds a separate immutable terminal record and native audit event
at revision 2. It requires a current independent human approver for that
exact scope, but does not require the source still to exist or the worker
still to have authority. It never deletes the review record or source.

The trusted callback checks the stored exact operation, payload,
promotion and content hashes, reviewer and review ID; rejects revoked or
wrong-scope records; and re-evaluates the promotion and all pinned/current
native grants in a fresh read-only serializable transaction. Storage or
policy failure returns false. Removing and regranting a pinned approver or
namespace grant does not revive the old review. As with native reads,
a concurrent change after the transaction can race an already-started
operation. The future dispatcher must independently check immediately
before egress, bind the exact bytes and receipt, and handle uncertain
outcomes without blind retries.

## Verification and remaining gates

Run `PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_postgres_meko_review.py' -v`.
Nine offline tests exercise append-only audit and review persistence,
restart/idempotency, scope and payload binding, consent, stale and revoked
approval, grant re-issue, promotion revocation/expiry, DB failures and
atomic rollback. The SQL-shaped fixture adapts PostgreSQL collation and
regex constraints to SQLite; it is not real PostgreSQL schema, concurrency
or privilege verification. The candidate tables are not active by default.

Next are real PostgreSQL candidate schema/role rehearsal, durable distributed
journal and receipt mapping, lifecycle/deletion/recovery/retention integration,
explicit authenticated control-plane wiring, installed Meko contract and
two-real-agent acceptance. CC.03 remains partial, with no production
activation or provider dispatch.

### CC.03k: mandatory disposable PostgreSQL rehearsal

The existing `postgres-integration` check now runs
`tests/test_postgres_meko_rehearsal.py` after the original required suite.
CI creates a fresh `uai_ci_meko_review` database in its pinned PostgreSQL 16/
pgvector container (TLS verification required), leaving the original fixture
database untouched. The test checks the initial v18 schema does not contain
the candidate tables, explicitly provisions the fixed DDL, and verifies
that the migration ledger stays at v18. The owner seeds synthetic authored
knowledge and promotion; a distinct restricted login issues/revokes reviews.

The fixture verifies exact table privileges, denied DDL/updates/deletes/
truncation and native grant mutation, real unique/check/foreign-key
constraints, TLS, cross-scope and service-actor denial, concurrent same-key
issuance with conflict inspection, restart replay, audit-write denial and
transaction rollback, terminal revocation and invalidation after a worker
grant is removed and reissued. The job fails on a skip or missing test.
The disposable container is removed by the existing cleanup trap.

The role inventory is deliberately limited to this authored-source fixture;
derived-source and distributed dispatcher roles require separate review.
The default and supported migration chains and existing production roles
are unchanged. This is a CI rehearsal, not production authorization or
provider acceptance. Local discovery skips it without the explicit
`UAI_TEST_POSTGRES_MEKO_REHEARSAL=1` opt-in and dedicated loopback TLS DSN.
Do not point it at an existing or production database. Real execution
evidence must come from the completed required PostgreSQL job.
