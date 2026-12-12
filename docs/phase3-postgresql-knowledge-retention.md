# PostgreSQL authored knowledge retention (partial)

Migration 5 adds per-item expiry/purge state and hashed retired publication and
promotion request keys. Prior migration digests are unchanged. Context roles
deny both tables; authored and promotion roles receive SELECT only after explicit
version-5 grant inspection. The new knowledge code requires version 5 and fails
closed if the tables or grants are absent. Stop all old knowledge workers before
migration and role reconfiguration; never run the version-3/4 code against a
retention-enabled database. No automatic migration or production activation.

KnowledgeRetentionAdmin is trusted owner-only. configure(..., days=30,
expected_revision=0) sets expiry from the trusted server clock; revision CAS
prevents stale renewal and expired/purged items cannot be renewed. Expiry hides
native reads, search, history, publication replay/append and dependent promotion
review/approved references. Holds do not restore readability. Search filters
expired native rows in SQL before the limit. Runtime cannot mutate retention.

purge(..., expected_revision=1) previews counts without writes. execute=True
requires an explicit project hold row with hold off, expired item, and matching
revision. It deletes dependent promotion events/requests before deleting native
revisions, retains opaque item/retention tombstones, retires hashed publication
and promotion keys, and writes scoped audit in a single serializable owner
transaction. Audit failure rolls back deletion. The dry run is not a lock
across requests; revalidation is mandatory on execute. Archive policy still
denies these operator operations for archived projects.

No source ingestion or derived lineage, organization exports, vectors, automated
purge, physical/WAL/backup erasure or legal-compliance guarantee. Future dependent
tables must be incorporated into purge and live checks before enablement.
Trusted service clocks must be synchronized; in-flight reads and already
disclosed copies cannot be recalled. The owner must independently authorize
operator actions. Tests use SQL-shaped fixtures, not a live PostgreSQL instance.
