# PostgreSQL organization collections (partial)

Migration 7 adds same-tenant governed collections, recipient-project/principal
grants, and exports pinned by composite foreign keys to native shared revisions.
Trusted OrganizationKnowledgeAdmin provisions, previews, explicitly approves,
grants and revokes with CAS and atomic source-namespace audit. Independent
source/recipient owner consent must be verified outside this API. No cross-tenant
or private/promoted/derived re-export; no content copying or implicit membership.

PostgresOrganizationKnowledge exposes collections, search and get via a dedicated
OrganizationRuntimeRole with SELECT only and no context or promotion tables.
Other service roles deny all three organization tables. Each read rechecks
recipient membership, project policy, clearance, dedicated service identity,
curator authority, source classification, expiry, exact source binding and DLP
in both projects. Explicit source consume rules apply a virtual viewer only
within the granted export, never ordinary source project access. Search validates
before matching; visible keyset pagination uses 64-row internal batches and
exposes metadata without source project/namespace/ID. Approved content remains
pinned; explicit revoke is terminal. Source purge removes dependent exports
and audits the removal atomically, retaining the existing item tombstone.
No production migration or transport routing. Stop old retention workers before
migration, verify v7 schema/roles, and deploy coordinated versions. Updated
retention requires v7. Existing knowledge and promotion paths remain unchanged.

Fixture tests do not prove live PostgreSQL semantics, concurrency, performance,
data residency, physical erasure or independent consent. No regional routing,
organization dashboard or global semantic search. No live database modified.
