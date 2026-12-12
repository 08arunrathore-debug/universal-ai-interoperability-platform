# PostgreSQL context authorization (partial)

This module adds trusted transaction-local checks for the existing version-2
PostgreSQL schema. It does not authenticate users, change runtime role grants,
provision identities, administer policy or expose an HTTP/MCP backend.

The caller must independently authenticate a Principal, verify the migration
ledger and runtime grants as an operator, and use the runtime connection from
PostgresDatabase.transaction(). The adapter rejects idle connections and
non-serializable transactions. All data queries must occur in the same transaction,
with the same trusted tenant/project/resource IDs and parameterized SQL.

```python
from platform_core.postgres_authorization import authorize_context, authorize_publication
with runtime_db.transaction(read_only=True) as conn:
    authorize_context(conn, principal, project_id, context_id)
    # Read the exact authorized resource using the same transaction.
with runtime_db.transaction() as conn:
    authorize_publication(conn, principal, project_id, summary, content,
                          context_id=context_id)
    # Append the validated content and audit record atomically.
```

Project checks require an unsuspended principal, a current membership and a
nonarchived project. Context writes and audit reads require writer membership.
Optional project policies require current trusted clearance and subject type;
exact operation rules override wildcard rules, omitted rules deny, and malformed
policy JSON fails closed. Context labels constrain every revision of the resource,
including writes. Publication applies existing bounded secret/PII checks using
the current project DLP policy. No policy or authorization result is cached.

Project-level authorization is not enough for individual document reads:
the eventual discovery store must filter each candidate using the context label
check before releasing any metadata or content. Only contexts are supported;
artifact, handoff/task lineage and knowledge namespace policies await schema
and store work. The adapter does not return or verify context existence, perform
writes, or permit arbitrary operations. The role returned is informational.

Serializable PostgreSQL provides a consistent snapshot, not instantaneous
revocation of a transaction already in progress. Do not reuse a transaction
across requests, external model calls or permission-changing workflows.
The future store must abort on serialization/commit failure, never return
uncommitted results, and reauthorize each new transaction. A strict revocation
fence for external effects, production RLS/equivalent independent acceptance,
trusted policy administration, runtime role live tests and actual PostgreSQL
integration remain open. Direct runtime DB access is still privileged across
tenants, and SQLite/API behavior is unchanged.

Seven fixture tests exercise SQL scoping, membership, suspension, archive,
revocation, project policy precedence, malformed policy, context labels,
DLP and transaction guards. The fixture executes adapted SQL on SQLite; it
does not establish PostgreSQL transaction isolation or actual server acceptance.
