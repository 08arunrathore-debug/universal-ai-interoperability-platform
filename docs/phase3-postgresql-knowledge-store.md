# PostgreSQL native knowledge publication and retrieval (partial)

`PostgresKnowledgeStore` implements authored knowledge only on the verified
version-3 schema. Use a separately authenticated principal and the restricted
knowledge runtime connection, after operator verification of the migration
ledger and privileges. The SQLite store and HTTP/MCP routes are unchanged.

```python
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
kb = PostgresKnowledgeStore(runtime_db)
first = kb.publish(principal, project, namespace, "Decision", "Approved text", "request-1")
second = kb.publish(principal, project, namespace, "Updated", "New text", "request-2",
                    knowledge_id=first["knowledge_id"], expected_version=1)
original = kb.get(principal, project, namespace, first["knowledge_id"], version=1)
```

Every operation checks live project and namespace policy in the same
serializable transaction as scoped SQL. Shared grants do not elevate project
membership; private access requires the active dedicated service identity
and enabled application. Publication validates bounded title/body/request key,
checks current DLP, and binds idempotency to tenant, project, namespace, author,
key and exact payload (including expected version and requested item ID).
Exact replay returns the original revision without another audit or insert;
a changed request conflicts. Replays reauthorize and rescan the request.
The append-only version key and serializable transaction prevent silent
concurrent overwrite. Unique/serialization conflicts are explicit, not
automatically retried. Audit failure rolls back writes. An ambiguous commit
requires inspection/replay of the same request key after reauthorization.
Results are returned only after commit. Reads verify the stored content hash
and return the current namespace classification plus untrusted-data marker.
The content hash does not establish authenticity or protect against a database
administrator changing both content and digest.

This is a native-authored-only slice, not parity with the existing knowledge
API. No search/history listing, namespace discovery, source-bound import,
promotion, retention/tombstones, organization collections or vectors exist
in this PostgreSQL store yet. Read DLP revalidation for derived/ingested
records is future work; authored reads follow existing local semantics.
Future schema changes must implement these controls before routing affected
records here. Do not expose the incomplete store to production. In-flight
serializable snapshots are not instant revocation, and the runtime service
role is privileged across tenants; no RLS or production readiness claim.
Seven SQL-shaped fixture tests cover writes, replay, pinned reads, permissions,
DLP, integrity and transactional rollback. Live PostgreSQL role, concurrent
append/replay and recovery acceptance are still required.
