# Native PostgreSQL context store (partial)

The opt-in `PostgresContextStore` implements context creation, append-only
revisions, latest or exact-revision retrieval, metadata-only listing and
literal search (ASCII case folding under C collation), and stable context-ID
keyset pagination. It writes successful publication audit metadata atomically
with the revision. It deliberately does not switch any existing SQLite,
HTTP or MCP entry point to PostgreSQL.

Use a verified version-2 schema, a dedicated runtime role configured under
[the privilege profile](phase3-postgresql-runtime-role.md), and an independently
authenticated Principal. The trusted runtime connection factory must enforce
server identity, role pinning and the transaction contract; never expose the
connection to tools or end users.

```python
from platform_core.postgres_context_store import PostgresContextStore
store = PostgresContextStore(runtime_db)
record = store.publish(principal, project_id, "Decision", "Approved text")
same = store.get(principal, project_id, record["context_id"], version=1)
page = store.search_page(principal, project_id, "Approved", limit=20)
```

All operations recheck project membership, suspension, archive status and
project policy in their own serializable transaction. Context retrieval and
append check current labels before exposing existence; discovery filters
labels in SQL before limit/cursor and returns no body content. Publication
uses the bounded DLP scanner and only parameterized SQL. Read integrity checks
detect content/digest mismatch; metadata-only discovery does not verify body
hashes. No uncommitted result is returned. Concurrent append races (unique
revision or serialization conflicts) fail closed; no automatic retries.
Other driver failures are sanitized, and connection loss at commit can leave
an unknown outcome: inspect persisted state before retrying. Pages are live
snapshots per request, not stable across permission/revision changes.

The runtime service role is trusted across tenants. This is not database RLS,
instantaneous revocation of already-running transactions, tamper-proof audit
or production acceptance. There is no delete/update path, no audit-list API,
no artifact/handoff/knowledge storage, no semantic index, no migration/import,
and no production deployment. Literal search is an unindexed scan; production
performance requires measurement and indexing. Existing SQLite is unchanged.

Eight SQL-shaped fixture tests cover revision and audit boundaries, exact
reads, tenant and current-policy checks, label-aware pagination, literal
search, corruption, rollback, error handling and invalid inputs. The fixtures
adapt SQL to SQLite and simulate driver failures; they do not establish real
PostgreSQL DDL, locking or concurrency behavior. A disposable live PostgreSQL
integration with a reviewed driver, separately provisioned runtime role and
concurrent append/revocation acceptance remains required.
