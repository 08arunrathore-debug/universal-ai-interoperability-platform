# PostgreSQL pgvector semantic knowledge (partial)

Additive migration 9 installs pgvector into the dedicated uai_persistence
schema and creates scoped, immutable vector chunks with exact native revision
or promotion foreign keys. The operator MUST install a trusted pgvector
server package (supporting vector_dims, vector_norm and cosine_distance),
pin its approved version and provide extension-creation privileges on the
dedicated database before running migrations. An existing extension in
another schema or unavailable package causes migration failure, not fallback.
No downloads, extension installation on a live database, or automatic rollout
were performed. Earlier ledger entries are unchanged. The optional real
PostgreSQL integration test now requires that extension package.

SemanticRuntimeRole is separate: SELECT on required knowledge, source and
promotion state, SELECT/INSERT on vectors and scoped knowledge audit, no
authored mutation, promotion decisions, vector updates/deletes, context
writes or organization/document access. Existing roles deny vector tables.
Use only an operator-configured trusted local embedder (e.g. pinned Ollama).
Indexing explicitly chunks title/body, validates/normalizes finite vectors,
rechecks write/read/source authority and binding before each embedding batch
and again in the write transaction, and atomically inserts/audits. No model
calls run inside database transactions. Same binding reindex is immutable,
checks positions/dimensions and returns existing index metadata; a changed
revision or model requires its own new index. No automatic retry.

Search checks query DLP and authorization before embedding and after. It
resolves each native or approved reference with current expiry, classification,
source, curator/reviewer and recipient constraints as applicable before
reading vectors, computing distance or counting visible chunks. Exact
schema-qualified pgvector cosine distance is used per eligible revision;
maximum chunk score ranks items, optional hybrid uses 0.8 normalized cosine
+ 0.2 literal ASCII match. No snippets, bodies, private source IDs or global
counts. Limit 1–50, visible chunk cap 10,000, bounded candidate batches; total
scan work can still be substantial. No ANN index or global search.

Stale, expired or revoked embeddings are hidden, not automatically erased.
Operator purge deletes native and dependent promotion vectors before related
revisions/requests. Stop old retention workers before migration and use the
version-9 retention API; older code cannot safely purge against the new FKs.
Physical erasure, namespace-wide cleanup, storage quotas, automatic
reindexing, trusted clock consistency, provider verification, real pgvector
performance/concurrency and API/MCP wiring remain pending. Fixtures emulate
distance and SQL shape only. No live PostgreSQL/pgvector or Ollama acceptance.
