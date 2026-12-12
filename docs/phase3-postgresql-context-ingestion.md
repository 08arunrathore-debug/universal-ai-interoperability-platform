# PostgreSQL context-derived knowledge provenance (partial)

Additive migration 6 binds private knowledge items to one immutable context
revision with composite foreign keys and deduplication. The latest knowledge
code requires schema 6; stop old workers before migration, reconfigure roles,
then activate explicitly. No automatic rollout. ContextRuntimeRole denies
lineage; KnowledgeRuntimeRole and PromotionRuntimeRole gain SELECT on context
revisions and lineage for mandatory revalidation. IngestionRuntimeRole
alone among knowledge profiles may append lineage; none may mutate contexts
or update/delete lineage. These are trusted cross-tenant service roles, not
database-enforced tenant isolation. This expands the read trust boundary.

PostgresKnowledgeStore.ingest_context(principal, project, namespace, source_id,
source_version, request_key, consent=True) requires explicit consent, current
private read/write and knowledge.ingest, current source context read, inherited
project/document classification compatible with the destination, integrity,
bounded selected summary/body and current DLP. Exact replay returns the same
record; duplicate source with different key conflicts. The imported copy is
immutable. Content and binding are checked again on direct reads, metadata,
search, history, promotion request/preview/approval/read and ingestion replay.
A derived promotion additionally requires current source context read by the
reviewer and recipient; no private source IDs are disclosed in shared results.
Native authored content retains its existing semantics.

Discovery uses bounded candidate batches and visible lookahead; unauthorized
source rows are omitted before final pagination. Scans may be expensive.
Retention removes lineage before deleting revisions and retains hashed retired
keys. Original context is unaffected. A source context deletion is restricted
by the foreign key until lineage is removed. Current source policy changes
hide dependent records; already disclosed content cannot be recalled.
No general lineage graph, handoff/task ingestion, external provider ingestion,
semantic indexing or organization sharing. Live PostgreSQL concurrency,
constraint enforcement, performance and production acceptance remain unverified.
