# Native PostgreSQL handoff and task-result ingestion

Migration 18 adds private-namespace derived lineage with scoped foreign keys
to immutable handoffs or task outcomes. Existing context lineage is unchanged.
Ingestion requires explicit consent and a current private application owner,
knowledge.ingest permission, source read permission and a classification no
lower than the project, source document or any pinned context dependency.
Only completed, still-approved task results qualify; no pending, failed,
unknown or cancelled task outcomes. Handoff imports copy summary and
instructions, not the referenced context bodies. Task imports copy the result,
not the objective or private request key. All imported text is untrusted.

Source content, pinned dependency integrity, source binding, current access,
DLP, namespace classification and immutable imported revision are revalidated
through the common lineage helper on reads, search, history, promotion and
semantic retrieval. Organization exports reject derived sources, as before.
Import is deduplicated per source and namespace, with original request-key
replay only; source-bound copies cannot be appended or replaced. Retention
purge deletes the derived lineage before removing revisions. The original
handoff/task is not erased by knowledge retention.

Knowledge, promotion, ingestion and semantic services require read access
to the relevant handoff and task lifecycle tables; only ingestion may append
derived lineage. The organization runtime can see lineage metadata but not
source documents. These are trusted service roles, not per-tenant RLS.
Stop old workers, apply migration and explicitly configure version-18 role
profiles before resuming. Updated knowledge readers require version 18.

Real PostgreSQL CI covers both source types, namespace isolation, cancellation
and dependency reclassification. Fixture regressions cover handoff consent,
deduplication, tampering, classification, and private isolation. No public
API/MCP switch, automatic background ingestion, real cross-tool production
acceptance, physical deletion of source documents, or production deployment.
