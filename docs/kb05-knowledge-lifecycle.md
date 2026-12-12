# KB.05 explicit ingestion and local retention

Use KnowledgeLifecycle(KnowledgeStore(store)) in a trusted Python operator or
authenticated service composition. No automatic ingestion, model extraction,
native provider history synchronization, or new tool routes are enabled.
Ingest requires explicit consent=True, knowledge.ingest project write policy,
current source read policy, private namespace read/write, classification and
DLP. Select one exact context revision (summary and content), immutable handoff
(version 1, summary only), or completed task revision (text result only).
No task objective, handoff instructions, usage, credentials or raw result
envelope are imported. Unsupported or oversized content fails closed.

Example: lifecycle.ingest(actor, project, private_namespace, "context",
context_id, 1, "import-1", consent=True). Actor must already be authenticated.
Same key and source returns same record; duplicate source with new key
conflicts. Source-bound imports cannot be edited. Private get returns provenance.
Current source policy, inherited classification, selected field binding and
DLP are checked again in search/get/history, replay, indexing and ranking.
Promotion review and shared retrieval additionally require the reviewer/reader's
current source read access. No private source IDs are exposed in shared results.
If a task changes revision after import, the binding is hidden until a new
explicit import. This is conservative, not generalized lineage tracking.

Trusted operator lifecycle.configure(tenant,project,namespace,item,days=30,
expected_revision=0) sets expiry from current server time, 1–3650 days.
Expiry hides the item and dependent promotions across all retrieval paths.
No renewal after expiry. Hold does not make expired data readable. Purge requires
explicit project retention configuration with hold off, elapsed item expiry
and matching item policy revision. lifecycle.purge(...,expected_revision=1)
is dry-run; execute=True performs atomic logical deletion of source links,
revisions, dependent promotions and all their vectors; audit and opaque item
tombstone remain. Old publication/import request keys are retired with hashed
keys; a new explicit ingestion of a still-readable original source remains
possible. Project archival/purge continues to use existing ProjectRetention.
No public deletion endpoint or automatically scheduled deletion. Actual user
records are not touched by tests.

Limitations: no secure disk/WAL/backup erasure, global legal compliance,
individual legal holds, arbitrary derived-artifact lineage, permanent policy
revocation cleanup before expiry, session TTL or independent-host acceptance.
A reader with independent shared-write authority can manually copy data; this
feature tracks explicit imports and promotion references only. Task/handoff
source tables must be initialized by existing subsystems. No provider calls.
