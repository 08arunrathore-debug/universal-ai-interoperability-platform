# Native workflow discovery and execution history

The opt-in native workflow human listener provides two read-only POST endpoints:

- `/v1/projects/{project_id}/workflows/discover`: project-scoped workflow ID substring search, optional state filter, page size 1–20, and a visible-ID cursor.
- `/v1/projects/{project_id}/workflows/{workflow_id}/history`: digest-pinned history, with optional exact task ID and event kind filters.

The recovery dashboard exposes the same operations through its fixed-origin aliases. Both operations require current human recovery authorization, task read and context read permissions. Discovery validates version-one workflow markers against the pinned registry and current graph visibility. Inaccessible or invalid graphs are omitted; no hidden row is returned as a cursor. Discovery is limited to 128 scanned candidates per request; a broader query can fail with a conflict and should be narrowed. Pages are live reads, not one immutable cross-page snapshot. A discovered digest is verified against stored graph data, not an external approval of execution.

History includes native intent lifecycle events and recorded admission, claim, attempt and outcome timestamps, up to seven per node (224 per graph). It reports shared native task records, not proof that a particular workflow caused a shared task to execute. Neither endpoint returns task inputs, model results, credentials, actor identities, or execution bindings. No provider calls or scheduling mutations occur. Existing explicit-consent recovery controls remain unchanged. No new database migration or production activation is required.
