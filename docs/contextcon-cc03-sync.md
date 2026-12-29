# CC.03 — Durable reviewed Meko synchronization journal (partial)

Reviewed against main `1139726a53de710b3a9972325932f5acd0d01bc2`. This increment implements the offline durable synchronization/reconciliation foundation and read mapping guard. It does **not** implement a verified live Meko write gateway, production persistence or real cross-agent memory acceptance. CC.01 and CC.02 live gates remain open. No paid APIs, credentials, new endpoints or provider calls are introduced.

## Scope and data flow

[meko_sync.py](../platform_core/meko_sync.py) is trusted composition only. One local owner-only SQLite journal is bound to a literal loopback endpoint, tenant, project, shared namespace, datapack and worker identity. Explicit isolated synthetic datapack approval and enablement required to stage; dispatch has a separate default-off flag and requires an injected trusted gateway. No remote transport is provided by this increment. Use a trusted private directory and do not copy or replace the journal during active operations; this is a local prototype, not an OS or PostgreSQL security boundary.

The native promotion-aware store is authoritative. Stage only a live public approved immutable promotion (version 1), recompute content hash, verify binding, secret/PII scan title/content, construct bounded canonical JSON envelope with opaque operation hash, public title/content only. No private source identifiers, raw private data, token, principal or review identity in exported bytes. Separate current export-review callback must validate exact operation, source/promotion binding, payload hash, destination scope, independent reviewer and review reference; caller-supplied references alone are not approval. No automatic promotion. Review callbacks are mandatory trusted authority integrations (fixture tests supply callbacks); real review-policy/retention integration remains a gate.

Journal persists only scope binding, identifiers, revision/content/binding/payload hashes, review references, provider document ID and lifecycle metadata. No raw approved content, credentials or provider error bodies. Each operation and state event is written in a SQLite transaction; unique promotion and document mappings, bounded journal (100 lifetime entries; tombstones retained), and monotonic revisions prevent duplicate claims and stale transitions. A repeated stage must exactly match the previous binding and review. Changed promotion or review requires separately reviewed future workflow, not silent replacement. Local journal event trail is not the platform's production audit/outbox integration.

```mermaid
flowchart LR
  A[Native approved promotion] --> B[Independent egress approval]
  B --> Q[Durable queued metadata]
  Q --> C[Single revision-bound export claim]
  C --> G[Trusted verified gateway]
  G --> R[Indexed receipt]
  R --> L[Native recheck and active mapping]
  C --> U[Uncertain or interrupted]
  U --> V[Reviewed recovery / receipt reconciliation]
  V --> R
  L --> X[Quarantine on revocation or approval withdrawal]
  X --> D[Independent deletion and hold check]
  D --> Z[Verified deletion tombstone]
```

### State and receipts

- Queued → exporting is a single atomic claim. Recheck native source and current external review immediately before upload; deny/quarantine before egress on any mismatch. No transaction held across provider operations. Verify typed receipt with exact operation, datapack, payload hash, document ID and positive indexing evidence; recheck native approval again before active mapping. A verified returned ID after revocation is retained for reviewed cleanup, but quarantined.
- Timeout, malformed acknowledgement or other uncertain outcome cannot be blindly retried. Cancellation/crash leaves the in-flight row non-readable/non-retryable. Recover only after a trusted independent approval confirms the former worker has stopped, bound to current revision; positive indexing reconciliation uses the original operation. Reconcile claims are serialized. False/absent/unverified evidence leaves uncertain; no absence-based retry. Provider-ID collision quarantines both mappings in a terminal collision state; no automated delete/retry of ambiguous ownership. Do not reuse deleted IDs.
- Active documents are re-read against current source, binding and export review. Revoked, changed or inaccessible data becomes quarantined. Optional `MekoProvider(mapping_guard=sync.mapping_guard)` must be used for all reads of synchronized mappings, in trusted composition, along with the native pre/post authorization; stale configurations cannot disclose content after the guard fails. The older manually pinned synthetic fixture remains a separate CC.02 path; never expose it as production access. A concurrent revocation can still occur after the final read check, as with any native read; already-disclosed data cannot be recalled.
- Deletion requires quarantined known document, independent exact review and fresh retention/hold approval callback before dispatch. Verified deletion receipt (operation, datapack, ID, positive deletion evidence) writes terminal tombstone; ambiguous outcome stays unavailable and can only be reconciled with positive deletion evidence without repeating deletion. No physical deletion claimed without provider evidence. Claims and recovery are local journal CAS, not distributed worker leases.
- Provider gateway is a trusted injected async contract: upload(scope, operation, canonical bytes) -> IndexedReceipt; reconcile(scope, operation) -> verified IndexedReceipt; delete(scope, operation, document_id) -> DeletedReceipt; reconcile_delete(scope, operation, document_id) -> verified DeletedReceipt. The interface itself does not prove the backend. Never accept a model-supplied receipt; implement and test provider verification before enabling real dispatch.

## Live gateway gap

The [official Meko MCP reference](https://docs.mekodata.ai/reference/mcp-server/) documents knowledgebase_upload_document with presigned upload URL, hash/size/content-head validation, document status polling, deduplication, and knowledgebase_delete_document. A presigned destination is **not** implicitly trusted. Next CC.03 increment: pin verified isolated local release, confirm actual schemas/response fields, restrict upload destination and credentials, hash/size verification, reconcile before retries and verify indexing and deletion against the specific document/datapack. Meko may deduplicate bytes and return an existing ID; verify actual ownership and provenance, never share an ambiguous deletion target. Reject remote redirects, unexpected presigned URLs and partial status; do not add a hosted fallback. Implement verified egress/delete/hold review and platform audit bridge in authenticated native service, PostgreSQL durable support and live restart/real host smoke. This PR intentionally leaves no concrete provider write implementation or real-data egress path.

## Tests

```sh
python -m unittest discover -s tests -p 'test_meko*.py' -v
python -m unittest discover -s tests -p test_contextcon_preflight.py -v
```

12 new synchronization tests passed using real SQLite native promotions and persisted outbox, with fake gateway; verify staged/reopened state and deduplication, concurrent claims, review and disabled gates, revoked source before/during upload, unknown/invalid receipt, receipt collision, interrupted-worker recovery, uncertain export/deletion reconciliation, mapping guard before/after retrieval, and hold-aware independent deletion. 11 prior read-adapter tests passed; one actual Meko smoke skipped; six runtime preflight tests passed; compile checks passed. No actual external persistence, deletion, token measurements or coding-agent workflow verified. Required existing CI unchanged.

CC.03a offline synchronization state management complete; CC.03b verified provider gateway/production integration and actual persistent Meko learning remain pending. Do not mark CC.03 or original roadmap tasks fully accepted.
