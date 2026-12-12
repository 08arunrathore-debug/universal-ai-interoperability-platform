# KB.04 namespace-aware local semantic retrieval

Explicitly configure a trusted local OllamaEmbedder with an installed model tag
and verified digest. Reuse the existing loopback-only adapter; no pulls,
credentials or cloud fallback. Construct KnowledgeSemantic(store, embedder)
and pass knowledge_memory=... to create_app or create_remote_app. Existing
stdio --embedding-model and --embedding-digest flags enable the knowledge
tools as well as context semantic memory. No remote model choice is accepted.
Do not expose a local runtime that forwards prompts to a remote service.

Tools (only registered when configured): knowledge_semantic_index(namespace_id,
knowledge_id), knowledge_semantic_search(namespace_id, query, limit=10,
mode="semantic"). Remote MCP additionally takes project_id. REST POST under
/v1/projects/{project}/knowledge/{namespace}: /semantic-index/{knowledge_id}
and /semantic-search (query, limit, mode). Unconfigured REST returns 503
after authentication. Existing knowledge.read/write scopes apply.

Indexing is explicit, current-revision only, writer-authorized. Existing
512-character overlapping chunks, 128 chunk limit, 16-input batches, finite
normalized vectors and pinned model fingerprints are reused. Recheck rights,
DLP and source binding before each embedding batch and in the commit transaction.
In-flight local embedding may finish after revocation, but cannot be committed
after a failed final authorization check. No automatic indexing or cloud calls.
The separate knowledge_vectors table keys tenant, project, namespace, item,
fingerprint and chunk; bindings include title/content hash, revision,
classification and promotion binding. Source edits invalidate native vectors,
not approved pinned references. Explicit promotion/namespace revocation
deletes corresponding vectors atomically; other access changes hide stale
vectors without erasing them. Reauthorization can restore visibility unless
explicitly revoked. Retention/physical deletion and backup controls are KB.05.

Query authorization before embedding, then rechecked in the read transaction.
Each promoted reference is resolved with live source/approver authorization
and DLP before reading or ranking its vector. Hidden vectors are not counted
toward the 10,000 visible-chunk capacity or parsed. Native entries require
current namespace authorization and DLP. Results contain metadata only, no
snippets or private source IDs, ranked by maximum chunk cosine similarity.
Hybrid mode is 0.8 * normalized cosine + 0.2 * literal full-query match;
only indexed eligible knowledge is included. Scores are not probabilities.
Limit 1–50; no global counts. Scan of candidate IDs and DLP checks are not
bounded by the returned result limit. SQLite is a small-project trusted
storage, not a production vector service. Physical deletion on all policy
changes, background indexing, vector retention and large-scale search remain
open. Tests use deterministic embedding fixtures; actual new knowledge
retrieval on an installed Ollama model and independent hosts remains unverified.
