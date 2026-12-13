# Native PostgreSQL semantic knowledge API

The human and mutually authenticated workload factories support an optional
semantic_database and embedder pair. Both must be configured together with
the existing knowledge and promotion connections. Use an independently
verified SemanticRuntimeRole, distinct from every other configured role,
on the same authenticated PostgreSQL endpoint. The factories check target
names and role separation; the operator must verify actual endpoint identity
and grants. No automatic schema, grants, model pulls or indexing.

Use an operator-approved trusted local embedder with a stable fingerprint
and synchronous embed(texts) method, such as the existing OllamaEmbedder
with a pinned model digest and loopback endpoint. Configure the same
approved fingerprint on independent listeners that share the index. The
factory captures its fingerprint at startup and refuses later changes.
No caller-selected model, endpoint, remote provider or cloud fallback.

Under /v1/projects/{project_id}/knowledge/{namespace_id}:

| Route | Method | Required OAuth scope |
| --- | --- | --- |
| /semantic-index/{knowledge_id} | POST | knowledge.write |
| /semantic-search | POST | knowledge.read |

Search accepts query, limit (1–50), and mode ("semantic" or "hybrid").
Indexing is explicit, current-revision bound and idempotent for a complete
existing binding. Embedding calls occur outside database transactions.
The store rechecks current authority and revision/provenance before
committing vectors or returning results. The existing transaction guard
requires an eligible native human or certificate-matched service principal,
with no suspension or offline recovery hold. Namespace, current source
and promotion-reviewer permissions remain mandatory. Results contain
metadata and scores, not bodies; fetch exact authorized revisions separately.

Semantic ranking uses maximum chunk cosine similarity. Hybrid ranking is
0.8 times normalized cosine similarity plus 0.2 times literal ASCII-folded
query match. Both rank only explicitly indexed, current, authorized
knowledge; this is not a full-text search fallback or approximate nearest
neighbor index. Stale versions, revoked promotions and inaccessible
sources are excluded. Existing bounded chunk and candidate processing
limits remain. A changed model requires new explicitly configured indexes.
Embedding failures return sanitized 503; conflicts return 409; missing or
denied resources return 404. Unconfigured routes are absent.

The required native PostgreSQL HTTP integration now exercises real pgvector
with deterministic fixture vectors, trusted test peer metadata and mocked
OAuth introspection. It checks private indexing, idempotence, stale
revision exclusion, reindexing, hybrid retrieval, authorization before
embedding, shared approved promotion retrieval through both listeners,
model failure and fingerprint change, disabled application and revoked
promotion exclusion. Fast tests cover invalid configuration and startup
without embedding or database connection. Actual model service and
production TLS/IdP acceptance remain separate; no real Ollama embedding
integration or external AI host interoperability is claimed by this PR.
