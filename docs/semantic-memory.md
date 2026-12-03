# Local semantic project memory

[SemanticMemory](../platform_core/semantic_memory.py) provides explicit indexing
and cosine-similarity retrieval of latest context revisions. It uses real vectors
from an operator-configured local Ollama embedding model. Literal context search
remains available independently. No paid API key is needed.

## Local verification

On 2026-12-03 the standalone [demo](../scripts/demo_semantic_memory.py) passed with
Ollama 0.32.15 and `all-minilm:latest`, digest
`1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef`.
Three different contexts were embedded. The query “How can users regain access
to their account?” ranked the account-recovery context first. Revoking membership
then denied retrieval. This is one real local smoke test, not a retrieval-quality
benchmark or an external AI-host interoperability test.

To reproduce, run an operator-managed local Ollama instance, pull an embedding
model explicitly (`ollama pull all-minilm`), then run:

```sh
.venv/bin/python scripts/demo_semantic_memory.py
```

The script uses a temporary database and deletes it on exit. It does not download
models. The installed model remains available in Ollama after the demo.
The adapter implements Ollama's official [embedding API](https://docs.ollama.com/api/embed)
using the [all-minilm model](https://ollama.com/library/all-minilm).

## API and MCP integration

Create `OllamaEmbedder(model="all-minilm:latest", digest="EXPECTED_64_HEX_DIGEST")`
and `SemanticMemory(store, embedder)`, then pass `memory=memory` to `create_app`
or `create_remote_app`. Obtain and verify the expected model digest from the
operator-controlled Ollama installation. The HTTP API provides:

- `POST /v1/projects/{project}/semantic-index/{context_id}`: `context.write` plus current writer membership.
- `GET /v1/projects/{project}/semantic-search?q=...&limit=10`: `context.read` plus current membership.

Without memory configured, these API routes return 503 after token validation.
Configured MCP servers expose `context_semantic_index` and `context_semantic_search`.
Remote tools take a project ID and use the authenticated request identity.
Local stdio tools use the fixed startup project and identity. Enable them by
adding both `--embedding-model all-minilm:latest` and `--embedding-digest DIGEST`
to the existing local server command. A configured but unavailable model fails
closed; it never falls back to lexical search or a cloud provider.

## Consistency and limits

Only writers may index. Authorization is checked before embedding and again
before committing. A concurrent new revision aborts index replacement. Index
replacement and its metadata audit event share a transaction. Reindex after each
context update: unindexed or stale revisions are excluded from results. Queries
check membership before embedding and again before reading results. In-flight
embedding work can finish after revocation, but its results cannot be committed
or returned after the final membership check fails.

The adapter connects only to a literal loopback HTTP origin, ignores environment
proxies, follows no redirects and bounds responses. It pins a model digest and
checks the tag before and after each request. The local Ollama operator remains
trusted; these checks do not defend against a malicious runtime or an operator
changing and restoring a tag during a request. Do not configure a cloud model.
No remote endpoint, model choice or credentials can be supplied by tool callers.

Text is split into 512-character chunks with 64-character overlap; whitespace-only
chunks are omitted. Up to 128 chunks per context and 16 inputs per embedding call
are allowed. Longer contexts fail explicitly rather than indexing a prefix.
Model token-window overflow also fails explicitly (`truncate=false`). Queries
are bounded to 4096 UTF-8 bytes. Vectors must be finite, nonzero and at most 4096
dimensions. Different model fingerprints are never mixed. Search scans at most
10,000 indexed chunks per project/model and refuses larger collections. It is a
small-project SQLite implementation, not PostgreSQL/pgvector scaling.

Results include score, snippet, context ID, exact revision and content hash, and
are deduplicated by context. Content hashes are verified before return. Scores
are similarity measures, not probabilities or evidence of correctness. Retrieved
text remains untrusted data. Secret checks cover input publications and queries,
but are not comprehensive DLP. Embeddings may encode sensitive information;
SQLite and the local embedding service require the same private-host protections
as source contexts. Unkeyed hashes and model pins do not authenticate database
records against a SQLite administrator. Retention/erasure, async indexing queues,
large-project vector indexes and quality evaluation remain future work.
