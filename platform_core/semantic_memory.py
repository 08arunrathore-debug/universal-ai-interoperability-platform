"""Small-project vector memory using an explicitly configured local embedder.

Indexing is explicit, not an automatic publication side effect. Embedding calls
happen outside database transactions; authorization and revision freshness are
checked again before committing or returning data. SQLite remains trusted storage.
"""
import json
import math
from urllib.parse import urlsplit

import httpx

from .context_store import Conflict, ContextStore, _identifier, _text, _verify_content
from .content_policy import check_content


class EmbeddingUnavailable(Exception):
    """The configured embedding runtime failed or returned invalid vectors."""


def _vector(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 4096:
        raise EmbeddingUnavailable("Invalid embedding vector")
    if any(type(x) not in (int, float) or abs(x) > 1e100 or not math.isfinite(x) for x in value):
        raise EmbeddingUnavailable("Invalid embedding vector")
    norm = math.hypot(*value)
    if not math.isfinite(norm) or norm == 0:
        raise EmbeddingUnavailable("Invalid embedding vector")
    return [x / norm for x in value]


def _chunks(text):
    chunks = [text[i:i + 512] for i in range(0, len(text), 448)]
    if len(chunks) > 128:
        raise ValueError("context exceeds 128 semantic chunks; publish a shorter context")
    return [chunk for chunk in chunks if chunk.strip()]


class OllamaEmbedder:
    """Loopback-only, bounded Ollama adapter. Requires an operator-pinned digest.

    The local Ollama operator is trusted. Model tags are checked before and after
    calls to detect ordinary alias changes; this is not a hostile-runtime boundary.
    No models are pulled, cloud fallback selected or credentials sent by this code.
    """
    def __init__(self, *, model, digest, endpoint="http://127.0.0.1:11434", transport=None):
        import re
        parsed = urlsplit(endpoint)
        if (parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "::1")
                or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment
                or "\\" in endpoint or any(c.isspace() for c in endpoint)):
            raise ValueError("embedding endpoint must be a literal loopback HTTP origin")
        try:
            parsed.port
        except ValueError:
            raise ValueError("invalid embedding port") from None
        if not isinstance(model, str) or not re.fullmatch(r"[a-z0-9_/.-]+:[a-z0-9_.-]+", model):
            raise ValueError("model must have an explicit tag")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("digest must be a SHA-256 model digest")
        self.model, self.digest, self.endpoint = model, digest, endpoint
        self.fingerprint = "ollama:" + model + ":" + digest + ":chunk-v1"
        self._transport = transport

    @staticmethod
    def _json(client, method, url, **kwargs):
        with client.stream(method, url, **kwargs) as response:
            if response.status_code != 200:
                raise EmbeddingUnavailable("Embedding runtime unavailable")
            data = bytearray()
            for chunk in response.iter_bytes():
                data.extend(chunk)
                if len(data) > 2 * 1024 * 1024:
                    raise EmbeddingUnavailable("Embedding response exceeds limit")
            return json.loads(data)

    def embed(self, texts):
        if not isinstance(texts, list) or not 1 <= len(texts) <= 16:
            raise ValueError("embed accepts 1 to 16 texts")
        for text in texts:
            _text(text, "embedding input", 4096)
        try:
            with httpx.Client(timeout=30, trust_env=False, follow_redirects=False, transport=self._transport) as client:
                def verify_model():
                    tags = self._json(client, "GET", self.endpoint + "/api/tags")
                    matches = [x for x in tags["models"] if x.get("name") == self.model]
                    if (len(matches) != 1 or matches[0].get("digest") != self.digest
                            or matches[0].get("remote_host") or matches[0].get("remote_model")):
                        raise EmbeddingUnavailable("Embedding model does not match pinned local model")
                verify_model()
                result = self._json(client, "POST", self.endpoint + "/api/embed",
                    json={"model": self.model, "input": texts, "truncate": False, "keep_alive": "0"})
                verify_model()
            vectors = result["embeddings"]
            if not isinstance(vectors, list) or len(vectors) != len(texts):
                raise EmbeddingUnavailable("Invalid embedding response")
            normalized = [_vector(x) for x in vectors]
            if len({len(x) for x in normalized}) != 1:
                raise EmbeddingUnavailable("Embedding dimensions changed")
            return normalized
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise EmbeddingUnavailable("Embedding runtime unavailable or invalid response") from None


class SemanticMemory:
    def __init__(self, store, embedder):
        if not isinstance(store, ContextStore) or not callable(getattr(embedder, "embed", None)):
            raise TypeError("a context store and embedder are required")
        fingerprint = getattr(embedder, "fingerprint", None)
        if not isinstance(fingerprint, str) or not 1 <= len(fingerprint) <= 512:
            raise ValueError("embedder must have a stable model fingerprint")
        self._store, self._embedder = store, embedder
        self.fingerprint = fingerprint
        with store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS semantic_chunks (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, context_id TEXT NOT NULL,
                version INTEGER NOT NULL, fingerprint TEXT NOT NULL, chunk_index INTEGER NOT NULL,
                vector TEXT NOT NULL, PRIMARY KEY(tenant_id, project_id, context_id, fingerprint, chunk_index),
                FOREIGN KEY(tenant_id, project_id, context_id, version)
                    REFERENCES context_revisions(tenant_id, project_id, context_id, version)
            )""")

    def index(self, principal, project_id, context_id):
        _identifier(context_id, "context_id")
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id, write=True,operation='context.write')
        context = self._store.get(principal, project_id, context_id)
        text = context["summary"] + "\n" + context["content"]
        check_content(context["summary"], context["content"])
        chunks = _chunks(text)
        vectors = []
        for offset in range(0, len(chunks), 16):
            batch = self._embedder.embed(chunks[offset:offset + 16])
            if not isinstance(batch, list) or len(batch) != len(chunks[offset:offset + 16]):
                raise EmbeddingUnavailable("Invalid embedding response")
            vectors.extend(_vector(v) for v in batch)
        if len({len(v) for v in vectors}) != 1:
            raise EmbeddingUnavailable("Embedding dimensions changed")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='context.write')
            from .document_policy import enforce
            enforce(db, principal, project_id, 'context', context_id)
            latest = db.execute("""SELECT MAX(version) FROM context_revisions
                WHERE tenant_id=? AND project_id=? AND context_id=?""",
                (principal.tenant_id, project_id, context_id)).fetchone()[0]
            if latest != context["version"]:
                raise Conflict("context changed while embedding; retry indexing")
            db.execute("DELETE FROM semantic_chunks WHERE tenant_id=? AND project_id=? AND context_id=? AND fingerprint=?",
                       (principal.tenant_id, project_id, context_id, self.fingerprint))
            db.executemany("INSERT INTO semantic_chunks VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(principal.tenant_id, project_id, context_id, latest, self.fingerprint, i, json.dumps(v))
                 for i, v in enumerate(vectors)])
            self._store._audit(db, principal, project_id, "context.index", context_id, latest)
        return {"context_id": context_id, "version": latest, "chunks": len(chunks), "model": self.fingerprint}

    def search(self, principal, project_id, query, *, limit=10):
        _text(query, "query", 4096)
        self._store._validate_page(limit, None)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='context.read')
        check_content(query)
        vectors = self._embedder.embed([query])
        if not isinstance(vectors, list) or len(vectors) != 1:
            raise EmbeddingUnavailable("Invalid embedding response")
        query_vector = _vector(vectors[0])
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='context.read')
            rows = db.execute("""SELECT s.*, r.summary, r.content, r.content_hash FROM semantic_chunks s
                JOIN context_revisions r ON r.tenant_id=s.tenant_id AND r.project_id=s.project_id
                    AND r.context_id=s.context_id AND r.version=s.version
                WHERE s.tenant_id=? AND s.project_id=? AND s.fingerprint=?
                AND document_visible('context',s.tenant_id,s.project_id,s.context_id)
                AND s.version=(SELECT MAX(v.version) FROM context_revisions v WHERE v.tenant_id=s.tenant_id
                    AND v.project_id=s.project_id AND v.context_id=s.context_id)
                LIMIT 10001""", (principal.tenant_id, project_id, self.fingerprint)).fetchall()
            if len(rows) > 10000:
                raise ValueError("semantic memory exceeds local search capacity")
            results = {}
            for row in rows:
                try:
                    vector = _vector(json.loads(row["vector"]))
                except (ValueError, TypeError):
                    raise EmbeddingUnavailable("Stored embedding is invalid") from None
                if len(vector) != len(query_vector):
                    raise EmbeddingUnavailable("Embedding dimensions changed; reindex required")
                _verify_content(row["content"], row["content_hash"], expected_type=str)
                score = sum(a * b for a, b in zip(vector, query_vector))
                key = row["context_id"]
                if key not in results or score > results[key]["score"]:
                    chunks = _chunks(row["summary"] + "\n" + row["content"])
                    if not 0 <= row["chunk_index"] < len(chunks):
                        raise EmbeddingUnavailable("Stored chunk is invalid")
                    results[key] = {"context_id": key, "version": row["version"], "summary": row["summary"],
                        "score": score, "snippet": chunks[row["chunk_index"]], "content_hash": row["content_hash"]}
            return {"items": sorted(results.values(), key=lambda x: (-x["score"], x["context_id"]))[:limit],
                    "model": self.fingerprint, "coverage": "explicitly indexed latest revisions only"}
