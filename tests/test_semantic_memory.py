import json
import math
from pathlib import Path
import tempfile
import unittest

import httpx

from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal
from platform_core.semantic_memory import EmbeddingUnavailable, OllamaEmbedder, SemanticMemory, _vector


class FakeEmbedder:
    fingerprint = "test-model-v1"
    def __init__(self):
        self.callback = None
    def embed(self, texts):
        if self.callback:
            callback, self.callback = self.callback, None
            callback()
        return [[1, 0] if "account" in text else [0, 1] for text in texts]


class SemanticMemoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "memory.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.store.set_membership("tenant", "project", "reader", "viewer")
        self.writer, self.reader = Principal("tenant", "writer"), Principal("tenant", "reader")
        self.embedder = FakeEmbedder()
        self.memory = SemanticMemory(self.store, self.embedder)

    def publish(self, content):
        return self.store.publish(self.writer, "project", "summary", content)

    def test_ranking_persistence_latest_revision_and_model_separation(self):
        account, weather = self.publish("account recovery"), self.publish("weather forecast")
        for item in (account, weather): self.memory.index(self.writer, "project", item["context_id"])
        result = self.memory.search(self.reader, "project", "account help", limit=1)
        self.assertEqual(result["items"][0]["context_id"], account["context_id"])
        self.assertAlmostEqual(result["items"][0]["score"], 1)
        self.assertIn("account recovery", result["items"][0]["snippet"])
        reopened = SemanticMemory(ContextStore(self.store.path), self.embedder)
        self.assertEqual(reopened.search(self.reader, "project", "account help", limit=1), result)
        self.store.publish(self.writer, "project", "changed", "new account decision",
                           context_id=account["context_id"], expected_version=1)
        self.assertNotIn(account["context_id"], [x["context_id"] for x in self.memory.search(self.reader, "project", "account")["items"]])
        self.memory.index(self.writer, "project", account["context_id"])
        self.assertEqual(self.memory.search(self.reader, "project", "account")["items"][0]["version"], 2)
        different = FakeEmbedder(); different.fingerprint = "different-model"
        self.assertEqual(SemanticMemory(self.store, different).search(self.reader, "project", "account")["items"], [])

    def test_tenant_roles_and_revocation_before_and_after_embedding(self):
        item = self.publish("account")
        with self.assertRaises(AccessDenied): self.memory.index(self.reader, "project", item["context_id"])
        self.memory.index(self.writer, "project", item["context_id"])
        self.store.provision_project("other", "project")
        self.store.set_membership("other", "project", "reader", "viewer")
        self.assertEqual(self.memory.search(Principal("other", "reader"), "project", "account")["items"], [])
        self.embedder.callback = lambda: self.store.set_membership("tenant", "project", "reader", None)
        with self.assertRaises(AccessDenied): self.memory.search(self.reader, "project", "account")
        self.embedder.callback = lambda: self.store.set_membership("tenant", "project", "writer", "viewer")
        with self.assertRaises(AccessDenied): self.memory.index(self.writer, "project", item["context_id"])

    def test_concurrent_revision_change_does_not_commit_stale_index(self):
        item = self.publish("account")
        self.embedder.callback = lambda: self.store.publish(self.writer, "project", "new", "account updated",
            context_id=item["context_id"], expected_version=1)
        with self.assertRaises(Conflict): self.memory.index(self.writer, "project", item["context_id"])
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM semantic_chunks").fetchone()[0], 0)

    def test_invalid_vectors_and_bounds_fail_closed(self):
        for vector in ([], [0, 0], [True, 1], [math.nan, 1], [math.inf], [10**500], "wrong"):
            with self.assertRaises(EmbeddingUnavailable): _vector(vector)
        item = self.publish("x" * 60000)
        with self.assertRaises(ValueError): self.memory.index(self.writer, "project", item["context_id"])
        with self.assertRaises(ValueError): self.memory.search(self.reader, "project", "account", limit=True)

    def test_index_and_audit_commit_together(self):
        import sqlite3
        item = self.publish("account")
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER reject_index_audit BEFORE INSERT ON audit_events
                WHEN NEW.operation='context.index' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.memory.index(self.writer, "project", item["context_id"])
        self.assertEqual(self.memory.search(self.reader, "project", "account")["items"], [])


class OllamaAdapterTests(unittest.TestCase):
    def test_pinned_digest_request_and_invalid_results(self):
        digest = "a" * 64
        calls = []
        def runtime(request):
            calls.append(request.url.path)
            if request.url.path == "/api/tags":
                return httpx.Response(200, json={"models":[{"name":"all-minilm:latest", "digest":digest}]})
            payload = json.loads(request.content)
            self.assertFalse(payload["truncate"])
            return httpx.Response(200, json={"embeddings":[[3, 4]]})
        model = OllamaEmbedder(model="all-minilm:latest", digest=digest, transport=httpx.MockTransport(runtime))
        self.assertEqual(model.embed(["text"]), [[.6, .8]])
        self.assertEqual(calls, ["/api/tags", "/api/embed", "/api/tags"])
        def changed(request): return httpx.Response(200, json={"models":[]})
        model._transport = httpx.MockTransport(changed)
        with self.assertRaises(EmbeddingUnavailable): model.embed(["text"])

    def test_untrusted_endpoints_and_unpinned_models_rejected(self):
        for endpoint in ("https://example.com", "http://localhost:11434", "http://127.0.0.1/path", "http://user:pass@127.0.0.1"):
            with self.assertRaises(ValueError): OllamaEmbedder(model="all-minilm:latest", digest="a" * 64, endpoint=endpoint)
        with self.assertRaises(ValueError): OllamaEmbedder(model="all-minilm", digest="a" * 64)
