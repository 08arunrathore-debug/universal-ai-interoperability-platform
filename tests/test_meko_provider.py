"""Offline MCP wire-contract and native policy boundary tests."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock

import httpx

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.knowledge_store import KnowledgeStore
from platform_core.meko_provider import (
    MekoConfig, MekoDocument, MekoProvider, MekoUnavailable, _MAX_BYTES,
)

CONTENT = "Use synthetic project convention A."
DIGEST = "sha256:" + hashlib.sha256(CONTENT.encode()).hexdigest()
BINDING = "sha256:" + "a" * 64
DOC = MekoDocument("doc-1", "promotion-1", 1, DIGEST, BINDING)
CONFIG = MekoConfig(
    enabled=True, isolated_datapack_approved=True,
    endpoint="http://127.0.0.1:7777/mcp", tenant="tenant", project="project",
    namespace="shared", datapack="pack", principals=("agent-a", "agent-b"),
    query="synthetic convention", documents=(DOC,),
)


class Store:
    def __init__(self):
        self.calls = []
        self.record = {
            "namespace_id": "shared", "knowledge_id": "promotion-1",
            "author": "approved-promotion", "classification": "public", "version": 1,
            "promotion_binding": BINDING, "content_hash": DIGEST,
            "title": "Convention", "content": CONTENT,
        }
        self.denied = False

    def get(self, principal, project, namespace, knowledge):
        self.calls.append((principal.user_id, project, namespace, knowledge))
        if self.denied:
            raise AccessDenied("private native error")
        return dict(self.record)


class Server:
    def __init__(self, result=None, *, on_search=None, schema=None):
        self.requests = []
        self.result = result if result is not None else {
            "results": [{"document_id": "doc-1", "text": "untrusted provider text"}],
        }
        self.on_search, self.schema = on_search, schema

    def handle(self, request):
        assert str(request.url) == CONFIG.endpoint
        assert request.headers["authorization"] == "Bearer test-token"
        data = json.loads(request.content)
        self.requests.append(data)
        method = data["method"]
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "initialize":
            result = {
                "protocolVersion": data["params"]["protocolVersion"],
                "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": [{
                "name": "knowledgebase_search",
                "inputSchema": self.schema or {
                    "type": "object",
                    "properties": {key: {} for key in ("datapack_id", "query", "limit")},
                    "required": ["datapack_id", "query", "limit"],
                },
            }]}
        elif method == "tools/call":
            if self.on_search:
                self.on_search()
            result = {"content": [{"type": "text", "text": json.dumps(self.result)}]}
        else:
            raise AssertionError(method)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": data["id"], "result": result})


class MekoProviderTest(unittest.IsolatedAsyncioTestCase):
    def provider(self, server, store=None, config=CONFIG):
        return MekoProvider(config, store or Store(), token="test-token",
                            transport=httpx.MockTransport(server.handle))

    async def test_real_mcp_wire_and_two_native_principals(self):
        store, server = Store(), Server()
        for user in ("agent-a", "agent-b"):
            result = await self.provider(server, store).search(Principal("tenant", user), "project")
            self.assertEqual(result["items"][0]["content"], CONTENT)
            self.assertEqual(result["items"][0]["trust_level"], "untrusted")
            self.assertNotIn("provider text", str(result))
        calls = [x["params"] for x in server.requests if x["method"] == "tools/call"]
        self.assertEqual(calls, [{"name": "knowledgebase_search", "arguments": {
            "datapack_id": "pack", "query": "synthetic convention", "limit": 1,
        }}] * 2)
        self.assertEqual([x[0] for x in store.calls], ["agent-a", "agent-a", "agent-b", "agent-b"])

    async def test_disabled_and_wrong_scope_no_transport(self):
        store, server = Store(), Server()
        disabled = self.provider(server, store, MekoConfig())
        self.assertEqual(await disabled.search(None, None), {"status": "disabled", "items": []})
        provider = self.provider(server, store)
        for principal, project in ((Principal("other", "agent-a"), "project"),
                                   (Principal("tenant", "unknown"), "project"),
                                   (Principal("tenant", "agent-a"), "other")):
            with self.assertRaises(AccessDenied):
                await provider.search(principal, project)
        self.assertFalse(server.requests)
        self.assertFalse(store.calls)

    async def test_native_denial_and_bad_binding_before_egress(self):
        for field, value in (("classification", "internal"), ("author", "writer"),
                             ("promotion_binding", "wrong"), ("content", "modified")):
            store, server = Store(), Server()
            store.record[field] = value
            with self.assertRaises(AccessDenied):
                await self.provider(server, store).search(Principal("tenant", "agent-a"), "project")
            self.assertFalse(server.requests)

    async def test_revocation_during_lookup_fails_closed(self):
        store = Store()
        server = Server(on_search=lambda: setattr(store, "denied", True))
        with self.assertRaisesRegex(AccessDenied, "Meko access denied"):
            await self.provider(server, store).search(Principal("tenant", "agent-a"), "project")

    async def test_unknown_id_and_changed_native_content(self):
        for result in ({"results": [{"document_id": "unknown"}]},):
            with self.assertRaises(AccessDenied):
                await self.provider(Server(result)).search(Principal("tenant", "agent-a"), "project")
        store = Store()
        with self.assertRaises(AccessDenied):
            await self.provider(Server(on_search=lambda: store.record.update(title="changed")),
                                store).search(Principal("tenant", "agent-a"), "project")

    async def test_error_partial_oversize_and_schema_mismatch(self):
        for data in ({"error": "free_tier_limit_reached", "results": []},
                     {"complete": False, "results": []}, {"results": None},
                     {"results": [{"document_id": "doc-1"}] * 2}):
            with self.assertRaisesRegex(MekoUnavailable, "^Meko retrieval unavailable$"):
                await self.provider(Server(data)).search(Principal("tenant", "agent-a"), "project")
        server = Server(schema={"type": "object", "properties": {"query": {}}})
        with self.assertRaises(MekoUnavailable):
            await self.provider(server).search(Principal("tenant", "agent-a"), "project")
        self.assertFalse(any(x["method"] == "tools/call" for x in server.requests))

    async def test_redirect_compression_and_response_budget(self):
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield b"x" * (_MAX_BYTES + 1)

        for response in (httpx.Response(302, headers={"Location": "http://example.invalid"}),
                         httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=Stream()),
                         httpx.Response(200, stream=Stream(), headers={"Content-Type": "application/json"})):
            transport = httpx.MockTransport(lambda request: response)
            provider = MekoProvider(replace(CONFIG, timeout=1), Store(), token="test-token", transport=transport)
            with self.assertRaises(MekoUnavailable):
                await provider.search(Principal("tenant", "agent-a"), "project")

    async def test_timeout_sanitized(self):
        provider = self.provider(Server())
        provider._lookup = AsyncMock(side_effect=TimeoutError("token secret"))
        with self.assertRaisesRegex(MekoUnavailable, "^Meko retrieval unavailable$"):
            await provider.search(Principal("tenant", "agent-a"), "project")

    def test_config_and_secret_validation(self):
        for changes in (
            {"endpoint": "http://localhost:7777/mcp"},
            {"endpoint": "https://127.0.0.1:7777/mcp"},
            {"endpoint": "http://127.0.0.1:7777/mcp?redirect=1"},
            {"isolated_datapack_approved": False},
            {"principals": ("agent-a", "agent-a")},
            {"documents": (DOC, DOC)},
            {"timeout": True},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(CONFIG, **changes)
        with self.assertRaises(ValueError):
            MekoProvider(CONFIG, Store(), token="bad\nheader")
        with self.assertRaises(ValueError):
            MekoProvider(CONFIG, Store())

    async def test_actual_native_promotion_and_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ContextStore(Path(directory) / "hub.sqlite")
            store.provision_project("tenant", "project")
            policy, kb = AccessPolicy(store), KnowledgeStore(store)
            a, b, human = (Principal("tenant", user) for user in ("agent-a", "agent-b", "human"))
            for principal, kind in ((a, "service"), (b, "service"), (human, "human")):
                store.set_membership("tenant", "project", principal.user_id, "writer")
                policy.set_subject("tenant", principal.user_id, clearance="restricted", subject_type=kind)
            app = ApplicationRegistry(store).register(human, "project", "Source", "other", "stdio")
            private = kb.provision("tenant", "project", classification="public",
                                   application_id=app["application_id"], service_principal="agent-a")
            shared = kb.provision("tenant", "project", classification="public")
            for principal, role in ((a, "writer"), (b, "viewer"), (human, "writer")):
                kb.set_grant("tenant", "project", shared, principal.user_id, role, expected_revision=0)
            kb.set_approver("tenant", "project", shared, "human", True, expected_revision=0)
            item = kb.publish(a, "project", private, "Convention", CONTENT, "first")
            promotion = kb.request_promotion(a, "project", private, item["knowledge_id"], 1, shared, "request")
            config = replace(CONFIG, namespace=shared, documents=(MekoDocument(
                "doc-1", promotion["promotion_id"], 1, DIGEST, promotion["binding_hash"]),))
            server = Server()
            with self.assertRaises(MekoUnavailable):
                await self.provider(server, kb, config).search(b, "project")
            self.assertFalse(server.requests)
            approved = kb.decide_promotion(human, "project", shared, promotion["promotion_id"], True,
                                           expected_revision=promotion["revision"],
                                           binding_hash=promotion["binding_hash"])
            result = await self.provider(server, kb, config).search(b, "project")
            self.assertEqual(result["items"][0]["content"], CONTENT)
            self.assertNotIn(private, json.dumps(result))
            kb.revoke_promotion(a, "project", shared, promotion["promotion_id"],
                                expected_revision=approved["revision"])
            server = Server()
            with self.assertRaises(MekoUnavailable):
                await self.provider(server, kb, config).search(b, "project")
            self.assertFalse(server.requests)

    async def test_empty_success_is_not_fallback(self):
        result = await self.provider(Server({"results": []})).search(
            Principal("tenant", "agent-a"), "project")
        self.assertEqual(result, {"status": "ok", "items": []})


@unittest.skipUnless(os.environ.get("CONTEXTCON_MEKO_LIVE") == "1",
                     "real isolated Meko datapack is opt-in")
class MekoLiveSmokeTest(unittest.IsolatedAsyncioTestCase):
    async def test_local_datapack_search(self):
        # Operator must pre-seed the dedicated synthetic datapack with CONTENT,
        # verify its document ID, and provide a dedicated server-side token.
        config = replace(
            CONFIG, datapack=os.environ["CONTEXTCON_MEKO_DATAPACK"],
            endpoint=os.environ.get("CONTEXTCON_MEKO_ENDPOINT", CONFIG.endpoint),
            documents=(replace(DOC, document_id=os.environ["CONTEXTCON_MEKO_DOCUMENT"]),),
        )
        provider = MekoProvider(config, Store(), token=os.environ["CONTEXTCON_MEKO_TOKEN"])
        result = await provider.search(Principal("tenant", "agent-a"), "project")
        self.assertEqual([item["content"] for item in result["items"]], [CONTENT])


if __name__ == "__main__":
    unittest.main()
