import asyncio
import base64
from contextlib import AsyncExitStack
from dataclasses import replace
import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs
import unittest

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from platform_core.context_store import ContextStore
from platform_core.identity_map import IdentityMap
from platform_core.remote_mcp import create_remote_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


class ByteStream(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def with_lifespan(test):
    async def run(self):
        async with self.app.router.lifespan_context(self.app):
            await test(self)
    return run


class RemoteMCPTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ContextStore(Path(self.tmp.name) / "data.sqlite")
        self.identities = IdentityMap(self.store)
        for tenant, user in (("tenant-a", "alice"), ("tenant-b", "bob")):
            self.store.provision_project(tenant, "shared")
            self.store.set_membership(tenant, "shared", user, "writer")
            self.identities.provision("https://issuer.example", user, tenant, user)
        self.store.set_membership("tenant-a", "shared", "carol", "viewer")
        self.identities.provision("https://issuer.example", "carol", "tenant-a", "carol")
        all_scopes = "mcp project.read context.read context.write artifact.read artifact.write handoff.read handoff.write"
        self.tokens = {
            "token-alice": ("alice", all_scopes),
            "token-bob": ("bob", all_scopes),
            "token-carol": ("carol", all_scopes),
            "token-read": ("alice", "mcp context.read artifact.read handoff.read"),
            "token-context-only": ("alice", "mcp context.read context.write"),
            "token-no-base": ("alice", "context.read context.write"),
        }
        self.calls = []
        self.outage = False
        def introspection(request):
            if self.outage:
                raise httpx.ConnectError("introspection unavailable", request=request)
            token = parse_qs(request.content.decode()).get("token", [""])[0]
            self.calls.append(token)
            match = self.tokens.get(token)
            obj = {"active": False} if match is None else {
                "active": True, "iss": "https://issuer.example", "sub": match[0],
                "aud": "https://mcp.example/mcp", "scope": match[1], "token_type": "Bearer", "exp": time.time() + 300}
            return httpx.Response(200, stream=ByteStream(json.dumps(obj).encode()))
        cfg = IntrospectionConfig(endpoint="https://issuer.example/introspect", client_id="client",
                                  client_secret="test-secret", issuer="https://issuer.example",
                                  audience="https://mcp.example/mcp", required_scope="mcp")
        self.verifier = TokenVerifier(cfg, transport=httpx.MockTransport(introspection))
        self.app = create_remote_app(self.store, self.identities, self.verifier,
                                     allowed_hosts=["mcp.example"], allowed_origins=[],
                                     resource_url="https://mcp.example/mcp", issuer_url="https://issuer.example")
        self.transport = httpx.ASGITransport(app=self.app)

    def client(self, token):
        return httpx.AsyncClient(transport=self.transport, base_url="https://mcp.example",
                                 headers={"Authorization": f"Bearer {token}"})

    async def test_registered_workload_cannot_downgrade_to_bearer_only_remote_mcp(self):
        from platform_core.workload_identity import WorkloadRegistry
        WorkloadRegistry(self.store).provision('a'*64,'spiffe://test.example/workload/alice','tenant-a','alice')
        async with self.client('token-alice') as client:
            response=await client.get('/mcp')
        self.assertEqual(response.status_code,403)

    async def test_optional_semantic_tools_use_request_identity_and_current_roles(self):
        from platform_core.semantic_memory import SemanticMemory
        class Embedder:
            fingerprint = "test-mcp-model"
            def embed(self, texts): return [[1, 0] for _ in texts]
        memory = SemanticMemory(self.store, Embedder())
        self.app = create_remote_app(self.store, self.identities, self.verifier, memory=memory,
            allowed_hosts=["mcp.example"], allowed_origins=[], resource_url="https://mcp.example/mcp",
            issuer_url="https://issuer.example")
        self.transport = httpx.ASGITransport(app=self.app)
        async with self.app.router.lifespan_context(self.app):
            async with self.client("token-alice") as client:
                async with streamable_http_client("https://mcp.example/mcp", http_client=client) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        published = await session.call_tool("context_publish", {"project_id":"shared", "summary":"decision", "content":"account"})
                        context_id = published.structuredContent["context_id"]
                        indexed = await session.call_tool("context_semantic_index", {"project_id":"shared", "context_id":context_id})
                        self.assertFalse(indexed.isError)
                        searched = await session.call_tool("context_semantic_search", {"project_id":"shared", "query":"account"})
                        self.assertEqual(searched.structuredContent["items"][0]["context_id"], context_id)
                        self.store.set_membership("tenant-a", "shared", "alice", None)
                        denied = await session.call_tool("context_semantic_search", {"project_id":"shared", "query":"account"})
                        self.assertTrue(denied.isError)

    @with_lifespan
    async def test_real_sdk_sessions_are_isolated_and_scope_checked(self):
        async with self.client("token-alice") as a_http, self.client("token-bob") as b_http:
            async with streamable_http_client("https://mcp.example/mcp", http_client=a_http) as (ar, aw, _), \
                       streamable_http_client("https://mcp.example/mcp", http_client=b_http) as (br, bw, _):
                async with ClientSession(ar, aw) as alice, ClientSession(br, bw) as bob:
                    await asyncio.gather(alice.initialize(), bob.initialize())
                    self.store.provision_project("tenant-a", "alice-only")
                    self.store.set_membership("tenant-a", "alice-only", "alice", "viewer")
                    a_projects, b_projects = await asyncio.gather(alice.call_tool("project_list", {}), bob.call_tool("project_list", {}))
                    self.assertEqual({item["project_id"] for item in a_projects.structuredContent["items"]}, {"shared", "alice-only"})
                    self.assertEqual({item["project_id"] for item in b_projects.structuredContent["items"]}, {"shared"})
                    async def publish(client, content):
                        return await client.call_tool("context_publish", {"project_id": "shared", "summary": "x", "content": content})
                    a, b = await asyncio.gather(publish(alice, "alice private"), publish(bob, "bob private"))
                    self.assertFalse(a.isError, a)
                    self.assertFalse(b.isError, b)
                    self.assertEqual(a.structuredContent["tenant_id"], "tenant-a")
                    self.assertEqual(b.structuredContent["tenant_id"], "tenant-b")
                    for client, item in ((alice, b), (bob, a)):
                        result = await client.call_tool("context_get", {"project_id": "shared", "context_id": item.structuredContent["context_id"]})
                        self.assertTrue(result.isError)
                    owned = await alice.call_tool("context_get", {"project_id": "shared", "context_id": a.structuredContent["context_id"]})
                    self.assertEqual(owned.structuredContent["content"], "alice private")
                    # The same SDK client does not retain an earlier request's principal.
                    a_http.headers["Authorization"] = "Bearer token-bob"
                    switched = await alice.call_tool("context_get", {"project_id": "shared", "context_id": b.structuredContent["context_id"]})
                    self.assertEqual(switched.structuredContent["content"], "bob private")
                    denied_after_switch = await alice.call_tool("context_get", {"project_id": "shared", "context_id": a.structuredContent["context_id"]})
                    self.assertTrue(denied_after_switch.isError)
                    a_http.headers["Authorization"] = "Bearer token-alice"
                    self.store.set_membership("tenant-a", "shared", "alice", None)
                    denied = await alice.call_tool("context_get", {"project_id": "shared", "context_id": a.structuredContent["context_id"]})
                    self.assertTrue(denied.isError)
                    still_owned = await bob.call_tool("context_get", {"project_id": "shared", "context_id": b.structuredContent["context_id"]})
                    self.assertFalse(still_owned.isError)
        self.assertGreaterEqual(self.calls.count("token-alice"), 4)
        self.assertGreaterEqual(self.calls.count("token-bob"), 3)

    @with_lifespan
    async def test_read_only_scope_cannot_publish(self):
        async with self.client("token-read") as client:
            for name, args, scope in (("project_list", {}, "project.read"),
                    ("context_publish", {"project_id":"shared", "summary":"x", "content":"y"}, "context.write")):
                response = await client.post("/mcp", json={"jsonrpc":"2.0", "id":1, "method":"tools/call",
                    "params":{"name":name, "arguments":args}}, headers={"Accept":"application/json, text/event-stream"})
                self.assertEqual(response.status_code, 403)
                self.assertIn('error="insufficient_scope"', response.headers["www-authenticate"])
                self.assertIn('scope="mcp ' + scope + '"', response.headers["www-authenticate"])
            self.assertEqual(self.store.list_latest_page(self.identities.resolve("https://issuer.example", "alice"), "shared")["items"], [])

    @with_lifespan
    async def test_scope_step_up_and_duplicate_json_cannot_bypass_checks(self):
        self.tokens["mcp-only"] = ("alice", "mcp")
        headers = {"Accept":"application/json, text/event-stream", "Content-Type":"application/json"}
        async with self.client("mcp-only") as client:
            from platform_core.remote_mcp import _TOOL_SCOPES
            async with streamable_http_client("https://mcp.example/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    for tool in (await session.list_tools()).tools:
                        self.assertIn(tool.name, _TOOL_SCOPES)
                        response = await client.post("/mcp", json={"jsonrpc":"2.0", "id":1,
                            "method":"tools/call", "params":{"name":tool.name, "arguments":{}}}, headers=headers)
                        self.assertEqual(response.status_code, 403)
                        self.assertIn('scope="mcp ' + _TOOL_SCOPES[tool.name] + '"', response.headers["www-authenticate"])
            duplicate = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"project_list","name":"context_publish","arguments":{}}}'
            self.assertEqual((await client.post("/mcp", content=duplicate, headers=headers)).status_code, 400)
            client.headers["Authorization"] = "Bearer token-alice"
            response = await client.post("/mcp", json={"jsonrpc":"2.0", "id":2, "method":"tools/call",
                "params":{"name":"context_publish", "arguments":{"project_id":"shared", "summary":"upgraded", "content":"ok"}}}, headers=headers)
            self.assertEqual(response.status_code, 200)

    async def test_browser_preflight_requires_trusted_host_origin_and_headers(self):
        app = create_remote_app(self.store, self.identities, self.verifier,
            allowed_hosts=["mcp.example"], allowed_origins=["https://client.example"],
            resource_url="https://mcp.example/mcp", issuer_url="https://issuer.example")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://mcp.example") as client:
            headers = {"Origin":"https://client.example", "Access-Control-Request-Method":"POST",
                       "Access-Control-Request-Headers":"authorization, content-type, mcp-protocol-version"}
            response = await client.options("/mcp", headers=headers)
            self.assertEqual(response.status_code, 204)
            self.assertEqual(response.headers["access-control-allow-origin"], "https://client.example")
            self.assertNotIn("access-control-allow-credentials", response.headers)
            self.assertEqual(self.calls, [])
            for extra, status in (({"Origin":"https://evil.example"},403), ({"Host":"evil.example"},421),
                                  ({"Access-Control-Request-Method":"TRACE"},400),
                                  ({"Access-Control-Request-Headers":"x-evil"},400)):
                self.assertEqual((await client.options("/mcp", headers={**headers, **extra})).status_code, status)
            response = await client.post("/mcp", json={"jsonrpc":"2.0","id":1,"method":"ping"}, headers={"Origin":"https://client.example"})
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.headers["access-control-allow-origin"], "https://client.example")
            self.assertIn("WWW-Authenticate", response.headers["access-control-expose-headers"])
            duplicate = list(headers.items()) + [("Origin", "https://client.example")]
            self.assertEqual((await client.options("/mcp", headers=duplicate)).status_code, 400)

    @with_lifespan
    async def test_two_principals_exchange_pinned_handoff_and_artifact(self):
        async with self.client("token-alice") as a_http, self.client("token-carol") as c_http, self.client("token-bob") as b_http:
            async with streamable_http_client("https://mcp.example/mcp", http_client=a_http) as (ar, aw, _), \
                       streamable_http_client("https://mcp.example/mcp", http_client=c_http) as (cr, cw, _), \
                       streamable_http_client("https://mcp.example/mcp", http_client=b_http) as (br, bw, _):
                async with ClientSession(ar, aw) as alice, ClientSession(cr, cw) as carol, ClientSession(br, bw) as bob:
                    await asyncio.gather(alice.initialize(), carol.initialize(), bob.initialize())
                    first = await alice.call_tool("context_publish", {"project_id": "shared", "summary": "Decision", "content": "blue-green"})
                    self.assertFalse(first.isError, first)
                    context_id = first.structuredContent["context_id"]
                    updated = await alice.call_tool("context_publish", {"project_id": "shared", "summary": "Decision", "content": "blue-green revised", "context_id": context_id, "expected_version": 1})
                    self.assertFalse(updated.isError, updated)
                    second = await alice.call_tool("context_publish", {"project_id": "shared", "summary": "Second", "content": "also blue-green", "tenant_id": "tenant-b"})
                    self.assertFalse(second.isError, second)
                    self.assertEqual(second.structuredContent["tenant_id"], "tenant-a")
                    search = await carol.call_tool("context_search_page", {"project_id": "shared", "query": "blue-green", "limit": 1})
                    self.assertIsNotNone(search.structuredContent["next_cursor"])
                    next_search = await carol.call_tool("context_search_page", {"project_id": "shared", "query": "blue-green", "limit": 1, "after": search.structuredContent["next_cursor"]})
                    self.assertEqual({search.structuredContent["items"][0]["context_id"],
                                      next_search.structuredContent["items"][0]["context_id"]},
                                     {context_id, second.structuredContent["context_id"]})
                    self.assertIsNone(next_search.structuredContent["next_cursor"])
                    handoff = await alice.call_tool("handoff_create", {"project_id": "shared", "summary": "Resume", "instructions": "Read the original decision", "context_refs": [{"context_id": context_id, "version": 1}]})
                    self.assertFalse(handoff.isError, handoff)
                    handoff_id = handoff.structuredContent["handoff_id"]
                    discovered = await carol.call_tool("handoff_list", {"project_id": "shared"})
                    self.assertEqual(discovered.structuredContent["items"][0]["handoff_id"], handoff_id)
                    received = await carol.call_tool("handoff_get", {"project_id": "shared", "handoff_id": handoff_id})
                    self.assertEqual(received.structuredContent["context_refs"], [{"context_id": context_id, "version": 1}])
                    revision = await carol.call_tool("context_get", {"project_id": "shared", "context_id": context_id, "version": 1})
                    self.assertEqual(revision.structuredContent["content"], "blue-green")
                    artifact = await alice.call_tool("artifact_publish", {"project_id": "shared", "title": "Output", "content_base64": "aGVsbG8="})
                    self.assertFalse(artifact.isError, artifact)
                    artifact_id = artifact.structuredContent["artifact_id"]
                    listed = await carol.call_tool("artifact_list", {"project_id": "shared"})
                    self.assertEqual(listed.structuredContent["items"][0]["artifact_id"], artifact_id)
                    retrieved = await carol.call_tool("artifact_get", {"project_id": "shared", "artifact_id": artifact_id})
                    self.assertEqual(retrieved.structuredContent["content_base64"], "aGVsbG8=")
                    for name, args in [("context_list_page", {"project_id": "shared"}),
                                       ("context_search_page", {"project_id": "shared", "query": "blue-green"}),
                                       ("handoff_list", {"project_id": "shared"}),
                                       ("artifact_list", {"project_id": "shared"})]:
                        result = await bob.call_tool(name, args)
                        self.assertEqual(result.structuredContent["items"], [])
                    for name, args in [("artifact_get", {"project_id": "shared", "artifact_id": artifact_id}),
                                       ("handoff_get", {"project_id": "shared", "handoff_id": handoff_id}),
                                       ("handoff_create", {"project_id": "shared", "summary": "x", "instructions": "x", "context_refs": [{"context_id": context_id, "version": 1}]})]:
                        self.assertTrue((await bob.call_tool(name, args)).isError)
                    for name, args in [("artifact_publish", {"project_id": "shared", "title": "x", "content_base64": "eA=="}),
                                       ("handoff_create", {"project_id": "shared", "summary": "x", "instructions": "x", "context_refs": []})]:
                        self.assertTrue((await carol.call_tool(name, args)).isError)
                    self.store.set_membership("tenant-a", "shared", "carol", None)
                    for name, args in [("context_search_page", {"project_id": "shared", "query": "blue-green"}),
                                       ("artifact_get", {"project_id": "shared", "artifact_id": artifact_id}),
                                       ("handoff_get", {"project_id": "shared", "handoff_id": handoff_id})]:
                        self.assertTrue((await carol.call_tool(name, args)).isError)

    @with_lifespan
    async def test_literal_search_contract_scope_isolation_and_revocation(self):
        async with self.client("token-alice") as a_http, self.client("token-carol") as c_http, self.client("token-bob") as b_http:
            async with streamable_http_client("https://mcp.example/mcp", http_client=a_http) as (ar, aw, _), \
                       streamable_http_client("https://mcp.example/mcp", http_client=c_http) as (cr, cw, _), \
                       streamable_http_client("https://mcp.example/mcp", http_client=b_http) as (br, bw, _):
                async with ClientSession(ar, aw) as alice, ClientSession(cr, cw) as carol, ClientSession(br, bw) as bob:
                    await asyncio.gather(alice.initialize(), carol.initialize(), bob.initialize())
                    tools = {tool.name: tool for tool in (await carol.list_tools()).tools}
                    self.assertIn("context_search", tools)
                    self.assertEqual(set(tools["context_search"].inputSchema["required"]), {"project_id", "query"})
                    published = await alice.call_tool("context_publish", {"project_id": "shared", "summary": "Decision", "content": "unique blue-green"})
                    self.assertFalse(published.isError, published)
                    context_id = published.structuredContent["context_id"]
                    args = {"project_id": "shared", "query": "BLUE-GREEN", "limit": 1}
                    found = await carol.call_tool("context_search", args)
                    self.assertFalse(found.isError, found)
                    rows = found.structuredContent["result"]
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["context_id"], context_id)
                    self.assertNotIn("content", rows[0])
                    page = await carol.call_tool("context_search_page", args)
                    self.assertFalse(page.isError, page)
                    self.assertEqual(rows, page.structuredContent["items"])
                    isolated = await bob.call_tool("context_search", args)
                    self.assertFalse(isolated.isError, isolated)
                    self.assertEqual(isolated.structuredContent["result"], [])
                    for limit in (0, 101, True, "1"):
                        invalid = await carol.call_tool("context_search", {**args, "limit": limit})
                        self.assertTrue(invalid.isError, invalid)
                    revised = await alice.call_tool("context_publish", {"project_id": "shared", "summary": "Decision", "content": "replacement", "context_id": context_id, "expected_version": 1})
                    self.assertFalse(revised.isError, revised)
                    stale = await carol.call_tool("context_search", args)
                    self.assertFalse(stale.isError, stale)
                    self.assertEqual(stale.structuredContent["result"], [])
                    self.store.set_membership("tenant-a", "shared", "carol", None)
                    self.assertTrue((await carol.call_tool("context_search", args)).isError)
        self.tokens["mcp-only"] = ("alice", "mcp")
        async with self.client("mcp-only") as client:
            response = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "context_search", "arguments": args}},
                headers={"Accept": "application/json, text/event-stream"})
            self.assertEqual(response.status_code, 403)
            self.assertIn('scope="mcp context.read"', response.headers["www-authenticate"])

    @with_lifespan
    async def test_remote_tool_scopes_references_and_bounded_artifacts(self):
        async with self.client("token-alice") as http:
            async with streamable_http_client("https://mcp.example/mcp", http_client=http) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    context = await session.call_tool("context_publish", {"project_id": "shared", "summary": "one", "content": "data"})
                    context_id = context.structuredContent["context_id"]
                    for ref in ({"context_id": context_id, "version": True}, {"context_id": context_id, "version": "1"},
                                {"context_id": context_id, "version": 1, "extra": "untrusted"}):
                        invalid = await session.call_tool("handoff_create", {"project_id": "shared", "summary": "x", "instructions": "x", "context_refs": [ref]})
                        self.assertTrue(invalid.isError)
                    too_many = await session.call_tool("handoff_create", {"project_id": "shared", "summary": "x", "instructions": "x", "context_refs": [{"context_id": context_id, "version": 1}] * 101})
                    self.assertTrue(too_many.isError)
                    for value in ("?", "", "A" * (4 * ((1024 * 1024 + 2) // 3) + 1)):
                        invalid = await session.call_tool("artifact_publish", {"project_id": "shared", "title": "x", "content_base64": value})
                        self.assertTrue(invalid.isError)
                    payload = base64.b64encode(b"x" * (1024 * 1024)).decode()
                    max_valid = await session.call_tool("artifact_publish", {"project_id": "shared", "title": "max", "content_base64": payload})
                    self.assertFalse(max_valid.isError, max_valid)
                    for invalid_limit in (True, "1", 0, 101):
                        result = await session.call_tool("context_list_page", {"project_id": "shared", "limit": invalid_limit})
                        self.assertTrue(result.isError)
                    http.headers["Authorization"] = "Bearer token-context-only"
                    for name, args in [("artifact_get", {"project_id": "shared", "artifact_id": max_valid.structuredContent["artifact_id"]}),
                                       ("artifact_list", {"project_id": "shared"}),
                                       ("handoff_list", {"project_id": "shared"}),
                                       ("handoff_create", {"project_id": "shared", "summary": "x", "instructions": "x", "context_refs": []})]:
                        response = await http.post("/mcp", json={"jsonrpc":"2.0", "id":50, "method":"tools/call",
                            "params":{"name":name, "arguments":args}}, headers={"Accept":"application/json, text/event-stream"})
                        self.assertEqual(response.status_code, 403)
                        self.assertIn('error="insufficient_scope"', response.headers["www-authenticate"])

    @with_lifespan
    async def test_http_requests_require_fresh_auth_and_mapping(self):
        body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        async with httpx.AsyncClient(transport=self.transport, base_url="https://mcp.example") as client:
            for extra, expected in [({}, 401), ({"Authorization": "Bearer unknown"}, 401),
                                    ({"Authorization": "Bearer token-no-base"}, 403),
                                    ({"Authorization": "Basic abc"}, 401)]:
                response = await client.post("/mcp", json=body, headers={**headers, **extra})
                self.assertEqual(response.status_code, expected)
                self.assertIn('resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp"',
                              response.headers["www-authenticate"])
                self.assertIn('scope="mcp"', response.headers["www-authenticate"])
            response = await client.post("/mcp", json=body, headers={**headers, "Authorization": "Bearer token-alice"})
            self.assertEqual(response.status_code, 200)
            self.identities.revoke("https://issuer.example", "alice")
            response = await client.post("/mcp", json=body, headers={**headers, "Authorization": "Bearer token-alice"})
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("test-secret", response.text)
            duplicate = [("accept", headers["Accept"]), ("content-type", "application/json"),
                         ("authorization", "Bearer token-bob"), ("authorization", "Bearer token-alice")]
            self.assertEqual((await client.post("/mcp", json=body, headers=duplicate)).status_code, 401)
            self.outage = True
            response = await client.post("/mcp", json=body, headers={**headers, "Authorization": "Bearer token-bob"})
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("token-bob", response.text)

    @with_lifespan
    async def test_public_metadata_uses_only_trusted_configuration(self):
        path = "/.well-known/oauth-protected-resource/mcp"
        async with httpx.AsyncClient(transport=self.transport, base_url="https://mcp.example") as client:
            response = await client.get(path, headers={"Forwarded": "host=evil.example;proto=http",
                                                       "X-Forwarded-Host": "evil.example"})
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.headers["content-type"].startswith("application/json"))
            self.assertEqual(response.json(), {"resource": "https://mcp.example/mcp",
                "authorization_servers": ["https://issuer.example"], "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp", "project.read", "context.read", "context.write", "artifact.read", "artifact.write",
                                     "handoff.read", "handoff.write", "application.connect", "knowledge.read", "knowledge.write", "knowledge.share", "knowledge.organization.read"]})
            self.assertEqual(self.calls, [])
            self.assertNotIn("test-secret", response.text)
            self.assertEqual((await client.get(path, headers={"Host": "evil.example"})).status_code, 421)
            self.assertEqual((await client.get(path, headers={"Origin": "https://evil.example"})).status_code, 403)
            self.assertEqual((await client.get(path, headers=[("host", "mcp.example"), ("host", "mcp.example")])).status_code, 400)
            self.assertEqual((await client.get(path, headers=[("origin", "https://evil.example"),
                                                               ("origin", "https://evil.example")])).status_code, 400)
            for method, other_path in [("POST", path), ("HEAD", path), ("GET", path + "/"),
                                       ("GET", "/.well-known/oauth-protected-resource")]:
                self.assertEqual((await client.request(method, other_path)).status_code, 401)

    async def test_metadata_allows_only_explicit_browser_origins(self):
        app = create_remote_app(self.store, self.identities, self.verifier,
            allowed_hosts=["mcp.example"], allowed_origins=["https://app.example"],
            resource_url="https://mcp.example/mcp", issuer_url="https://issuer.example")
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://mcp.example") as client:
                path = "/.well-known/oauth-protected-resource/mcp"
                allowed = await client.get(path, headers={"Origin": "https://app.example"})
                self.assertEqual(allowed.status_code, 200)
                self.assertEqual(allowed.headers["access-control-allow-origin"], "https://app.example")
                self.assertEqual(allowed.headers["vary"], "Origin")
                self.assertEqual((await client.get(path, headers={"Origin": "https://evil.example"})).status_code, 403)

    @with_lifespan
    async def test_host_and_origin_allowlists(self):
        async with self.client("token-bob") as client:
            headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
            body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            self.assertEqual((await client.post("/mcp", json=body, headers={**headers, "Host": "evil.example"})).status_code, 421)
            self.assertEqual((await client.post("/mcp", json=body, headers={**headers, "Origin": "https://evil.example"})).status_code, 403)
            self.assertEqual((await client.post("/mcp", json=body, headers={**headers, "Origin": ""})).status_code, 403)
            self.assertEqual((await client.get("/.well-known/oauth-protected-resource/mcp", headers={"Origin": ""})).status_code, 403)
            for name, value in (("host", "mcp.example"), ("origin", "https://evil.example")):
                duplicate = [("accept", headers["Accept"]), ("content-type", "application/json"),
                             ("authorization", "Bearer token-bob"), (name, value), (name, value)]
                self.assertEqual((await client.post("/mcp", json=body, headers=duplicate)).status_code, 400)

    @with_lifespan
    async def test_oversized_http_body_rejected(self):
        async with self.client("token-bob") as client:
            response = await client.post("/mcp", content=b"x" * (2 * 1024 * 1024 + 1),
                                         headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"})
            self.assertEqual(response.status_code, 413)

    async def test_factory_rejects_unsafe_configuration(self):
        for hosts in ([], ["*"], ["mcp.example", "*.example"], ["mcp.example", "alias.example"]):
            with self.assertRaises(ValueError):
                create_remote_app(self.store, self.identities, self.verifier, allowed_hosts=hosts, allowed_origins=[],
                                  resource_url="https://mcp.example/mcp", issuer_url="https://issuer.example")
        with self.assertRaises(ValueError):
            create_remote_app(self.store, self.identities, self.verifier, allowed_hosts=["mcp.example"], allowed_origins=["*"],
                              resource_url="https://mcp.example/mcp", issuer_url="https://issuer.example")
        for resource, issuer in [
            ("http://mcp.example/mcp", "https://issuer.example"),
            ("https://mcp.example/mcp?query=1", "https://issuer.example"),
            ("https://mcp.example/mcp#fragment", "https://issuer.example"),
            ("https://user@mcp.example/mcp", "https://issuer.example"),
            ("https://mcp.example/other", "https://issuer.example"),
            ("https://mcp.example/mcp", "http://issuer.example"),
            ("https://mcp.example/mcp", "https://issuer.example/?foo=1"),
            ("https://mcp.example/mcp", "https://issuer.example/#fragment"),
            ("https://mcp.example/mcp", "https://user@issuer.example"),
            ("https://mcp.example/mcp", 'https://issuer.example".evil'),
            ("https://mcp.example/mcp", "https://issuer.example:invalid"),
        ]:
            with self.subTest(resource=resource, issuer=issuer), self.assertRaises(ValueError):
                # Match the verifier values to ensure URL validation, not only mismatch, rejects them.
                config = replace(self.verifier.config, audience=resource, issuer=issuer)
                create_remote_app(self.store, self.identities, TokenVerifier(config),
                                  allowed_hosts=["mcp.example"], allowed_origins=[],
                                  resource_url=resource, issuer_url=issuer)
        for resource, issuer in [("https://mcp.example/mcp", "https://other.example"),
                                 ("https://other.example/mcp", "https://issuer.example")]:
            with self.subTest(resource=resource, issuer=issuer), self.assertRaises(ValueError):
                create_remote_app(self.store, self.identities, self.verifier, allowed_hosts=["mcp.example"],
                                  allowed_origins=[], resource_url=resource, issuer_url=issuer)

    async def test_cross_transport_project_handoff_acceptance(self):
        """Three distinct principals exchange data over real stdio and loopback HTTP.

        These are MCP SDK sessions, not independent AI products. The HTTP
        identity provider is simulated; no external service or TLS is tested.
        """
        database = Path(self.store.path)
        database.chmod(0o600)
        self.store.set_membership("tenant-a", "shared", "dan", "writer")
        self.identities.provision("https://issuer.example", "dan", "tenant-a", "dan")
        self.tokens["token-dan"] = ("dan", self.tokens["token-alice"][1])

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(16)
            url = f"http://127.0.0.1:{listener.getsockname()[1]}/mcp"
            server = uvicorn.Server(uvicorn.Config(self.app, log_level="error", access_log=False,
                                                   lifespan="on"))
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if task.done():
                            await task
                            self.fail("loopback server stopped before startup")
                        await asyncio.sleep(0.01)

                async def local_session(stack, user):
                    params = StdioServerParameters(
                        command=sys.executable,
                        args=["-m", "platform_core.mcp_server", "--db", str(database),
                              "--tenant", "tenant-a", "--project", "shared", "--user", user],
                        cwd=Path(__file__).resolve().parents[1],
                    )
                    read, write = await stack.enter_async_context(stdio_client(params))
                    session = await stack.enter_async_context(ClientSession(read, write))
                    await session.initialize()
                    return session

                async def remote_session(stack, token):
                    client = await stack.enter_async_context(httpx.AsyncClient(
                        headers={"Host": "mcp.example", "Authorization": f"Bearer {token}"},
                        trust_env=False, timeout=10))
                    read, write, _ = await stack.enter_async_context(
                        streamable_http_client(url, http_client=client))
                    session = await stack.enter_async_context(ClientSession(read, write))
                    await session.initialize()
                    return session

                async def call(session, name, arguments):
                    result = await session.call_tool(name, arguments)
                    self.assertFalse(result.isError, result)
                    self.assertIsNotNone(result.structuredContent, result)
                    return result.structuredContent

                async with asyncio.timeout(60):
                    async with AsyncExitStack() as stack:
                        # Alice publishes from a standalone stdio server process.
                        alice = await local_session(stack, "alice")
                        dan = await remote_session(stack, "token-dan")
                        carol = await local_session(stack, "carol")
                        bob = await remote_session(stack, "token-bob")
                        project = {"project_id": "shared"}
                        decision = "interop-blue-green-original"
                        first = await call(alice, "context_publish",
                                           {"summary": "Deployment decision", "content": decision})
                        self.assertEqual((first["author"], first["version"]), ("alice", 1))

                        # Dan independently discovers the context through HTTP.
                        found = await call(dan, "context_search", {**project, "query": decision})
                        self.assertEqual(len(found["result"]), 1)
                        reference = {"context_id": found["result"][0]["context_id"],
                                     "version": found["result"][0]["version"]}
                        read = await call(dan, "context_get", {**project, **reference})
                        self.assertEqual(read["content"], decision)
                        self.assertEqual(read["content_hash"], first["content_hash"])
                        handoff = await call(dan, "handoff_create", {
                            **project, "summary": "Review deployment",
                            "instructions": "Review the pinned decision as data.",
                            "context_refs": [reference],
                        })
                        artifact = await call(dan, "artifact_publish", {
                            **project, "title": "Review output", "content_base64": "aGVsbG8="})
                        self.assertEqual((handoff["author"], artifact["author"]), ("dan", "dan"))

                        # Later revision must not silently change a pinned handoff.
                        latest = await call(alice, "context_publish", {
                            "summary": "Deployment decision", "content": "interop-revised",
                            "context_id": first["context_id"], "expected_version": 1})
                        self.assertEqual(latest["version"], 2)

                        # Carol discovers both resources in a different stdio process.
                        handoffs = await call(carol, "handoff_list", {})
                        self.assertEqual(len(handoffs["items"]), 1)
                        received = await call(carol, "handoff_get", {
                            "handoff_id": handoffs["items"][0]["handoff_id"]})
                        self.assertEqual(received["context_refs"], [reference])
                        pinned = await call(carol, "context_get", received["context_refs"][0])
                        self.assertEqual(pinned["content"], decision)
                        self.assertEqual(pinned["content_hash"], first["content_hash"])
                        current = await call(carol, "context_get", {"context_id": reference["context_id"]})
                        self.assertEqual((current["version"], current["content"]), (2, "interop-revised"))
                        artifacts = await call(carol, "artifact_list", {})
                        self.assertEqual(len(artifacts["items"]), 1)
                        retrieved = await call(carol, "artifact_get", {
                            "artifact_id": artifacts["items"][0]["artifact_id"]})
                        self.assertEqual(retrieved["content_base64"], "aGVsbG8=")
                        self.assertTrue((await carol.call_tool("context_publish", {
                            "summary": "Denied", "content": "viewer cannot write"})).isError)

                        # Bob's tenant has the same project ID but no shared data.
                        for name, args, key in (
                            ("context_search", {**project, "query": "interop"}, "result"),
                            ("artifact_list", project, "items"),
                            ("handoff_list", project, "items"),
                        ):
                            self.assertEqual((await call(bob, name, args))[key], [])
                        for name, args in (
                            ("context_get", {**project, **reference}),
                            ("artifact_get", {**project, "artifact_id": artifact["artifact_id"]}),
                            ("handoff_get", {**project, "handoff_id": handoff["handoff_id"]}),
                        ):
                            self.assertTrue((await bob.call_tool(name, args)).isError)

                        # Revoke both connected recipients and recheck current grants.
                        self.store.set_membership("tenant-a", "shared", "carol", None)
                        self.store.set_membership("tenant-a", "shared", "dan", None)
                        for session, scope in ((carol, {}), (dan, project)):
                            for name, args in (
                                ("context_get", reference),
                                ("context_search", {"query": "interop"}),
                                ("artifact_get", {"artifact_id": artifact["artifact_id"]}),
                                ("handoff_get", {"handoff_id": handoff["handoff_id"]}),
                            ):
                                self.assertTrue((await session.call_tool(name, {**scope, **args})).isError)

                        # The writer can still inspect transactional mutation metadata.
                        audit = await call(alice, "audit_list", {})
                        events = {(item["actor_id"], item["operation"], item["resource_id"])
                                  for item in audit["items"]}
                        self.assertTrue({
                            ("alice", "context.publish", first["context_id"]),
                            ("dan", "handoff.create", handoff["handoff_id"]),
                            ("dan", "artifact.publish", artifact["artifact_id"]),
                        } <= events)
                        self.assertNotIn(decision, json.dumps(audit))
            finally:
                server.should_exit = True
                try:
                    await asyncio.wait_for(task, 10)
                except asyncio.TimeoutError:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                    raise
        finally:
            listener.close()

    @with_lifespan
    async def test_remote_application_check_in(self):
        from platform_core.application_registry import ApplicationRegistry
        from platform_core.context_store import Principal
        registry = ApplicationRegistry(self.store)
        owner = Principal("tenant-a", "alice")
        entry = registry.register(owner, "shared", "HTTP client", "codex", "streamable-http")
        args = {"project_id": "shared", "application_id": entry["application_id"]}
        async with self.client("token-alice") as client:
            denied = await client.post("/mcp", json={"jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":"application_check_in", "arguments":args}},
                headers={"Accept":"application/json, text/event-stream"})
            self.assertEqual(denied.status_code, 403)
            self.assertIn("application.connect", denied.headers["www-authenticate"])
        for token in ("token-alice", "token-bob", "token-carol"):
            subject, scopes = self.tokens[token]
            self.tokens[token] = (subject, scopes + " application.connect")
        for token, success in (("token-bob", False), ("token-carol", False), ("token-alice", True)):
            async with self.client(token) as client:
                async with streamable_http_client("https://mcp.example/mcp", http_client=client) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        result = await session.call_tool("application_check_in", args)
                        self.assertEqual(result.isError, not success, result)
                        if success:
                            self.assertEqual(result.structuredContent["connection_state"], "recent_activity")
                            self.assertEqual(result.structuredContent["evidence_type"], "authenticated_mcp_principal")
                            self.assertEqual(registry.list(owner, "shared")["items"], [result.structuredContent])
                            self.identities.revoke("https://issuer.example", "alice")
                            response = await client.post("/mcp", json={"jsonrpc":"2.0", "id":2, "method":"tools/call",
                                "params":{"name":"application_check_in","arguments":args}},
                                headers={"Accept":"application/json, text/event-stream"})
                            self.assertEqual(response.status_code, 403)
        self.assertEqual(sum(x["operation"] == "application.check_in" for x in self.store.audit_list(owner, "shared")["items"]), 1)

    async def test_real_loopback_http_transport(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        app = create_remote_app(self.store, self.identities, self.verifier,
                                allowed_hosts=["mcp.example"], allowed_origins=[],
                                resource_url="https://mcp.example/mcp", issuer_url="https://issuer.example")
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False, lifespan="on"))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        await task
                        self.fail("loopback server stopped before startup")
                    await asyncio.sleep(0.01)
            url = f"http://127.0.0.1:{port}/mcp"
            # Plain loopback emulates the hop behind a TLS-terminating reverse proxy.
            async with httpx.AsyncClient(headers={"Authorization": "Bearer token-alice", "Host": "mcp.example"}) as http_client:
                async with streamable_http_client(url, http_client=http_client) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        created = await session.call_tool("context_publish", {"project_id": "shared", "summary": "loopback", "content": "persisted"})
                        self.assertFalse(created.isError, created)
                        result = await session.call_tool("context_get", {"project_id": "shared", "context_id": created.structuredContent["context_id"]})
                        self.assertEqual(result.structuredContent["content"], "persisted")
        finally:
            server.should_exit = True
            try:
                await asyncio.wait_for(task, 10)
            finally:
                listener.close()


if __name__ == "__main__":
    unittest.main()
