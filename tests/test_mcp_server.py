"""Integration tests against an actual SDK client and subprocess stdio transport."""
from pathlib import Path
import sys
import tempfile
import unittest

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from platform_core.context_store import AccessDenied, ContextStore
from platform_core.mcp_server import create_server


class MCPServerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "context #1.sqlite"
        self.store = ContextStore(self.db)
        self.db.chmod(0o600)
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "alice", "writer")
        self.store.provision_project("tenant", "other")
        self.store.set_membership("tenant", "other", "alice", "writer")
        self.params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "platform_core.mcp_server", "--db", str(self.db), "--tenant", "tenant",
                  "--user", "alice", "--project", "project"],
            cwd=Path(__file__).resolve().parents[1],
        )

    async def test_stdio_application_check_in(self):
        from platform_core.application_registry import ApplicationRegistry
        from platform_core.context_store import Principal
        registry = ApplicationRegistry(self.store)
        principal = Principal("tenant", "alice")
        app = registry.register(principal, "project", "Local", "codex", "stdio")["application_id"]
        wrong = registry.register(principal, "project", "Remote", "other", "streamable-http")["application_id"]
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                observed = await client.call_tool("application_check_in", {"application_id": app})
                self.assertFalse(observed.isError, observed)
                self.assertEqual(observed.structuredContent["connection_state"], "recent_activity")
                self.assertEqual(observed.structuredContent["evidence_type"], "trusted_local_principal")
                self.assertTrue((await client.call_tool("application_check_in", {"application_id": wrong})).isError)
                self.store.set_membership("tenant", "project", "alice", None)
                self.assertTrue((await client.call_tool("application_check_in", {"application_id": app})).isError)

    async def test_stdio_client_publish_read_update_revoke_and_scope(self):
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                tools = await client.list_tools()
                self.assertEqual({t.name for t in tools.tools}, {"audit_list", "project_list", "application_check_in", "context_publish", "context_get", "context_list", "context_list_page", "context_search", "context_search_page", "artifact_publish", "artifact_get", "artifact_list", "handoff_create", "handoff_get", "handoff_list",
                    "knowledge_namespaces", "knowledge_search", "knowledge_get", "knowledge_history",
                    "knowledge_publish", "knowledge_update", "knowledge_promote_request", "knowledge_revoke",
                    "knowledge_org_collections", "knowledge_org_search", "knowledge_org_get"})
                handoff_schema = next(t.inputSchema for t in tools.tools if t.name == "handoff_create")
                self.assertEqual(set(handoff_schema["$defs"]["ContextReference"]["required"]), {"context_id", "version"})
                for tool in tools.tools:
                    self.assertTrue({"tenant", "user", "project"}.isdisjoint(tool.inputSchema.get("properties", {})))
                projects = await client.call_tool("project_list", {})
                self.assertEqual({p["project_id"] for p in projects.structuredContent["items"]}, {"project"})
                first = await client.call_tool("context_publish", {"summary": "Decision", "content": "first"})
                self.assertFalse(first.isError, first)
                item = first.structuredContent
                self.assertEqual((item["project_id"], item["author"], item["version"]), ("project", "alice", 1))
                for invalid in (True, "1", 1.0):
                    rejected = await client.call_tool("context_publish", {
                        "summary": "Invalid version", "content": "data", "context_id": item["context_id"],
                        "expected_version": invalid,
                    })
                    self.assertTrue(rejected.isError)
                rejected = await client.call_tool("context_get", {"context_id": item["context_id"], "version": True})
                self.assertTrue(rejected.isError)
                rejected = await client.call_tool("context_list", {"limit": "1"})
                self.assertTrue(rejected.isError)
                # Extra untrusted input cannot switch the bound identity or project.
                attempt = await client.call_tool("context_publish", {"summary": "Scoped", "content": "data", "project": "other", "user": "mallory"})
                if not attempt.isError:
                    self.assertEqual((attempt.structuredContent["project_id"], attempt.structuredContent["author"]), ("project", "alice"))
                read_result = await client.call_tool("context_get", {"context_id": item["context_id"]})
                self.assertEqual(read_result.structuredContent["content"], "first")
                updated = await client.call_tool("context_publish", {"summary": "Updated", "content": "second", "context_id": item["context_id"], "expected_version": 1})
                self.assertEqual(updated.structuredContent["version"], 2)
                conflict = await client.call_tool("context_publish", {"summary": "Stale", "content": "wrong", "context_id": item["context_id"], "expected_version": 1})
                self.assertTrue(conflict.isError)
                listing = await client.call_tool("context_list", {})
                self.assertFalse(listing.isError, listing)
                self.assertNotIn("content", listing.structuredContent["result"][0])
                self.store.set_membership("tenant", "project", "alice", None)
                denied = await client.call_tool("context_get", {"context_id": item["context_id"]})
                self.assertTrue(denied.isError)
                denied = await client.call_tool("context_list", {})
                self.assertTrue(denied.isError)

    async def test_context_is_shared_between_independent_client_processes(self):
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as first_client:
                await first_client.initialize()
                published = await first_client.call_tool("context_publish", {"summary": "Shared", "content": "from client one"})
                self.assertFalse(published.isError, published)
                context_id = published.structuredContent["context_id"]
        # Closing the first session stops its server process. The second client
        # starts a separate server and retrieves the persisted context.
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as second_client:
                await second_client.initialize()
                retrieved = await second_client.call_tool("context_get", {"context_id": context_id})
                self.assertFalse(retrieved.isError, retrieved)
                self.assertEqual(retrieved.structuredContent["content"], "from client one")

    async def test_search_artifact_and_handoff_cross_client(self):
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                context = await client.call_tool("context_publish", {"summary": "Deployment decision", "content": "Use blue-green"})
                context_id = context.structuredContent["context_id"]
                artifact = await client.call_tool("artifact_publish", {"title": "Output", "content_base64": "aGVsbG8="})
                self.assertFalse(artifact.isError, artifact)
                artifact_id = artifact.structuredContent["artifact_id"]
                bad = await client.call_tool("artifact_publish", {"title": "bad", "content_base64": "?"})
                self.assertTrue(bad.isError)
                handoff = await client.call_tool("handoff_create", {"summary": "Resume", "instructions": "Read the decision", "context_refs": [{"context_id": context_id, "version": 1}]})
                self.assertFalse(handoff.isError, handoff)
                handoff_id = handoff.structuredContent["handoff_id"]
                for ref in ({"context_id": context_id, "version": True}, {"context_id": context_id, "version": "1"}, {"context_id": context_id, "version": 1, "extra": "x"}):
                    invalid = await client.call_tool("handooff_create", {"summary": "Invalid", "instructions": "Read", "context_refs": [ref]})
                    self.assertTrue(invalid.isError)
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                found = await client.call_tool("context_search", {"query": "BLUE-GREEN"})
                self.assertEqual(found.structuredContent["result"][0]["context_id"], context_id)
                found_page = await client.call_tool("context_search_page", {"query": "BLUE-GREEN", "limit": 1})
                self.assertEqual(found_page.structuredContent["items"][0]["context_id"], context_id)
                contexts = await client.call_tool("context_list_page", {"limit": 1})
                self.assertEqual(contexts.structuredContent["items"][0]["context_id"], context_id)
                artifacts = await client.call_tool("artifact_list", {})
                discovered_artifact = artifacts.structuredContent["items"][0]["artifact_id"]
                self.assertEqual(discovered_artifact, artifact_id)
                artifact = await client.call_tool("artifact_get", {"artifact_id": discovered_artifact})
                self.assertEqual(artifact.structuredContent["content_base64"], "aGVsbG8=")
                handoffs = await client.call_tool("handoff_list", {})
                discovered_handoff = handoffs.structuredContent["items"][0]["handoff_id"]
                self.assertEqual(discovered_handoff, handoff_id)
                handoff = await client.call_tool("handoff_get", {"handoff_id": discovered_handoff})
                self.assertEqual(handoff.structuredContent["context_refs"], [{"context_id": context_id, "version": 1}])
                audit = await client.call_tool("audit_list", {})
                self.assertEqual({item["operation"] for item in audit.structuredContent["items"]}, {"context.publish", "artifact.publish", "handoff.create"})
                self.assertNotIn("blue-green", str(audit.structuredContent).lower())
                self.store.set_membership("tenant", "project", "alice", None)
                for name, args in [("audit_list", {}), ("project_list", {}), ("context_search", {"query": "decision"}), ("context_list_page", {}), ("artifact_list", {}), ("handoff_list", {}), ("artifact_get", {"artifact_id": artifact_id}), ("handoff_get", {"handoff_id": handoff_id})]:
                    self.assertTrue((await client.call_tool(name, args)).isError)

    async def test_startup_rejects_missing_insecure_and_unauthorized_databases(self):
        missing = self.db.parent / "missing.sqlite"
        with self.assertRaises(ValueError):
            create_server(missing, "tenant", "alice", "project")
        self.assertFalse(missing.exists())
        self.db.chmod(0o644)
        with self.assertRaises(ValueError):
            create_server(self.db, "tenant", "alice", "project")
        self.db.chmod(0o600)
        with self.assertRaises(AccessDenied):
            create_server(self.db, "tenant", "nobody", "project")
        empty = self.db.parent / "empty.sqlite"
        empty.touch(mode=0o600)
        with self.assertRaises(ValueError):
            create_server(empty, "tenant", "alice", "project")
        self.assertEqual(empty.stat().st_size, 0)

    async def test_search_pagination_and_revocation_over_stdio(self):
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                ids = set()
                for title in ("one", "two"):
                    result = await client.call_tool("context_publish", {"summary": title, "content": "unique-query"})
                    ids.add(result.structuredContent["context_id"])
                first = await client.call_tool("context_search_page", {"query": "unique-query", "limit": 1})
                cursor = first.structuredContent["next_cursor"]
                self.assertIsNotNone(cursor)
                second = await client.call_tool("context_search_page", {"query": "unique-query", "limit": 1, "after": cursor})
                self.assertEqual({first.structuredContent["items"][0]["context_id"], second.structuredContent["items"][0]["context_id"]}, ids)
                self.store.set_membership("tenant", "project", "alice", None)
                denied = await client.call_tool("context_search_page", {"query": "unique-query", "limit": 1, "after": cursor})
                self.assertTrue(denied.isError)


if __name__ == "__main__":
    unittest.main()
