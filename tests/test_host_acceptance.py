"""SDK subprocess validation of the harness, not real AI host acceptance."""
from contextlib import AsyncExitStack
import base64
import json
from pathlib import Path
import tempfile
import unittest
import subprocess
import sys

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from platform_core.context_store import ContextStore
from platform_core.host_acceptance import prepare, review, TENANT, PROJECT


class HostAcceptanceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = prepare(Path(temp.name) / "run")
        self.plan = json.loads((self.root / "operator-plan.json").read_text())

    def test_fresh_workspace_is_private_and_not_reusable(self):
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        for path in self.root.glob("*.json"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "acceptance.sqlite").stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            prepare(self.root)
        public_parent = self.root.parent / "public"
        public_parent.mkdir(mode=0o755)
        public_parent.chmod(0o755)
        with self.assertRaises(ValueError):
            prepare(public_parent / "run")
        self.assertFalse((public_parent / "run").exists())
        self.assertFalse(review(self.root)["database_evidence_passed"])

    async def test_four_sdk_clients_exchange_and_revoke(self):
        store = ContextStore(self.root / "acceptance.sqlite")
        def admin(command, *extra):
            return subprocess.run([sys.executable, "-m", "platform_core.identity_cli", command,
                "--db", str(self.root / "acceptance.sqlite"), "--tenant", TENANT,
                "--project", PROJECT, "--user", "c", *extra],
                check=True, capture_output=True, timeout=10)
        tag = "acceptance-" + self.plan["run_id"]
        async with AsyncExitStack() as stack:
            clients = {}
            for user in "abcd":
                config = json.loads((self.root / ("host-" + user + ".json")).read_text())
                read, write = await stack.enter_async_context(stdio_client(
                    StdioServerParameters(**config["mcpServers"]["acceptance"])))
                session = await stack.enter_async_context(ClientSession(read, write))
                await session.initialize()
                clients[user] = session
                result = await session.call_tool("application_check_in", {"application_id": config["application_id"]})
                self.assertFalse(result.isError, result)

            async def call(user, tool, args):
                result = await clients[user].call_tool(tool, args)
                self.assertFalse(result.isError, result)
                return result.structuredContent

            first = await call("a", "context_publish", {"summary": tag, "content": self.plan["original"]})
            found = await call("b", "context_search", {"query": tag})
            self.assertEqual(len(found["result"]), 1)
            reference = {"context_id": found["result"][0]["context_id"], "version": found["result"][0]["version"]}
            original = await call("b", "context_get", reference)
            await call("b", "handoff_create", {"summary": tag, "instructions": "Synthetic test only.",
                                               "context_refs": [reference]})
            await call("b", "artifact_publish", {"title": tag,
                "content_base64": base64.b64encode(original["content"].encode()).decode()})
            await call("a", "context_publish", {"summary": tag, "content": self.plan["revised"],
                                               "context_id": first["context_id"], "expected_version": 1})
            handoffs = await call("c", "handoff_list", {})
            handoff = await call("c", "handoff_get", {"handoff_id": handoffs["items"][0]["handoff_id"]})
            pinned = await call("c", "context_get", handoff["context_refs"][0])
            latest = await call("c", "context_get", {"context_id": pinned["context_id"]})
            artifacts = await call("c", "artifact_list", {})
            artifact = await call("c", "artifact_get", {"artifact_id": artifacts["items"][0]["artifact_id"]})
            self.assertEqual(base64.b64decode(artifact["content_base64"]).decode(), pinned["content"])
            receipt = "\n".join(item["content_hash"] for item in (pinned, latest, artifact))
            await call("c", "context_publish", {"summary": tag + "-receipt", "content": receipt})
            self.assertFalse(review(self.root)["database_evidence_passed"])  # final grant still present
            self.assertEqual((await call("d", "context_search", {"query": tag}))["result"], [])
            self.assertTrue((await clients["d"].call_tool("context_get", reference)).isError)
            admin("set-role", "--from-role", "writer", "--role", "viewer")
            self.assertTrue((await clients["c"].call_tool("context_publish", {"summary": "Denied", "content": "No write"})).isError)
            await call("c", "context_get", reference)
            admin("revoke-membership")
            self.assertTrue((await clients["c"].call_tool("context_get", reference)).isError)
        before = (self.root / "acceptance.sqlite").read_bytes()
        result = review(self.root)
        self.assertTrue(result["database_evidence_passed"], result)
        self.assertEqual(result["independent_host_acceptance"], "unverified")
        self.assertEqual((self.root / "acceptance.sqlite").read_bytes(), before)
        with store._connect() as db:
            db.execute("UPDATE artifacts SET content=? WHERE tenant_id=?", (b"tampered", TENANT))
        self.assertFalse(review(self.root)["database_evidence_passed"])
