"""Offline MCP metadata contract tests; no real provider calls."""
from dataclasses import replace
import unittest

import httpx
from mcp.types import ListToolsResult, Tool

from platform_core.context_store import Principal
from platform_core.meko_contract import MekoContractPin, inspect_contract, probe_contract
from platform_core.meko_provider import MekoProvider, MekoUnavailable
import test_meko_provider as read
import test_meko_write_gateway as write

READ_SCHEMA = {"type": "object", "properties": {
    name: {"type": "string"} for name in ("datapack_id", "conversation_id", "query", "limit")
}, "required": ["datapack_id", "conversation_id", "query"]}
READ_SCHEMA["properties"]["limit"] = {"type": "integer"}


def listed(schema=READ_SCHEMA, **kwargs):
    return ListToolsResult(tools=[Tool(name="knowledgebase_search", inputSchema=schema)], **kwargs)


def pin(report, mode="read"):
    return MekoContractPin(read.CONFIG.endpoint, "pack", "conversation", mode,
                          tuple((e["name"], e["digest"]) for e in report["tools"]))


class ContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_probe_only_handshake_and_metadata(self):
        server = read.Server(schema=READ_SCHEMA)
        report = await probe_contract(read.CONFIG.endpoint, token="test-token", mode="read",
            approved=True, transport=httpx.MockTransport(server.handle))
        self.assertTrue(report["compatible"])
        self.assertFalse(report["semantic_receipts_verified"])
        self.assertFalse(report["live_acceptance_verified"])
        self.assertNotIn("test-token", str(report))
        self.assertEqual({r["method"] for r in server.requests},
                         {"initialize", "notifications/initialized", "tools/list"})
        with self.assertRaises(ValueError):
            await probe_contract(read.CONFIG.endpoint, token="test-token", mode="read")
        with self.assertRaises(ValueError):
            await probe_contract("https://mcp.mekodata.ai/mcp", token="test-token", mode="read", approved=True)

    async def test_scoped_conversation_and_pin_on_real_sdk_wire(self):
        server = read.Server(schema=READ_SCHEMA)
        contract = pin(inspect_contract(listed(), "read"))
        config = replace(read.CONFIG, conversation_id="conversation", contract_pin=contract)
        provider = MekoProvider(config, read.Store(), token="test-token",
                                transport=httpx.MockTransport(server.handle))
        self.assertEqual((await provider.search(Principal("tenant", "agent-a"), "project"))["status"], "ok")
        calls = [r["params"]["arguments"] for r in server.requests if r["method"] == "tools/call"]
        self.assertEqual(calls[0]["conversation_id"], "conversation")
        with self.assertRaises(ValueError):
            replace(config, conversation_id="other")
        with self.assertRaises(ValueError):
            replace(config, datapack="other")
        changed = {**READ_SCHEMA, "description": "schema changed"}
        server = read.Server(schema=changed)
        provider = MekoProvider(config, read.Store(), token="test-token",
                                transport=httpx.MockTransport(server.handle))
        with self.assertRaises(MekoUnavailable):
            await provider.search(Principal("tenant", "agent-a"), "project")
        self.assertFalse(any(r["method"] == "tools/call" for r in server.requests))

    async def test_missing_conversation_still_denies(self):
        server = read.Server(schema=READ_SCHEMA)
        provider = MekoProvider(read.CONFIG, read.Store(), token="test-token",
                                transport=httpx.MockTransport(server.handle))
        with self.assertRaises(MekoUnavailable):
            await provider.search(Principal("tenant", "agent-a"), "project")
        self.assertFalse(any(r["method"] == "tools/call" for r in server.requests))

    def test_missing_extra_required_duplicate_and_paginated_list(self):
        schema = {**READ_SCHEMA, "required": READ_SCHEMA["required"] + ["agent_id"]}
        self.assertFalse(inspect_contract(listed(schema), "read")["compatible"])
        self.assertFalse(inspect_contract(ListToolsResult(tools=[]), "read")["compatible"])
        with self.assertRaises(ValueError):
            inspect_contract(listed(nextCursor="next"), "read")
        tool = listed().tools[0]
        with self.assertRaises(ValueError):
            inspect_contract(ListToolsResult(tools=[tool, tool]), "read")

    async def test_write_pin_blocks_changed_contract_before_tool_call(self):
        tools = [Tool(name=name, inputSchema={"type": "object", "properties": {
            key: {} for key in (*fields, "datapack_id", "conversation_id")
        }}) for name, fields in (
            (write._UPLOAD, ("filename", "size", "content_hash", "content_head_base64")),
            (write._STATUS, ("document_key",)), (write._DELETE, ("document_id",)),
        )]
        report = inspect_contract(ListToolsResult(tools=tools), "write")
        self.assertTrue(report["compatible"])
        contract = pin(report, "write")
        fixture = write.WriteTests("test_upload_index_delete_and_restart")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        sync = fixture.sync(contract_pin=contract)
        op = fixture.stage(sync)
        self.assertEqual((await sync.export(op))["state"], "active")
        self.assertEqual(len(fixture.wire.posts), 1)
        fixture2 = write.WriteTests("test_upload_index_delete_and_restart")
        self.addCleanup(fixture2.doCleanups)
        fixture2.setUp()
        changed = list(contract.digests)
        changed[0] = (changed[0][0], "sha256:" + "0"*64)
        sync2 = fixture2.sync(contract_pin=replace(contract, digests=tuple(changed)))
        op2 = fixture2.stage(sync2)
        with self.assertRaises(MekoUnavailable):
            await sync2.export(op2)
        self.assertFalse(fixture2.wire.calls)
        self.assertFalse(fixture2.wire.posts)
        self.assertEqual(sync2.active_documents(), ())
