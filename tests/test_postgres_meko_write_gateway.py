"""Native journal/dispatch plus actual MCP SDK over offline HTTP fixtures."""
import asyncio
from dataclasses import replace
import json
import unittest

import httpx
from mcp.types import ListToolsResult, Tool

from platform_core.context_store import AccessDenied, Conflict
from platform_core.meko_contract import MekoContractPin, inspect_contract
from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_sync import _hash, _json
from platform_core.meko_write_gateway import _DELETE, _STATUS, _UPLOAD
from platform_core.postgres_meko_write_gateway import PostgresMekoWriteGateway
import test_meko_write_gateway as wire
import test_postgres_meko_dispatch as native


def fixture_pin(scope):
    tools = [Tool(name=name, inputSchema={"type": "object", "properties": {
        key: {} for key in (*fields, "datapack_id", "conversation_id")
    }}) for name, fields in (
        (_UPLOAD, ("filename", "size", "content_hash", "content_head_base64")),
        (_STATUS, ("document_key",)), (_DELETE, ("document_id",)),
    )]
    report = inspect_contract(ListToolsResult(tools=tools), "write")
    return MekoContractPin(scope.endpoint, scope.datapack, "conversation",
        "write", tuple((e["name"], e["digest"]) for e in report["tools"]))


class NativeGatewayTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fixture = native.DispatchTests("test_export_reservation_is_durable_and_redacted")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.f = self.fixture.f
        self.gate = self.fixture.gate
        self.wire = wire.Wire()
        self.pin = fixture_pin(self.f.scope)

    def gateway(self, **kwargs):
        options = dict(token="fixture-token", upload_prefix="/upload/", conversation_id="conversation",
                       contract_pin=self.pin, contract_approved=True, polls=1,
                       transport_factory=lambda: httpx.MockTransport(self.wire.handle))
        options.update(kwargs)
        return PostgresMekoWriteGateway(self.gate, **options)

    def state(self):
        return self.fixture.journal.status(self.f.a, self.f.op)["state"]

    async def test_export_exact_payload_and_positive_observation_requires_recovery(self):
        claim = self.fixture.export()
        receipt = await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(receipt, self.f.receipt())
        self.assertEqual(self.state(), "uncertain")
        self.assertEqual([name for name, _ in self.wire.calls], [_UPLOAD, _STATUS])
        post, = self.wire.posts
        self.assertNotIn("authorization", post.headers)
        self.assertEqual(_hash(post.content), receipt.payload_hash)
        self.assertEqual(json.loads(post.content)["operation"], self.f.op)
        with self.assertRaises(Conflict):
            self.fixture.journal.accept_indexed(self.f.a, self.f.op, claim, receipt)
        with self.assertRaises(Conflict):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(len(self.wire.posts), 1)

    async def test_bad_claim_and_duplicate_reservation_no_network(self):
        claim = self.fixture.export()
        with self.assertRaises(AccessDenied):
            await self.gateway().export(self.f.human, self.f.op, claim)
        with self.assertRaises(Conflict):
            await self.gateway().export(self.f.a, self.f.op, "0"*64)
        self.gate.reserve_export(self.f.a, self.f.op, claim)
        with self.assertRaises(Conflict):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(self.state(), "exporting")
        self.assertEqual(self.wire.calls, [])
        self.assertEqual(self.wire.posts, [])

    async def test_contract_drift_fences_before_tool_call(self):
        claim = self.fixture.export()
        wrong = replace(self.pin, digests=tuple((n, "sha256:"+"0"*64) for n, _ in self.pin.digests))
        with self.assertRaises(MekoUnavailable):
            await self.gateway(contract_pin=wrong).export(self.f.a, self.f.op, claim)
        self.assertEqual(self.state(), "uncertain")
        self.assertFalse(self.wire.calls)
        self.assertFalse(self.wire.posts)

    async def test_revocation_after_prepare_denies_payload_post(self):
        claim = self.fixture.export()
        self.wire.on_prepare = lambda: self.f.reviews.revoke(
            self.f.human, self.f.row["review_id"], expected_revision=1)
        with self.assertRaises(MekoUnavailable):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual([name for name, _ in self.wire.calls], [_UPLOAD])
        self.assertFalse(self.wire.posts)
        self.assertEqual(self.state(), "uncertain")

    async def test_timeout_fences_and_never_retries(self):
        claim = self.fixture.export()
        self.wire.post_failure = True
        with self.assertRaisesRegex(MekoUnavailable, "^native Meko dispatch outcome unverified$"):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(self.state(), "uncertain")
        with self.assertRaises(Conflict):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(len(self.wire.posts), 1)

    async def test_status_mismatch_fences(self):
        claim = self.fixture.export()
        self.wire.pack = "other"
        with self.assertRaises(MekoUnavailable):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(self.state(), "uncertain")
        self.assertEqual(len(self.wire.posts), 1)

    async def test_delete_positive_observation_requires_independent_review(self):
        claim = self.fixture.delete()
        receipt = await self.gateway().delete(self.f.a, self.f.op, claim)
        self.assertEqual(receipt, self.f.deleted_receipt())
        self.assertEqual(self.state(), "delete_uncertain")
        self.assertEqual([name for name, _ in self.wire.calls], [_DELETE])
        with self.assertRaises(Conflict):
            await self.gateway().delete(self.f.a, self.f.op, claim)
        self.assertEqual(len(self.wire.calls), 1)

    async def test_delete_hold_rechecked_after_tool_listing(self):
        claim = self.fixture.delete()
        self.wire.on_list = lambda: self.f.f.db.execute(
            "UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        with self.assertRaises(MekoUnavailable):
            await self.gateway().delete(self.f.a, self.f.op, claim)
        self.assertFalse(self.wire.calls)
        self.assertEqual(self.state(), "delete_uncertain")

    async def test_failed_fence_write_preserves_claim_and_blocks_retry(self):
        claim = self.fixture.export()
        original = self.fixture.journal.mark_uncertain
        def fail(*args):
            raise RuntimeError("fixture secret")
        self.fixture.journal.mark_uncertain = fail
        try:
            with self.assertRaisesRegex(MekoUnavailable, "^native Meko dispatch fencing unverified$"):
                await self.gateway().export(self.f.a, self.f.op, claim)
            self.assertEqual(self.state(), "exporting")
            with self.assertRaises(Conflict):
                await self.gateway().export(self.f.a, self.f.op, claim)
            self.assertEqual(len(self.wire.posts), 1)
        finally:
            self.fixture.journal.mark_uncertain = original

    async def test_cancellation_fences_reserved_attempt(self):
        claim = self.fixture.export()
        gateway = self.gateway()
        async def cancel(*args):
            raise asyncio.CancelledError()
        gateway._upload = cancel
        with self.assertRaises(asyncio.CancelledError):
            await gateway.export(self.f.a, self.f.op, claim)
        self.assertEqual(self.state(), "uncertain")

    async def test_configuration_requires_explicit_scoped_pin(self):
        for kwargs in ({"contract_approved": False}, {"contract_pin": None},
                       {"conversation_id": "other"}):
            with self.assertRaises(ValueError):
                self.gateway(**kwargs)
        self.assertEqual(self.fixture.intents(), [])


    def progress(self, kind="export"):
        return self.gate.wire_progress(self.f.human, self.f.op, kind)["checkpoints"]

    async def test_export_checkpoints_match_wire_order_and_redact(self):
        claim = self.fixture.export()
        receipt = await self.gateway().export(self.f.a, self.f.op, claim)
        key_hash = _hash(_json(["meko-provider-key-v1", self.f.scope.binding, "key-1"]))
        self.assertEqual([name for name, _ in self.progress()],
                         ["prepare_started", "upload_identified", "post_started", "positive_observation"])
        self.assertEqual(self.progress()[1:3], (("upload_identified", key_hash), ("post_started", key_hash)))
        digest = _hash(_json(["meko-indexed-observation-v1", self.f.scope.binding,
            receipt.operation, key_hash, receipt.datapack, receipt.document_id, receipt.payload_hash, True]))
        self.assertEqual(self.progress()[3][1], digest)
        for secret in (claim, "key-1", "doc-1", "fixture-token", "fixture-secret", "pinned text"):
            self.assertNotIn(secret, repr(self.progress()))

    async def test_ambiguous_post_records_attempt_not_outcome(self):
        claim = self.fixture.export()
        self.wire.post_failure = True
        with self.assertRaises(MekoUnavailable):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual([name for name, _ in self.progress()],
                         ["prepare_started", "upload_identified", "post_started"])
        self.assertEqual(self.state(), "uncertain")

    async def test_checkpoint_failure_before_post_blocks_egress(self):
        claim = self.fixture.export()
        original = self.gate.record_wire_step
        def interrupted(principal, token, candidate, kind, phase, digest):
            if phase == "post_started":
                raise RuntimeError("fixture failure")
            return original(principal, token, candidate, kind, phase, digest)
        self.gate.record_wire_step = interrupted
        with self.assertRaises(MekoUnavailable):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertFalse(self.wire.posts)
        self.assertEqual([name for name, _ in self.progress()], ["prepare_started", "upload_identified"])

    async def test_delete_checkpoint_requires_positive_exact_ack(self):
        claim = self.fixture.delete()
        self.wire.delete_ack = False
        with self.assertRaises(MekoUnavailable):
            await self.gateway().delete(self.f.a, self.f.op, claim)
        self.assertEqual([name for name, _ in self.progress("delete")], ["delete_started"])
        self.assertEqual(self.state(), "delete_uncertain")

    async def test_missing_wire_schema_blocks_mutation(self):
        claim = self.fixture.export()
        self.f.f.db.execute("DROP TABLE uai_persistence.meko_wire_checkpoints")
        with self.assertRaises(MekoUnavailable):
            await self.gateway().export(self.f.a, self.f.op, claim)
        self.assertEqual(self.wire.calls, [])
        self.assertEqual(self.wire.posts, [])
        self.assertEqual(self.state(), "uncertain")
