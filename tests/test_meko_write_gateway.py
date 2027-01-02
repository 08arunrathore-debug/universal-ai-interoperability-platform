"""Actual MCP SDK over offline HTTP fixtures; not a live Meko compatibility claim."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import httpx

from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_sync import ExportScope, MekoSync
from platform_core.meko_write_gateway import MekoWriteGateway, _UPLOAD, _STATUS, _DELETE

SCOPE = ExportScope("tenant", "project", "shared", "pack", "http://127.0.0.1:7777/mcp",
                    "worker", True, True, True)
URL = "http://127.0.0.1:7777/upload/opaque?signature=fixture-secret"
CONTENT = "Synthetic convention; use explicit types."


class Store:
    def get(self, principal, project, namespace, knowledge):
        return dict(namespace_id=namespace, knowledge_id=knowledge, classification="public",
                    author="approved-promotion", version=1, title="Convention", content=CONTENT,
                    content_hash="sha256:" + hashlib.sha256(CONTENT.encode()).hexdigest(),
                    promotion_binding="sha256:" + "a" * 64)


class Wire:
    def __init__(self):
        self.calls, self.posts = [], []
        self.url, self.dedupe = URL, False
        self.status, self.pack, self.delete_ack = "completed", "pack", True
        self.datapack = "pack"
        self.on_prepare = lambda: None
        self.on_list = lambda: None
        self.post_failure = False
        self.post_status = 201
        self.document = "doc-1"
        self.digest = None

    def handle(self, request):
        if str(request.url) != SCOPE.endpoint:
            self.posts.append(request)
            if self.post_failure:
                raise httpx.ReadTimeout("signed URL secret")
            return httpx.Response(self.post_status, headers={"Location": "http://example.invalid/"})
        assert request.headers["authorization"] == "Bearer fixture-token"
        data = json.loads(request.content)
        method = data["method"]
        if method == "notifications/initialized":
            return httpx.Response(202)
        if method == "initialize":
            result = {"protocolVersion": data["params"]["protocolVersion"],
                      "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}
        elif method == "tools/list":
            self.on_list()
            result = {"tools": [
                {"name": name, "inputSchema": {"type": "object", "properties": {
                    key: {} for key in (*fields, "datapack_id", "conversation_id")
                }}} for name, fields in (
                    (_UPLOAD, ("filename", "size", "content_hash", "content_head_base64")),
                    (_STATUS, ("document_key",)), (_DELETE, ("document_id",)),
                )
            ]}
        elif method == "tools/call":
            name, args = data["params"]["name"], data["params"]["arguments"]
            self.calls.append((name, args))
            assert args["datapack_id"] == self.datapack and args["conversation_id"] == "conversation"
            if name == _UPLOAD:
                self.digest = args["content_hash"]
                self.on_prepare()
                result = dict(document_key="key-1", datapack_id=self.datapack, upload_url=self.url,
                              already_uploaded=self.dedupe)
            elif name == _STATUS:
                result = dict(document_key="key-1", datapack_id=self.pack, content_hash=self.digest,
                              status=self.status, document_id=self.document)
            elif name == _DELETE:
                result = dict(datapack_id=self.datapack, document_id=self.document, deleted=self.delete_ack)
            else:
                raise AssertionError(name)
            result = {"content": [{"type": "text", "text": json.dumps(result)}]}
        else:
            raise AssertionError(method)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": data["id"], "result": result})


class WriteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "sync.sqlite"
        self.wire = Wire()
        self.allowed = self.delete_allowed = True

    def sync(self, **kwargs):
        options = dict(token="fixture-token", upload_prefix="/upload/", conversation_id="conversation",
                       contract_approved=True, polls=1,
                       transport_factory=lambda: httpx.MockTransport(self.wire.handle))
        options.update(kwargs)
        return MekoSync(self.path, SCOPE, Store(), approve_export=lambda s, r: self.allowed,
                        approve_delete=lambda s, r: self.delete_allowed,
                        gateway_factory=lambda sync: MekoWriteGateway(sync, **options))

    def stage(self, sync):
        return sync.stage("promotion", reviewer="human", review_id="review")["operation"]

    async def test_upload_index_delete_and_restart(self):
        sync = self.sync()
        operation = self.stage(sync)
        self.assertEqual((await sync.export(operation))["state"], "active")
        post, = self.wire.posts
        self.assertNotIn("authorization", post.headers)
        self.assertEqual(hashlib.sha256(post.content).hexdigest(), self.wire.digest)
        self.assertEqual(json.loads(post.content)["content"], CONTENT)
        self.assertEqual([name for name, _ in self.wire.calls], [_UPLOAD, _STATUS])
        sync = self.sync()
        self.assertEqual(sync.active_documents()[0].document_id, "doc-1")
        sync.quarantine(operation)
        self.assertEqual((await sync.delete(operation, reviewer="human", review_id="delete"))["state"], "deleted")
        for secret in (CONTENT, "fixture-token", "fixture-secret"):
            self.assertNotIn(secret.encode(), self.path.read_bytes())

    async def test_post_timeout_reconciles_read_only_after_restart(self):
        sync = self.sync()
        operation = self.stage(sync)
        self.wire.post_failure = True
        with self.assertRaises(MekoUnavailable):
            await sync.export(operation)
        self.assertEqual(sync.status(operation)["state"], "uncertain")
        self.assertEqual((await self.sync().reconcile_export(operation))["state"], "active")
        self.assertEqual([name for name, _ in self.wire.calls], [_UPLOAD, _STATUS])
        self.assertEqual(len(self.wire.posts), 1)

    async def test_status_pack_mismatch_and_no_mapping(self):
        sync = self.sync()
        operation = self.stage(sync)
        self.wire.pack = "other"
        with self.assertRaises(MekoUnavailable):
            await sync.export(operation)
        self.assertEqual(sync.active_documents(), ())
        self.wire.pack = "pack"
        self.assertEqual((await sync.reconcile_export(operation))["state"], "active")

    async def test_bad_destinations_and_dedupe_no_post(self):
        for url in ("http://169.254.169.254/upload/x", "http://127.0.0.1:7777/upload/../mcp",
                    "http://127.0.0.1:7777/upload/%2e%2e/mcp",
                    "http://127.0.0.1:7777/other/key", URL):
            with self.subTest(url=url), tempfile.TemporaryDirectory() as directory:
                self.path = Path(directory) / "sync.sqlite"
                self.wire = Wire()
                self.wire.url, self.wire.dedupe = url, url == URL
                sync = self.sync()
                operation = self.stage(sync)
                with self.assertRaises(MekoUnavailable):
                    await sync.export(operation)
                self.assertFalse(self.wire.posts)
                self.assertEqual(sync.active_documents(), ())

    async def test_review_revoked_before_prefix_and_post(self):
        for phase in ("on_list", "on_prepare"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                self.path = Path(directory) / "sync.sqlite"
                self.wire = Wire()
                self.allowed = True
                setattr(self.wire, phase, lambda: setattr(self, "allowed", False))
                sync = self.sync()
                operation = self.stage(sync)
                with self.assertRaises(MekoUnavailable):
                    await sync.export(operation)
                self.assertFalse(self.wire.posts)
                if phase == "on_list":
                    self.assertFalse(self.wire.calls)
                with self.assertRaises(MekoUnavailable):
                    await sync.reconcile_export(operation)

    async def test_delete_ack_missing_never_retries(self):
        sync = self.sync()
        operation = self.stage(sync)
        await sync.export(operation)
        sync.quarantine(operation)
        self.wire.delete_ack = False
        with self.assertRaises(MekoUnavailable):
            await sync.delete(operation, reviewer="human", review_id="delete")
        with self.assertRaises(MekoUnavailable):
            await self.sync().reconcile_delete(operation)
        self.assertEqual([name for name, _ in self.wire.calls].count(_DELETE), 1)

    async def test_delete_hold_rechecked_after_tool_list(self):
        sync = self.sync()
        operation = self.stage(sync)
        await sync.export(operation)
        sync.quarantine(operation)
        self.wire.on_list = lambda: setattr(self, "delete_allowed", False)
        with self.assertRaises(MekoUnavailable):
            await sync.delete(operation, reviewer="human", review_id="delete")
        self.assertNotIn(_DELETE, [name for name, _ in self.wire.calls])

    async def test_configuration_bound_to_journal(self):
        with self.assertRaises(ValueError):
            self.sync(contract_approved=False)
        self.sync()
        with self.assertRaises(ValueError):
            self.sync(conversation_id="other")

    async def test_redirect_and_digest_mismatch_remain_uncertain(self):
        sync = self.sync()
        operation = self.stage(sync)
        self.wire.post_status = 302
        with self.assertRaises(MekoUnavailable):
            await sync.export(operation)
        self.assertEqual(len(self.wire.posts), 1)
        self.wire.digest = "f" * 64
        with self.assertRaises(MekoUnavailable):
            await self.sync().reconcile_export(operation)
        self.assertEqual(sync.active_documents(), ())
        self.assertEqual(len(self.wire.posts), 1)

    async def test_reconciliation_cannot_replace_previously_verified_id(self):
        sync = self.sync()
        operation = self.stage(sync)
        original = sync._accept_indexed
        def interrupted(*args):
            raise RuntimeError("simulated failure after wire receipt")
        sync._accept_indexed = interrupted
        with self.assertRaises(MekoUnavailable):
            await sync.export(operation)
        sync._accept_indexed = original
        self.wire.document = "different"
        with self.assertRaises(MekoUnavailable):
            await self.sync().reconcile_export(operation)
        self.assertEqual(sync.active_documents(), ())
        self.wire.document = "doc-1"
        self.assertEqual((await self.sync().reconcile_export(operation))["state"], "active")

    async def test_delete_receipt_survives_restart_after_local_transition_failure(self):
        sync = self.sync()
        operation = self.stage(sync)
        await sync.export(operation)
        sync.quarantine(operation)
        original = sync._transition
        def interrupted(operation, expected, state, reason, **kwargs):
            if state == "deleted":
                raise RuntimeError("simulated failure after delete acknowledgement")
            return original(operation, expected, state, reason, **kwargs)
        sync._transition = interrupted
        with self.assertRaises(MekoUnavailable):
            await sync.delete(operation, reviewer="human", review_id="delete")
        self.assertEqual((await self.sync().reconcile_delete(operation))["state"], "deleted")
        self.assertEqual([name for name, _ in self.wire.calls].count(_DELETE), 1)
