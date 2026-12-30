"""Durable offline synchronization with native promotion and a fake gateway."""
import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.knowledge_store import KnowledgeStore
from platform_core.meko_provider import MekoConfig, MekoProvider, MekoUnavailable
from platform_core.meko_sync import DeletedReceipt, ExportScope, IndexedReceipt, MekoSync

CONTENT = "Use synthetic project convention A."


class Gateway:
    def __init__(self):
        self.uploads = []
        self.deletes = []
        self.receipts = {}
        self.deleted = {}
        self.fail_upload = False
        self.fail_delete = False
        self.on_upload = None
        self.document = "document-1"

    async def upload(self, scope, operation, payload):
        self.uploads.append((operation, payload))
        receipt = IndexedReceipt(operation, scope.datapack, self.document,
                                 "sha256:" + hashlib.sha256(payload).hexdigest(), True)
        self.receipts[operation] = receipt
        if self.on_upload:
            self.on_upload()
        if self.fail_upload:
            raise TimeoutError("private provider data")
        return receipt

    async def reconcile(self, scope, operation):
        return self.receipts.get(operation)

    async def delete(self, scope, operation, document):
        self.deletes.append(document)
        receipt = DeletedReceipt(operation, scope.datapack, document, True)
        self.deleted[operation] = receipt
        if self.fail_delete:
            raise TimeoutError("private provider data")
        return receipt

    async def reconcile_delete(self, scope, operation, document):
        return self.deleted.get(operation)


class SyncTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "outbox.sqlite"
        store = ContextStore(Path(directory.name) / "native.sqlite")
        store.provision_project("tenant", "project")
        policy, self.kb = AccessPolicy(store), KnowledgeStore(store)
        self.a, self.b, self.h = (Principal("tenant", u) for u in ("a", "b", "human"))
        for principal, kind in ((self.a, "service"), (self.b, "service"), (self.h, "human")):
            store.set_membership("tenant", "project", principal.user_id, "writer")
            policy.set_subject("tenant", principal.user_id, clearance="restricted", subject_type=kind)
        app = ApplicationRegistry(store).register(self.h, "project", "Source", "other", "stdio")
        self.private = self.kb.provision("tenant", "project", classification="public",
                                         application_id=app["application_id"], service_principal="a")
        self.shared = self.kb.provision("tenant", "project", classification="public")
        for principal, role in ((self.a, "writer"), (self.b, "viewer"), (self.h, "writer")):
            self.kb.set_grant("tenant", "project", self.shared, principal.user_id, role, expected_revision=0)
        self.kb.set_approver("tenant", "project", self.shared, "human", True, expected_revision=0)
        self.promotion = self.promote("first", CONTENT)
        self.scope = ExportScope("tenant", "project", self.shared, "pack",
                                 "http://127.0.0.1:7777/mcp", "a", True, True, True)
        self.gateway = Gateway()
        self.export_allowed = self.delete_allowed = self.recovery_allowed = True

    def promote(self, key, content):
        item = self.kb.publish(self.a, "project", self.private, "Convention", content, key)
        p = self.kb.request_promotion(self.a, "project", self.private, item["knowledge_id"], 1,
                                      self.shared, key + "-request")
        return self.kb.decide_promotion(self.h, "project", self.shared, p["promotion_id"], True,
                                        expected_revision=p["revision"], binding_hash=p["binding_hash"])

    def sync(self, scope=None):
        return MekoSync(self.path, scope or self.scope, self.kb,
                        approve_export=lambda s, r: self.export_allowed and r["review_id"] == "yes",
                        approve_delete=lambda s, r: self.delete_allowed and r["delete_review_id"] == "delete",
                        approve_recovery=lambda s, r: self.recovery_allowed and r["recovery_review_id"] == "recover",
                        gateway=self.gateway)

    def stage(self, sync, promotion=None):
        return sync.stage((promotion or self.promotion)["promotion_id"],
                          reviewer="human", review_id="yes")

    def revoke(self):
        self.kb.revoke_promotion(self.a, "project", self.shared, self.promotion["promotion_id"],
                                  expected_revision=self.promotion["revision"])

    async def test_durable_dedupe_and_no_content_in_journal(self):
        s = self.sync()
        row = self.stage(s)
        self.assertEqual(self.stage(self.sync()), row)
        active = await self.sync().export(row["operation"])
        self.assertEqual(active["state"], "active")
        with self.assertRaises(MekoUnavailable):
            await self.sync().export(row["operation"])
        self.assertEqual(len(self.gateway.uploads), 1)
        envelope = json.loads(self.gateway.uploads[0][1])
        self.assertEqual(envelope["content"], CONTENT)
        self.assertEqual(set(envelope), {"operation", "title", "content"})
        self.assertNotIn(CONTENT.encode(), self.path.read_bytes())
        self.assertEqual(self.sync().active_documents()[0].document_id, "document-1")
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT state FROM meko_events ORDER BY seq").fetchall(),
                             [("queued",), ("exporting",), ("active",)])

    async def test_disabled_and_review_gates(self):
        s = self.sync(replace(self.scope, dispatch_enabled=False))
        row = self.stage(s)
        with self.assertRaises(MekoUnavailable):
            await s.export(row["operation"])
        with self.assertRaises(MekoUnavailable):
            self.stage(self.sync(replace(self.scope, enabled=False, dispatch_enabled=False)))
        with self.assertRaises(AccessDenied):
            s.stage(self.promotion["promotion_id"], reviewer="a", review_id="yes")
        self.export_allowed = False
        with self.assertRaises(AccessDenied):
            self.stage(s)
        self.assertFalse(self.gateway.uploads)

    async def test_revocation_before_export_no_egress(self):
        s = self.sync()
        row = self.stage(s)
        self.revoke()
        self.assertEqual((await s.export(row["operation"]))["state"], "quarantined")
        self.assertFalse(self.gateway.uploads)

    async def test_revocation_during_upload_quarantines_verified_id(self):
        s = self.sync()
        row = self.stage(s)
        self.gateway.on_upload = self.revoke
        result = await s.export(row["operation"])
        self.assertEqual(result["state"], "quarantined")
        self.assertEqual(result["document_id"], "document-1")
        self.assertEqual(s.active_documents(), ())

    async def test_uncertain_upload_reconcile_no_retry(self):
        s = self.sync()
        row = self.stage(s)
        self.gateway.fail_upload = True
        with self.assertRaisesRegex(MekoUnavailable, "requires reconciliation"):
            await s.export(row["operation"])
        self.assertEqual(self.sync().status(row["operation"])["state"], "uncertain")
        with self.assertRaises(MekoUnavailable):
            await self.sync().export(row["operation"])
        self.assertEqual((await self.sync().reconcile_export(row["operation"]))["state"], "active")
        self.assertEqual(len(self.gateway.uploads), 1)

    async def test_interrupted_worker_requires_recovery_review(self):
        s = self.sync()
        row = self.stage(s)
        self.gateway.on_upload = lambda: (_ for _ in ()).throw(asyncio.CancelledError())
        with self.assertRaises(asyncio.CancelledError):
            await s.export(row["operation"])
        with self.assertRaises(MekoUnavailable):
            await self.sync().reconcile_export(row["operation"])
        self.recovery_allowed = False
        with self.assertRaises(AccessDenied):
            self.sync().recover_interrupted(row["operation"], reviewer="human", review_id="recover")
        self.recovery_allowed = True
        self.sync().recover_interrupted(row["operation"], reviewer="human", review_id="recover")
        self.assertEqual((await self.sync().reconcile_export(row["operation"]))["state"], "active")
        self.assertEqual(len(self.gateway.uploads), 1)

    async def test_invalid_receipt_and_collision(self):
        s = self.sync()
        row = self.stage(s)
        self.gateway.fail_upload = True
        with self.assertRaises(MekoUnavailable):
            await s.export(row["operation"])
        receipt = self.gateway.receipts[row["operation"]]
        self.gateway.receipts[row["operation"]] = replace(receipt, payload_hash="bad")
        with self.assertRaises(MekoUnavailable):
            await s.reconcile_export(row["operation"])
        self.gateway.receipts[row["operation"]] = receipt
        await s.reconcile_export(row["operation"])
        second = self.stage(s, self.promote("second", "Different public convention."))
        self.gateway.fail_upload = False
        self.assertEqual((await s.export(second["operation"]))["state"], "collision")
        self.assertEqual(s.status(row["operation"])["state"], "collision")
        self.assertEqual(s.active_documents(), ())
        with self.assertRaises(MekoUnavailable):
            await s.delete(row["operation"], reviewer="human", review_id="delete")

    async def test_revocation_guard_and_reviewed_deletion(self):
        s = self.sync()
        row = self.stage(s)
        await s.export(row["operation"])
        config = MekoConfig(True, True, self.scope.endpoint, "tenant", "project", self.shared,
                            "pack", ("b",), "synthetic", s.active_documents())
        self.assertTrue(s.mapping_guard(config, self.b))
        self.revoke()
        self.assertFalse(s.mapping_guard(config, self.b))
        provider = MekoProvider(config, self.kb, token="fixture", mapping_guard=s.mapping_guard)
        with self.assertRaises(AccessDenied):
            await provider.search(self.b, "project")
        self.delete_allowed = False
        with self.assertRaises(AccessDenied):
            await s.delete(row["operation"], reviewer="human", review_id="delete")
        self.assertFalse(self.gateway.deletes)
        self.delete_allowed = True
        self.assertEqual((await s.delete(row["operation"], reviewer="human",
                                         review_id="delete"))["state"], "deleted")
        self.assertEqual(s.active_documents(), ())

    async def test_reader_rechecks_withdrawn_export_approval_after_lookup(self):
        s = self.sync()
        row = self.stage(s)
        await s.export(row["operation"])
        config = MekoConfig(True, True, self.scope.endpoint, "tenant", "project", self.shared,
                            "pack", ("b",), "synthetic", s.active_documents())
        provider = MekoProvider(config, self.kb, token="fixture", mapping_guard=s.mapping_guard)

        async def lookup():
            self.export_allowed = False
            return ["document-1"]

        provider._lookup = lookup
        with self.assertRaises(AccessDenied):
            await provider.search(self.b, "project")
        self.assertEqual(s.status(row["operation"])["state"], "quarantined")

    async def test_uncertain_deletion_reconciles_without_retry(self):
        s = self.sync()
        row = self.stage(s)
        await s.export(row["operation"])
        s.quarantine(row["operation"])
        self.gateway.fail_delete = True
        with self.assertRaises(MekoUnavailable):
            await s.delete(row["operation"], reviewer="human", review_id="delete")
        self.assertEqual(s.status(row["operation"])["state"], "uncertain")
        with self.assertRaises(MekoUnavailable):
            await s.reconcile_export(row["operation"])
        self.assertEqual((await self.sync().reconcile_delete(row["operation"]))["state"], "deleted")
        self.assertEqual(self.gateway.deletes, ["document-1"])

    async def test_concurrent_claim_only_one_upload(self):
        s = self.sync()
        row = self.stage(s)
        gate = asyncio.Event()
        original = self.gateway.upload

        async def waiting(*args):
            await gate.wait()
            return await original(*args)

        self.gateway.upload = waiting
        task = asyncio.create_task(s.export(row["operation"]))
        await asyncio.sleep(0)
        with self.assertRaises(MekoUnavailable):
            await self.sync().export(row["operation"])
        gate.set()
        self.assertEqual((await task)["state"], "active")
        self.assertEqual(len(self.gateway.uploads), 1)

    def test_scope_and_conflicting_review(self):
        s = self.sync()
        self.stage(s)
        with self.assertRaises(AccessDenied):
            self.sync(replace(self.scope, datapack="other"))
        with self.assertRaises(AccessDenied):
            s.stage(self.promotion["promotion_id"], reviewer="other", review_id="yes")
        with self.assertRaises(ValueError):
            replace(self.scope, endpoint="http://example.invalid:7777/mcp")


if __name__ == "__main__":
    unittest.main()
