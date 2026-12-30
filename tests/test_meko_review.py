"""Native SQLite approval integration; all provider work is a fake gateway."""
from dataclasses import replace
import unittest

import httpx

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_review import NativeMekoReview
from platform_core.meko_sync import MekoSync
from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_write_gateway import MekoWriteGateway, _DELETE
import test_meko_sync as fixtures
import test_meko_write_gateway as wire_fixtures


class NativeReviewTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.SyncTests.setUp
    promote = fixtures.SyncTests.promote
    revoke_promotion = fixtures.SyncTests.revoke

    def compose(self):
        review = NativeMekoReview(self.kb, self.scope)
        sync = MekoSync(self.path, self.scope, self.kb,
                        approve_export=review.authorize_export,
                        approve_delete=review.authorize_delete,
                        gateway=self.gateway)
        return review, sync

    def approve(self, review, sync):
        ident = self.promotion["promotion_id"]
        preview = review.preview_export(self.h, ident)
        review_id = review.review_export(self.h, ident,
                                         expected_payload_hash=preview["payload_hash"], consent=True)
        row = sync.stage(ident, reviewer=self.h.user_id, review_id=review_id)
        return review_id, row

    def retention(self, hold=0):
        with self.kb.store._connect() as db:
            db.execute("""INSERT INTO project_retention VALUES ('tenant','project',30,?,NULL,1)
                ON CONFLICT(tenant_id,project_id) DO UPDATE SET hold=excluded.hold,revision=revision+1""", (hold,))

    async def test_native_review_persists_and_audits_without_payload(self):
        review, sync = self.compose()
        review_id, row = self.approve(review, sync)
        review, sync = self.compose()
        self.assertEqual((await sync.export(row["operation"]))["state"], "active")
        self.assertEqual(len(sync.active_documents()), 1)
        review.revoke(self.h, review_id, expected_revision=1)
        self.assertEqual(sync.active_documents(), ())
        with self.kb.store._connect() as db:
            events = db.execute("""SELECT operation,resource_id,resource_version FROM knowledge_audit
                WHERE operation LIKE 'meko.review.%' ORDER BY created_at""").fetchall()
        self.assertEqual([tuple(e) for e in events],
                         [("meko.review.export", review_id, 1), ("meko.review.revoked", review_id, 2)])
        self.assertNotIn(fixtures.CONTENT, repr(events))

    async def test_forged_scope_human_or_payload_denied(self):
        review, sync = self.compose()
        ident = self.promotion["promotion_id"]
        preview = review.preview_export(self.h, ident)
        with self.assertRaises(AccessDenied):
            review.review_export(self.a, ident, expected_payload_hash=preview["payload_hash"], consent=True)
        with self.assertRaises(AccessDenied):
            review.review_export(Principal("other", "human"), ident,
                                 expected_payload_hash=preview["payload_hash"], consent=True)
        with self.assertRaises(AccessDenied):
            review.review_export(self.h, ident, expected_payload_hash=preview["payload_hash"], consent=False)
        with self.assertRaises(Conflict):
            review.review_export(self.h, ident, expected_payload_hash="bad", consent=True)
        with self.assertRaises(AccessDenied):
            sync.stage(ident, reviewer="human", review_id="forged")
        review_id, row = self.approve(review, sync)
        self.assertFalse(review.authorize_export(replace(self.scope, datapack="different"), row))
        self.assertFalse(review.authorize_export(self.scope, dict(row, payload_hash="bad")))
        self.assertFalse(review.authorize_export(self.scope, dict(row, reviewer="a")))
        self.assertFalse(self.gateway.uploads)

    async def test_revoked_grant_even_after_regrant_denies_existing_review(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
        self.kb.set_approver("tenant", "project", self.shared, "human", True, expected_revision=2)
        self.assertEqual((await sync.export(row["operation"]))["state"], "quarantined")
        self.assertFalse(self.gateway.uploads)

    async def test_native_revocation_blocks_export_and_mapping(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        await sync.export(row["operation"])
        self.revoke_promotion()
        self.assertEqual(sync.active_documents(), ())
        self.assertEqual(sync.status(row["operation"])["state"], "quarantined")

    async def test_deletion_requires_exact_current_review_and_hold(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        op = row["operation"]
        await sync.export(op)
        self.revoke_promotion()
        sync.active_documents()
        row = sync.status(op)
        args = dict(expected_revision=row["revision"], expected_document_id=row["document_id"], consent=True)
        with self.assertRaises(AccessDenied):
            review.review_delete(self.h, sync, op, **args)
        self.retention()
        with self.assertRaises(Conflict):
            review.review_delete(self.h, sync, op, **dict(args, expected_document_id="other"))
        delete_id = review.review_delete(self.h, sync, op, **args)
        self.retention(1)
        with self.assertRaises(AccessDenied):
            await sync.delete(op, reviewer="human", review_id=delete_id)
        self.retention(0)
        with self.assertRaises(AccessDenied):
            await sync.delete(op, reviewer="human", review_id=delete_id)
        self.assertFalse(self.gateway.deletes)
        delete_id = review.review_delete(self.h, sync, op, **args)
        self.assertEqual((await sync.delete(op, reviewer="human", review_id=delete_id))["state"], "deleted")
        self.assertEqual(self.gateway.deletes, ["document-1"])

    async def test_deletion_review_is_bound_to_document_revision_and_revoke(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        op = row["operation"]
        await sync.export(op)
        row = sync.quarantine(op)
        self.retention()
        delete_id = review.review_delete(self.h, sync, op, expected_revision=row["revision"],
                                         expected_document_id=row["document_id"], consent=True)
        candidate = dict(row, delete_reviewer="human", delete_review_id=delete_id)
        self.assertTrue(review.authorize_delete(self.scope, candidate))
        self.assertFalse(review.authorize_delete(self.scope, dict(candidate, document_id="other")))
        self.assertFalse(review.authorize_delete(self.scope, dict(candidate, revision=row["revision"]+1)))
        self.assertTrue(review.authorize_delete(self.scope, dict(candidate, state="deleting", revision=row["revision"]+1)))
        review.revoke(self.h, delete_id, expected_revision=1)
        with self.assertRaises(AccessDenied):
            await sync.delete(op, reviewer="human", review_id=delete_id)
        self.assertFalse(self.gateway.deletes)

    async def test_sdk_gateway_rechecks_native_review_before_post(self):
        review = NativeMekoReview(self.kb, self.scope)
        wire = wire_fixtures.Wire()
        sync = MekoSync(self.path, self.scope, self.kb, approve_export=review.authorize_export,
                        approve_delete=review.authorize_delete, gateway_factory=lambda s:
                        MekoWriteGateway(s, token="fixture-token", upload_prefix="/upload/",
                                         conversation_id="conversation", contract_approved=True,
                                         polls=1, transport_factory=lambda: httpx.MockTransport(wire.handle)))
        review_id, row = self.approve(review, sync)
        wire.on_prepare = lambda: review.revoke(self.h, review_id, expected_revision=1)
        with self.assertRaises(MekoUnavailable):
            await sync.export(row["operation"])
        self.assertFalse(wire.posts)
        self.assertEqual(sync.active_documents(), ())

    async def test_sdk_gateway_rechecks_native_hold_before_delete(self):
        review = NativeMekoReview(self.kb, self.scope)
        wire = wire_fixtures.Wire()
        sync = MekoSync(self.path, self.scope, self.kb, approve_export=review.authorize_export,
                        approve_delete=review.authorize_delete, gateway_factory=lambda s:
                        MekoWriteGateway(s, token="fixture-token", upload_prefix="/upload/",
                                         conversation_id="conversation", contract_approved=True,
                                         polls=1, transport_factory=lambda: httpx.MockTransport(wire.handle)))
        _, row = self.approve(review, sync)
        op = row["operation"]
        await sync.export(op)
        row = sync.quarantine(op)
        self.retention()
        delete_id = review.review_delete(self.h, sync, op, expected_revision=row["revision"],
                                         expected_document_id=row["document_id"], consent=True)
        wire.on_list = lambda: self.retention(1)
        with self.assertRaises(MekoUnavailable):
            await sync.delete(op, reviewer="human", review_id=delete_id)
        self.assertNotIn(_DELETE, [name for name, _ in wire.calls])
        self.assertEqual(sync.status(op)["state"], "uncertain")

    async def test_recovery_not_implicitly_approved(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        sync._transition(row["operation"], ("queued",), "exporting", "test_interruption")
        with self.assertRaises(AccessDenied):
            sync.recover_interrupted(row["operation"], reviewer="human", review_id="made-up")
        with self.assertRaises(MekoUnavailable):
            await sync.reconcile_export(row["operation"])
