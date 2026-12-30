"""Durable managed-journal audit catch-up with real native SQLite and fake provider."""
from dataclasses import replace
import sys
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_lifecycle_audit import MekoLifecycleAudit
from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_review import NativeMekoReview
from platform_core.meko_sync import _event_digest, _hash, _json
import test_meko_recovery as recovery_fixtures
import test_meko_sync as fixtures


@unittest.skipUnless(sys.platform == "linux", "managed lifecycle audit requires local Linux")
class LifecycleAuditTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.SyncTests.setUp
    promote = fixtures.SyncTests.promote
    compose = recovery_fixtures.RecoveryTests.compose
    approve = recovery_fixtures.RecoveryTests.approve
    retention = recovery_fixtures.RecoveryTests.retention
    authorize = recovery_fixtures.RecoveryTests.authorize
    interrupt_export = recovery_fixtures.RecoveryTests.interrupt_export

    def mirror(self):
        with self.kb.store._connect() as db:
            return [dict(r) for r in db.execute("SELECT * FROM meko_lifecycle_audit_mirror ORDER BY journal_binding,seq")]

    def audits(self):
        with self.kb.store._connect() as db:
            return [dict(r) for r in db.execute("SELECT * FROM knowledge_audit WHERE operation LIKE 'meko.lifecycle.import.%' ORDER BY resource_version")]

    async def test_paginated_restart_dedupe_and_native_review_linkage(self):
        review, sync = self.compose()
        export_id, row = self.approve(review, sync)
        op = row["operation"]
        await sync.export(op)
        row = sync.quarantine(op)
        self.retention()
        delete_id = review.review_delete(self.h, sync, op, expected_revision=row["revision"],
                                         expected_document_id=row["document_id"], consent=True)
        await sync.delete(op, reviewer="human", review_id=delete_id)
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h, limit=2), {"imported":2,"last_seq":2,"remaining":True})
        review, sync = self.compose()
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h, limit=2), {"imported":2,"last_seq":4,"remaining":True})
        self.assertEqual(audit.import_batch(self.h, limit=2), {"imported":2,"last_seq":6,"remaining":False})
        self.assertEqual(audit.import_batch(self.h), {"imported":0,"last_seq":6,"remaining":False})
        rows = self.mirror()
        self.assertEqual([r["state"] for r in rows], ["queued","exporting","active","quarantined","deleting","deleted"])
        self.assertEqual([r["revision"] for r in rows], list(range(1,7)))
        self.assertEqual(rows[0]["review_hash"], _hash(_json([export_id])))
        self.assertEqual(rows[4]["review_hash"], _hash(_json([delete_id])))
        self.assertEqual(len(self.audits()), 6)
        self.assertTrue(all(r["actor_id"]=="human" and r["namespace_id"]==self.shared and r["resource_id"]==op
                            for r in self.audits()))
        self.assertNotIn(fixtures.CONTENT, repr(rows))
        self.assertNotIn(export_id, repr(rows))
        self.assertNotIn("document-1", repr(rows))
        self.assertEqual(len(self.gateway.uploads), 1)
        self.assertEqual(len(self.gateway.deletes), 1)

    async def test_recovery_trace_exact_review_and_no_retry(self):
        review, sync = self.compose()
        op = await self.interrupt_export(sync)
        recovery_id = self.authorize(review, sync, op)
        sync.recover_interrupted(op, reviewer="human", review_id=recovery_id)
        await sync.reconcile_export(op)
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h)["imported"], 5)
        row = next(r for r in self.mirror() if r["reason"]=="interrupted_worker_reviewed")
        self.assertEqual(row["review_hash"], _hash(_json([recovery_id])))
        self.assertEqual(row["state"], "uncertain")
        self.assertEqual(len(self.gateway.uploads), 1)

    async def test_native_batch_failure_rolls_back_and_retries(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        await sync.export(row["operation"])
        audit = MekoLifecycleAudit(review, sync)
        original = self.kb._audit
        calls = 0

        def fail_second(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("synthetic audit failure")
            original(*args)

        with patch.object(self.kb, "_audit", side_effect=fail_second):
            with self.assertRaisesRegex(RuntimeError, "synthetic audit failure"):
                audit.import_batch(self.h)
        self.assertEqual(self.mirror(), [])
        self.assertEqual(self.audits(), [])
        self.assertEqual(audit.import_batch(self.h)["imported"], 3)
        self.assertEqual(len(self.audits()), 3)
        self.assertEqual(len(self.gateway.uploads), 1)

    async def test_journal_event_and_evidence_rollback_together(self):
        review, sync = self.compose()
        ident = self.promotion["promotion_id"]
        preview = review.preview_export(self.h, ident)
        review_id = review.review_export(self.h, ident, expected_payload_hash=preview["payload_hash"], consent=True)
        original = sync._event

        def fail_after_evidence(*args, **kwargs):
            original(*args, **kwargs)
            raise RuntimeError("synthetic journal failure")

        with patch.object(sync, "_event", side_effect=fail_after_evidence):
            with self.assertRaisesRegex(RuntimeError, "synthetic journal failure"):
                sync.stage(ident, reviewer="human", review_id=review_id)
        with sync._db() as db:
            for table in ("meko_exports", "meko_events", "meko_event_evidence"):
                self.assertEqual(db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0], 0)
        sync.stage(ident, reviewer="human", review_id=review_id)
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h)["imported"], 1)

    async def test_reviewer_revoked_after_snapshot_prevents_native_write(self):
        review, sync = self.compose()
        self.approve(review, sync)
        audit = MekoLifecycleAudit(review, sync)
        original = audit._snapshot

        def revoked(*args):
            result = original(*args)
            self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
            return result

        with patch.object(audit, "_snapshot", side_effect=revoked):
            with self.assertRaises(AccessDenied):
                audit.import_batch(self.h)
        self.assertEqual(self.mirror(), [])
        self.assertEqual(self.audits(), [])

    async def test_unauthorized_caller_and_mismatched_composition(self):
        review, sync = self.compose()
        audit = MekoLifecycleAudit(review, sync)
        for principal in (self.a, self.b, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                audit.import_batch(principal)
        for limit in (0, 101, True):
            with self.assertRaises(ValueError):
                audit.import_batch(self.h, limit=limit)
        other_review = NativeMekoReview(self.kb, replace(self.scope, datapack="other"))
        with self.assertRaises(AccessDenied):
            MekoLifecycleAudit(other_review, sync)
        _, legacy = self.compose(managed=False, path=self.path.with_name("legacy.sqlite"))
        with self.assertRaises(AccessDenied):
            MekoLifecycleAudit(review, legacy)
        self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
        with self.assertRaises(AccessDenied):
            audit.import_batch(self.h)
        self.assertEqual(self.mirror(), [])

    async def test_review_revocation_preserves_historical_audit(self):
        review, sync = self.compose()
        ident, row = self.approve(review, sync)
        review.revoke(self.h, ident, expected_revision=1)
        self.assertEqual((await sync.export(row["operation"]))["state"], "quarantined")
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h)["imported"], 3)
        self.assertEqual([r["reason"] for r in self.mirror()], ["reviewed_export","claimed","authorization_changed"])
        self.assertEqual(self.gateway.uploads, [])

    async def test_missing_legacy_evidence_and_changed_anchor_deny(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        await sync.export(row["operation"])
        audit = MekoLifecycleAudit(review, sync)
        with sync._db() as db:
            db.execute("DELETE FROM meko_event_evidence WHERE seq=2")
        with self.assertRaises(Conflict):
            audit.import_batch(self.h)
        self.assertEqual(self.mirror(), [])
        # A valid first page can still be imported without inventing seq 2.
        self.assertEqual(audit.import_batch(self.h, limit=1)["last_seq"], 1)
        with sync._db() as db:
            db.execute("UPDATE meko_events SET reason='operator_quarantine' WHERE seq=1")
        with self.assertRaisesRegex(Conflict, "anchor"):
            audit.import_batch(self.h)
        self.assertEqual(len(self.audits()), 1)

    async def test_recomputed_event_cannot_skip_revision_or_native_review(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        op = row["operation"]
        audit = MekoLifecycleAudit(review, sync)
        with sync._db() as db:
            ev = db.execute("SELECT * FROM meko_event_evidence WHERE seq=1").fetchone()
            digest = _event_digest(sync._fence_binding, 1, op, "queued", "reviewed_export", 2, ev["review_ref"], None)
            db.execute("UPDATE meko_event_evidence SET revision=2,event_hash=? WHERE seq=1", (digest,))
        with self.assertRaisesRegex(Conflict, "sequence"):
            audit.import_batch(self.h)
        with sync._db() as db:
            digest = _event_digest(sync._fence_binding, 1, op, "queued", "reviewed_export", 1, "unknown", None)
            db.execute("UPDATE meko_event_evidence SET revision=1,review_ref='unknown',event_hash=? WHERE seq=1", (digest,))
        with self.assertRaisesRegex(Conflict, "review evidence"):
            audit.import_batch(self.h)
        self.assertEqual(self.mirror(), [])

    async def test_live_worker_blocks_import_and_unauthorized_still_denied(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        audit = MekoLifecycleAudit(review, sync)
        with sync._worker_fence():
            with self.assertRaisesRegex(MekoUnavailable, "still active"):
                audit.import_batch(self.h)
            with self.assertRaises(AccessDenied):
                audit.import_batch(self.a)
        self.assertEqual(audit.import_batch(self.h)["imported"], 1)

    async def test_two_fresh_journals_same_scope_are_distinct(self):
        review, sync = self.compose()
        _, first = self.approve(review, sync)
        a = MekoLifecycleAudit(review, sync)
        self.assertEqual(a.import_batch(self.h)["last_seq"], 1)
        review, second = self.compose(path=self.path.with_name("another.sqlite"))
        _, row = self.approve(review, second)
        self.assertEqual(row["operation"], first["operation"])
        b = MekoLifecycleAudit(review, second)
        self.assertEqual(b.import_batch(self.h)["last_seq"], 1)
        self.assertEqual(len(self.mirror()), 2)
        self.assertNotEqual(self.mirror()[0]["journal_binding"], self.mirror()[1]["journal_binding"])
        self.assertEqual(len(self.audits()), 2)

    async def test_uncertain_and_collision_lifecycle(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        op = row["operation"]
        self.gateway.fail_upload = True
        with self.assertRaises(MekoUnavailable):
            await sync.export(op)
        await sync.reconcile_export(op)
        self.gateway.fail_upload = False
        self.promotion = self.promote("second", "Another synthetic convention.")
        _, other = self.approve(review, sync)
        self.assertEqual((await sync.export(other["operation"]))["state"], "collision")
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h)["imported"], 9)
        self.assertEqual(sum(r["state"]=="collision" for r in self.mirror()), 2)
        self.assertEqual(len(self.audits()), 9)
