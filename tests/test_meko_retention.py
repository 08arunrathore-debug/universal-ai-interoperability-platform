"""Managed retention sweep against real native SQLite; no live provider."""
import sqlite3
import sys
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Principal
from platform_core.knowledge_lifecycle import KnowledgeLifecycle
from platform_core.meko_lifecycle_audit import MekoLifecycleAudit
from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_retention import MekoRetentionSweep
import test_meko_recovery as recovery_fixtures
import test_meko_sync as fixtures


@unittest.skipUnless(sys.platform == "linux", "managed journal requires Linux")
class RetentionTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.SyncTests.setUp
    promote = fixtures.SyncTests.promote
    compose = recovery_fixtures.RecoveryTests.compose
    retention = recovery_fixtures.RecoveryTests.retention
    revoke = fixtures.SyncTests.revoke

    def stage(self, review, sync, promotion=None):
        ident = (promotion or self.promotion)["promotion_id"]
        preview = review.preview_export(self.h, ident)
        ref = review.review_export(self.h, ident, expected_payload_hash=preview["payload_hash"], consent=True)
        return sync.stage(ident, reviewer="human", review_id=ref)

    def expire(self, promotion):
        with self.kb.store._connect() as db:
            source_id = db.execute("SELECT source_id FROM knowledge_promotions WHERE promotion_id=?",
                                   (promotion["promotion_id"],)).fetchone()[0]
        result = KnowledgeLifecycle(self.kb).configure("tenant", "project", self.private, source_id,
                                                       days=1, expected_revision=0)
        return result["expires_at"]

    @staticmethod
    def by_operation(result):
        return {item["operation"]: item for item in result["items"]}

    async def test_expired_active_revoked_queued_healthy_and_audit(self):
        review, sync = self.compose()
        queued = self.stage(review, sync)
        expiring = self.promote("expiring", "Use fixture rule B.")
        active = self.stage(review, sync, expiring)
        await sync.export(active["operation"])
        healthy = self.stage(review, sync, self.promote("healthy", "Use fixture rule C."))
        expiry = self.expire(expiring)
        self.revoke()
        self.retention(hold=1)
        sweep = MekoRetentionSweep(review, sync)
        with patch("platform_core.knowledge_lifecycle.time.time", return_value=expiry+1):
            preview = sweep.sweep(self.h)
            items = self.by_operation(preview)
            self.assertEqual(preview["checked"], 3)
            self.assertEqual(preview["quarantined"], 0)
            self.assertEqual(items[queued["operation"]]["disposition"], "no_verified_document")
            self.assertEqual(items[active["operation"]]["disposition"], "retention_policy_blocks_delete")
            self.assertEqual(items[healthy["operation"]]["disposition"], "current")
            self.assertEqual(sync.status(active["operation"])["state"], "active")
            self.assertEqual(sync.status(queued["operation"])["state"], "queued")
            actual = sweep.sweep(self.h, execute=True)
            self.assertEqual(actual["quarantined"], 2)
            self.assertEqual(sweep.sweep(self.h, execute=True)["quarantined"], 0)
        review, sync = self.compose()
        self.assertEqual(sync.status(queued["operation"])["state"], "quarantined")
        self.assertEqual(sync.status(active["operation"])["state"], "quarantined")
        self.assertEqual(sync.status(healthy["operation"])["state"], "queued")
        self.assertEqual(len(self.gateway.uploads), 1)
        self.assertEqual(self.gateway.deletes, [])
        self.assertNotIn("document-1", repr(actual))
        self.assertNotIn(fixtures.CONTENT, repr(actual))
        audit = MekoLifecycleAudit(review, sync)
        self.assertEqual(audit.import_batch(self.h)["imported"], 7)
        self.assertEqual(audit.import_batch(self.h)["imported"], 0)
        self.retention(hold=0)
        item = self.by_operation(MekoRetentionSweep(review, sync).sweep(self.h))[active["operation"]]
        self.assertEqual(item["disposition"], "independent_delete_review_required")
        self.assertEqual(self.gateway.deletes, [])

    async def test_revoked_export_review_quarantines_without_search(self):
        review, sync = self.compose()
        row = self.stage(review, sync)
        await sync.export(row["operation"])
        review.revoke(self.h, row["review_id"], expected_revision=1)
        sweep = MekoRetentionSweep(review, sync)
        result = sweep.sweep(self.h, execute=True)
        self.assertEqual(result["quarantined"], 1)
        item = result["items"][0]
        self.assertEqual(item["disposition"], "retention_policy_blocks_delete")
        self.assertEqual(sync.status(row["operation"])["state"], "quarantined")
        self.assertEqual(self.gateway.deletes, [])

    async def test_unknown_outcomes_and_verified_deletion_preserved(self):
        review, sync = self.compose()
        first = self.stage(review, sync)
        self.gateway.fail_upload = True
        with self.assertRaises(MekoUnavailable):
            await sync.export(first["operation"])
        self.gateway.fail_upload = False
        self.gateway.document = "document-2"
        second = self.stage(review, sync, self.promote("deleted", "Fixture rule D."))
        await sync.export(second["operation"])
        quarantined = sync.quarantine(second["operation"])
        self.retention()
        ident = review.review_delete(self.h, sync, second["operation"], expected_revision=quarantined["revision"],
                                     expected_document_id=quarantined["document_id"], consent=True)
        await sync.delete(second["operation"], reviewer="human", review_id=ident)
        snapshots = [sync.status(row["operation"]) for row in (first, second)]
        outcome = MekoRetentionSweep(review, sync).sweep(self.h, execute=True)
        items = self.by_operation(outcome)
        self.assertEqual(items[first["operation"]]["disposition"], "manual_reconciliation_required")
        self.assertEqual(items[second["operation"]]["disposition"], "verified_deleted")
        self.assertEqual([sync.status(row["operation"]) for row in (first, second)], snapshots)
        self.assertEqual(len(self.gateway.uploads), 2)
        self.assertEqual(self.gateway.deletes, ["document-2"])

    async def test_auth_before_fence_and_busy_worker(self):
        review, sync = self.compose()
        sweep = MekoRetentionSweep(review, sync)
        with patch.object(sync, "_worker_fence", side_effect=AssertionError("unauthorized journal access")):
            for principal in (self.a, self.b, Principal("other", "human")):
                with self.assertRaises(AccessDenied):
                    sweep.sweep(principal, execute=True)
        with self.assertRaises(ValueError):
            sweep.sweep(self.h, execute=1)
        with sync._worker_fence(require=True):
            with self.assertRaises(MekoUnavailable):
                sweep.sweep(self.h, execute=True)
        self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
        with self.assertRaises(AccessDenied):
            sweep.sweep(self.h)

    async def test_infrastructure_failure_rolls_back_all_changes_and_evidence(self):
        review, sync = self.compose()
        rows = [self.stage(review, sync), self.stage(review, sync, self.promote("two", "Fixture rule E."))]
        for row in rows:
            review.revoke(self.h, row["review_id"], expected_revision=1)
        original = sync._event
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            original(*args, **kwargs)
            calls += 1
            if calls == 2:
                raise sqlite3.OperationalError("synthetic private detail")

        sweep = MekoRetentionSweep(review, sync)
        with patch.object(sync, "_event", side_effect=fail_second):
            with self.assertRaisesRegex(MekoUnavailable, "^retention sweep unavailable$"):
                sweep.sweep(self.h, execute=True)
        self.assertTrue(all(sync.status(row["operation"]) == row for row in rows))
        with sync._db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM meko_events").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM meko_event_evidence").fetchone()[0], 2)
        with patch.object(review, "_authorize_in", side_effect=sqlite3.OperationalError("native outage")):
            with self.assertRaises(MekoUnavailable):
                sweep.sweep(self.h, execute=True)
        self.assertEqual(sweep.sweep(self.h, execute=True)["quarantined"], 2)

    async def test_native_source_purge_keeps_external_cleanup_pending(self):
        review, sync = self.compose()
        row = self.stage(review, sync)
        await sync.export(row["operation"])
        expiry = self.expire(self.promotion)
        self.retention()
        with self.kb.store._connect() as db:
            source_id = db.execute("SELECT source_id FROM knowledge_promotions WHERE promotion_id=?",
                                   (self.promotion["promotion_id"],)).fetchone()[0]
        with patch("platform_core.knowledge_lifecycle.time.time", return_value=expiry+1):
            result = KnowledgeLifecycle(self.kb).purge("tenant", "project", self.private, source_id,
                                                       expected_revision=1, execute=True)
        self.assertTrue(result["executed"])
        outcome = MekoRetentionSweep(review, sync).sweep(self.h, execute=True)
        self.assertEqual(outcome["items"][0]["disposition"], "independent_delete_review_required")
        self.assertEqual(self.gateway.deletes, [])
