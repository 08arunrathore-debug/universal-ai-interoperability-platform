"""Distributed assigned-worker recovery with SQL-shaped native role fixtures."""
from datetime import timedelta
import unittest

from platform_core.context_store import AccessDenied, Conflict, IntegrityError
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_worker_recovery import PostgresWorkerRecovery
from test_postgres_execution_attempts import AttemptFixture


class WorkerRecoveryTests(AttemptFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.other = self.task("other")
        p = self.service.preview(self.r, "p", self.other, "worker2")
        a = self.service.approve(self.r, "p", self.other, "worker2", binding=p["binding"], consent=True)
        self.other_claim = self.service.claim(self.w2, "p", self.other, binding=a["binding"])
        self.recovery = PostgresWorkerRecovery(self.database)
        self.workers = ["worker", "worker2"]

    def preview_batch(self, workers=None, actor=None):
        return self.recovery.preview(actor or self.r, "p", workers or self.workers)

    def confirm(self, preview, *, workers=None, actor=None, consent=True):
        return self.recovery.quarantine(actor or self.r, "p", workers or self.workers,
                                        expected_review_digest=preview["review_digest"], consent=consent)

    def rows(self):
        return self.f.db.execute("SELECT task_id,status,result,reported_tokens FROM uai_persistence.execution_outcomes ORDER BY task_id").fetchall()

    def test_recover_two_workers_atomically_and_no_replay(self):
        self.start()
        self.clock += timedelta(seconds=90)
        preview = self.preview_batch()
        self.assertEqual(preview["expired_count"], 2)
        self.assertTrue(any(c["attempt_started"] for c in preview["claims"]))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.preview_batch(list(reversed(self.workers)))["review_digest"], preview["review_digest"])
        result = self.confirm(preview)
        self.assertEqual(result["quarantined_count"], 2)
        self.assertEqual(result["remaining_count"], 0)
        self.assertFalse(result["dispatch_enabled"])
        self.assertCountEqual(self.rows(), [(self.ident, "unknown", None, None), (self.other, "unknown", None, None)])
        self.assertEqual(self.f.db.execute("SELECT SUM(tokens) FROM uai_persistence.execution_admissions").fetchone()[0], 512)
        with self.assertRaises(Conflict):
            self.confirm(preview)
        self.assertEqual(self.preview_batch()["claims"], [])

    def test_active_claims_not_quarantined_and_stale_expiry_refused(self):
        before = self.preview_batch()
        self.assertEqual(before["expired_count"], 0)
        with self.assertRaises(Conflict):
            self.confirm(before)
        self.clock += timedelta(seconds=90)
        with self.assertRaises(Conflict):
            self.confirm(before)
        self.assertEqual(self.rows(), [])

    def test_scope_and_human_authorization(self):
        self.clock += timedelta(seconds=90)
        preview = self.preview_batch(["worker"])
        self.assertEqual(preview["expired_count"], 1)
        with self.assertRaises(AccessDenied):
            self.preview_batch(actor=self.w)
        with self.assertRaises(Conflict):
            self.confirm(preview, actor=self.a)
        with self.assertRaises(ValueError):
            self.confirm(preview, consent=False)
        with self.assertRaises(Conflict):
            self.confirm(preview)
        self.assertEqual(self.confirm(preview, workers=["worker"])["quarantined_count"], 1)
        self.assertEqual(self.rows(), [(self.ident, "unknown", None, None)])

    def test_changed_attempt_and_completed_claim_invalidate_inventory(self):
        before = self.preview_batch()
        attempt = self.start()
        with self.assertRaises(Conflict):
            self.confirm(before)
        self.finish(attempt)
        self.clock += timedelta(seconds=90)
        after = self.preview_batch()
        self.assertEqual([c["task_id"] for c in after["claims"]], [self.other])
        self.confirm(after)
        self.assertCountEqual([row[:2] for row in self.rows()], [(self.ident, "completed"), (self.other, "unknown")])

    def test_audit_failure_rolls_back_entire_batch(self):
        self.clock += timedelta(seconds=90)
        preview = self.preview_batch()
        original = self.f.execute
        count = 0
        def fail_second(sql, args=()):
            nonlocal count
            if "INSERT INTO uai_persistence.audit_events" in sql:
                count += 1
                if count == 2:
                    raise RuntimeError("private audit failure")
            return original(sql, args)
        self.f.execute = fail_second
        with self.assertRaises(PersistenceError):
            self.confirm(preview)
        self.assertEqual(self.rows(), [])
        self.assertEqual(count, 2)

    def test_corrupt_attempt_fails_closed(self):
        self.start()
        self.clock += timedelta(seconds=90)
        self.f.db.execute("UPDATE uai_persistence.execution_attempts SET action_binding='bad'")
        with self.assertRaises(IntegrityError):
            self.preview_batch()
        self.assertEqual(self.rows(), [])

    def test_inventory_overflow_fails_closed(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_worker_recovery.MAX_CLAIMS", 1):
            with self.assertRaises(Conflict):
                self.preview_batch(list(reversed(self.workers)))
        self.assertEqual(self.rows(), [])

    def test_mixed_expiry_leaves_active_worker_untouched(self):
        # Shape a later independent claim without sleeping in the SQL fixture.
        later = (self.clock + timedelta(seconds=60)).isoformat()
        self.f.db.execute("UPDATE uai_persistence.execution_claims SET claimed_at=? WHERE task_id=?",
                          (later, self.other))
        self.clock += timedelta(seconds=90)
        preview = self.preview_batch()
        self.assertEqual(preview["expired_count"], 1)
        result = self.confirm(preview)
        self.assertEqual((result["quarantined_count"], result["remaining_count"]), (1, 1))
        self.assertEqual(self.rows(), [(self.ident, "unknown", None, None)])
        self.assertEqual(self.preview_batch()["claims"][0]["state"], "claimed")

    def test_hidden_task_prevents_partial_recovery(self):
        self.clock += timedelta(seconds=90)
        preview = self.preview_batch()
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','task',?,3)", (self.other,))
        with self.assertRaises(AccessDenied):
            self.confirm(preview)
        with self.assertRaises(AccessDenied):
            self.preview_batch()
        self.assertEqual(self.rows(), [])
