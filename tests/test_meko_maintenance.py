"""Scoped scheduled quarantine with real native SQLite and fake provider receipts."""
import sqlite3
import sys
from threading import Event
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_lifecycle_audit import MekoLifecycleAudit
from platform_core.meko_maintenance import MekoMaintenance
from platform_core.meko_provider import MekoUnavailable
import test_meko_recovery as recovery_fixtures
import test_meko_sync as fixtures


@unittest.skipUnless(sys.platform == "linux", "managed journal requires Linux")
class MaintenanceTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.SyncTests.setUp
    promote = fixtures.SyncTests.promote
    compose = recovery_fixtures.RecoveryTests.compose
    approve = recovery_fixtures.RecoveryTests.approve

    def setup_job(self):
        review, sync = self.compose()
        job = MekoMaintenance(review, sync)
        return review, sync, job

    def delegate(self, job, **overrides):
        args = dict(interval_seconds=60, ttl_seconds=120, expected_revision=0, consent=True)
        args.update(overrides)
        return job.delegate(self.h, "b", **args)

    async def test_due_checkpoint_restart_and_no_egress(self):
        review, sync, job = self.setup_job()
        _, row = self.approve(review, sync)
        review.revoke(self.h, row["review_id"], expected_revision=1)
        with patch.object(MekoMaintenance, "_now", return_value=1000):
            grant = self.delegate(job)
            outcome = job.run_due(self.b)
            self.assertEqual(outcome, {"status": "completed", "checked": 1, "quarantined": 1,
                                       "dispositions": {"no_verified_document": 1}, "next_due": 1060})
        review, sync, job = self.setup_job()
        with patch.object(MekoMaintenance, "_now", return_value=1059):
            self.assertEqual(job.run_due(self.b), {"status": "not_due", "next_due": 1060})
        with patch.object(MekoMaintenance, "_now", return_value=1060):
            self.assertEqual(job.run_due(self.b)["quarantined"], 0)
        self.assertEqual(sync.status(row["operation"])["state"], "quarantined")
        self.assertFalse(self.gateway.uploads or self.gateway.deletes)
        self.assertEqual(MekoLifecycleAudit(review, sync).import_batch(self.h)["imported"], 2)
        with self.kb.store._connect() as db:
            audit = db.execute("""SELECT actor_id,resource_id,resource_version FROM knowledge_audit
                WHERE operation='meko.maintenance.delegated'""").fetchone()
            self.assertEqual(tuple(audit), ("human", grant["grant_id"], 1))

    async def test_no_grant_bad_actor_and_no_review_authority(self):
        review, sync, job = self.setup_job()
        with patch.object(sync, "_worker_fence", side_effect=AssertionError("journal accessed")):
            with self.assertRaises(AccessDenied):
                job.run_due(self.b)
        self.delegate(job)
        with patch.object(sync, "_worker_fence", side_effect=AssertionError("journal accessed")):
            for who in (self.a, self.h, Principal("other", "b")):
                with self.assertRaises(AccessDenied):
                    job.run_due(who)
        with self.assertRaises(AccessDenied):
            review.preview_export(self.b, self.promotion["promotion_id"])
        with self.assertRaises(AccessDenied):
            job.delegate(self.b, "b", interval_seconds=60, ttl_seconds=60,
                         expected_revision=1, consent=True)
        with self.assertRaises(AccessDenied):
            job.revoke(self.b, expected_revision=1)

    async def test_expiry_explicit_consent_and_revision_checks(self):
        _, _, job = self.setup_job()
        with self.assertRaises(AccessDenied):
            self.delegate(job, consent=False)
        for args in ({"interval_seconds": 0}, {"ttl_seconds": 86401}, {"interval_seconds": True}):
            with self.assertRaises(ValueError):
                self.delegate(job, **args)
        with patch.object(MekoMaintenance, "_now", return_value=1000):
            self.delegate(job)
            with self.assertRaises(Conflict):
                self.delegate(job)
        with patch.object(MekoMaintenance, "_now", return_value=1120):
            with self.assertRaises(AccessDenied):
                job.run_due(self.b)
            self.delegate(job, expected_revision=1)
            self.assertEqual(job.run_due(self.b)["status"], "completed")
        job.revoke(self.h, expected_revision=2)
        with self.assertRaises(AccessDenied):
            job.run_due(self.b)
        with self.assertRaises(Conflict):
            job.revoke(self.h, expected_revision=2)

    async def test_revoked_regranted_service_and_human_grants_stop_job(self):
        _, _, job = self.setup_job()
        self.delegate(job)
        self.kb.set_grant("tenant", "project", self.shared, "b", None, expected_revision=1)
        self.kb.set_grant("tenant", "project", self.shared, "b", "viewer", expected_revision=2)
        with self.assertRaises(AccessDenied):
            job.run_due(self.b)
        self.delegate(job, expected_revision=1)
        self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
        self.kb.set_approver("tenant", "project", self.shared, "human", True, expected_revision=2)
        with self.assertRaises(AccessDenied):
            job.run_due(self.b)

    async def test_fence_and_failure_rollback_checkpoint(self):
        review, sync, job = self.setup_job()
        _, row = self.approve(review, sync)
        review.revoke(self.h, row["review_id"], expected_revision=1)
        self.delegate(job)
        with sync._worker_fence(require=True):
            with self.assertRaises(MekoUnavailable):
                job.run_due(self.b)
        original = sync._event

        def fail(*args, **kwargs):
            original(*args, **kwargs)
            raise sqlite3.OperationalError("synthetic sensitive failure")

        with patch.object(sync, "_event", side_effect=fail):
            with self.assertRaisesRegex(MekoUnavailable, "^scheduled maintenance unavailable$"):
                job.run_due(self.b)
        self.assertEqual(sync.status(row["operation"])["state"], "queued")
        self.assertEqual(job.run_due(self.b)["quarantined"], 1)
        self.assertEqual(job.run_due(self.b)["status"], "not_due")

    async def test_expiry_during_scan_rolls_back(self):
        review, sync, job = self.setup_job()
        _, row = self.approve(review, sync)
        review.revoke(self.h, row["review_id"], expected_revision=1)
        with patch.object(MekoMaintenance, "_now", return_value=1000):
            self.delegate(job)
        with patch.object(MekoMaintenance, "_now", side_effect=[1119, 1119, 1119, 1120]):
            with self.assertRaises(AccessDenied):
                job.run_due(self.b)
        self.assertEqual(sync.status(row["operation"])["state"], "queued")

    async def test_foreground_explicit_stop_and_denial(self):
        _, _, job = self.setup_job()
        stop = Event()
        reports = []
        with self.assertRaises(AccessDenied):
            job.run_foreground(self.b, stop, reports.append)
        self.delegate(job)

        def report(result):
            reports.append(result)
            stop.set()

        job.run_foreground(self.b, stop, report)
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0]["status"], "completed")

    async def test_scope_journal_binding_and_project_policy(self):
        from platform_core.access_policy import AccessPolicy
        _, _, job = self.setup_job()
        self.delegate(job)
        second_review, second_sync = self.compose(path=self.path.with_name("second.sqlite"))
        second = MekoMaintenance(second_review, second_sync)
        with self.assertRaises(AccessDenied):
            second.run_due(self.b)
        AccessPolicy(self.kb.store).set_project(
            "tenant", "project", classification="public",
            permissions={"*": ["viewer", "writer"], "meko.maintenance": []},
            subject_types=["human", "service"], expected_revision=0)
        with self.assertRaises(AccessDenied):
            job.run_due(self.b)
