"""SQL-shaped tests for reconciliation; synthetic evidence, no provider I/O."""
from dataclasses import replace
import re
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_sync import _hash
from platform_core.postgres_meko_reconciliation import (
    RECONCILIATION_SCHEMA, PostgresMekoReconciliation, ReconciliationEvidence,
)
from platform_core.postgres_meko_deletion import PostgresMekoDeletion
from platform_core.postgres_meko_journal import PostgresMekoJournal
from platform_core.postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS
from platform_core.postgres_persistence import PersistenceError
import test_postgres_meko_deletion as fixtures


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        fixtures.DeletionTests.setUp(self)
        for statement in RECONCILIATION_SCHEMA:
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", statement.replace(' COLLATE "C"', ""))
            self.f.db.execute(sql.replace("REFERENCES uai_persistence.", "REFERENCES "))
        self.retention_policy()
        self.reconcile = self.compose_reconciliation()

    request = fixtures.DeletionTests.request
    decide = fixtures.DeletionTests.decide
    review = fixtures.DeletionTests.review
    stage = fixtures.DeletionTests.stage
    second = fixtures.DeletionTests.second
    receipt = fixtures.DeletionTests.receipt
    config_for = fixtures.DeletionTests.config_for
    compose = fixtures.DeletionTests.compose
    retention_policy = fixtures.DeletionTests.retention_policy
    activate = fixtures.DeletionTests.activate
    quarantine = fixtures.DeletionTests.quarantine
    approve = fixtures.DeletionTests.approve
    deleted_receipt = fixtures.DeletionTests.deleted_receipt

    def compose_reconciliation(self):
        def verify(scope, kind, snapshot, evidence):
            return self.verified and scope == self.scope and evidence == self.evidence and bool(snapshot)
        return PostgresMekoReconciliation(PostgresMekoDeletion(PostgresMekoJournal(self.reviews),
            verify_deleted=lambda *_: False), verify_evidence=verify)

    def uncertain(self, *, mark=True):
        self.quarantine()
        self.token = self.delete.claim(self.a, self.approve())
        if mark:
            self.delete.mark_uncertain(self.a, self.op, self.token)
        self.evidence = ReconciliationEvidence(_hash(b"fence"), _hash(b"positive deletion"), self.deleted_receipt())

    def approve_reconcile(self, **overrides):
        row = self.journal.status(self.a, self.op)
        args = dict(kind="deletion", expected_revision=row["revision"], evidence=self.evidence,
                    request_key="reconcile", consent=True)
        args.update(overrides)
        return self.reconcile.review(self.human, self.op, **args)

    def collide(self):
        self.activate()
        second = self.second()
        self.stage(second)
        token = self.journal.claim(self.a, second["operation"])
        self.journal.accept_indexed(self.a, second["operation"], token, self.receipt(second))
        self.evidence = ReconciliationEvidence(_hash(b"fence"), _hash(b"isolated"))
        return second

    def test_uncertain_positive_receipt_restart_single_use(self):
        self.uncertain()
        review = self.approve_reconcile()
        self.assertEqual(review, self.approve_reconcile())
        result = self.compose_reconciliation().reconcile(self.a, review, self.evidence)
        self.assertEqual((result["state"], result["revision"]), ("deleted", 7))
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        with self.assertRaises(Conflict):
            self.reconcile.reconcile(self.a, review, self.evidence)
        with self.assertRaises(Conflict):
            self.delete.mark_uncertain(self.a, self.op, self.token)

    def test_interrupted_without_token_and_hold_revision(self):
        self.uncertain(mark=False)
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        with self.assertRaises(AccessDenied):
            self.approve_reconcile()
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=3")
        review = self.approve_reconcile()
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=4")
        with self.assertRaises(AccessDenied):
            self.reconcile.reconcile(self.a, review, self.evidence)
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=5")
        with self.assertRaises(AccessDenied):
            self.reconcile.reconcile(self.a, review, self.evidence)
        review = self.approve_reconcile(request_key="fresh")
        self.assertEqual(self.reconcile.reconcile(self.a, review, self.evidence)["state"], "deleted")

    def test_revoke_and_wrong_actor_or_evidence(self):
        self.uncertain()
        for actor in (self.a, self.b, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                self.reconcile.review(actor, self.op, kind="deletion", expected_revision=6, evidence=self.evidence,
                                      request_key="denied", consent=True)
        with self.assertRaises(AccessDenied):
            self.approve_reconcile(evidence=replace(self.evidence, receipt=None))
        review = self.approve_reconcile()
        self.reconcile.revoke(self.human, review)
        with self.assertRaises(Conflict):
            self.reconcile.reconcile(self.a, review, self.evidence)
        review = self.approve_reconcile(request_key="fresh")
        self.verified = False
        with self.assertRaises(AccessDenied):
            self.reconcile.reconcile(self.a, review, self.evidence)
        self.verified = True
        with self.assertRaises(AccessDenied):
            self.reconcile.reconcile(self.b, review, self.evidence)

    def test_rollback_leaves_uncertain_and_no_receipt(self):
        self.uncertain()
        review = self.approve_reconcile()
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.reconcile.reconcile(self.a, review, self.evidence)
        self.f.fail_audit = False
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "delete_uncertain")
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.meko_delete_receipts").fetchone()[0], 0)
        self.assertEqual(self.reconcile.reconcile(self.a, review, self.evidence)["state"], "deleted")

    def test_collision_retirement_preserves_receipts_and_fences_scope(self):
        second = self.collide()
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        review = self.approve_reconcile(kind="collision")
        result = self.reconcile.reconcile(self.a, review, self.evidence)
        self.assertEqual(result["state"], "collision_retired")
        self.assertEqual(self.journal.status(self.a, second["operation"])["state"], "collision_retired")
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        with self.assertRaises(AccessDenied):
            self.stage()
        with self.assertRaises(Conflict):
            self.journal.claim(self.a, second["operation"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.meko_sync_receipts").fetchone()[0], 1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.meko_sync_collisions").fetchone()[0], 1)

    def test_collision_changed_snapshot_invalidates_review(self):
        self.collide()
        review = self.approve_reconcile(kind="collision")
        # Change recorded scope inventory after review.
        third = self.store.publish(self.a, "p", self.private, "Third", "Third synthetic rule", "third")
        request = self.prom.request_promotion(self.a, "p", self.private, third["knowledge_id"], 1, self.shared, "third")
        row = self.review(self.decide(request)["promotion_id"], "third")
        self.stage(row)
        with self.assertRaises(AccessDenied):
            self.reconcile.reconcile(self.a, review, self.evidence)
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "collision")

    def test_collision_missing_evidence_fails_closed(self):
        self.collide()
        self.f.db.execute("DELETE FROM uai_persistence.meko_sync_collisions")
        with self.assertRaises(AccessDenied):
            self.approve_reconcile(kind="collision")
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))

    def test_candidate_schema_not_activated_and_stale_grants(self):
        self.uncertain()
        review = self.approve_reconcile()
        self.admin.set_approver("t", "p", self.shared, "human", False, expected_revision=1)
        self.admin.set_approver("t", "p", self.shared, "human", True, expected_revision=2)
        with self.assertRaises(AccessDenied):
            self.reconcile.reconcile(self.a, review, self.evidence)
        self.assertFalse(any("meko_reconcile_" in sql for m in (*MIGRATIONS, *SUPPORTED_MIGRATIONS)
                             for sql in m.statements))
