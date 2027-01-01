"""SQL-shaped candidate tests; synthetic evidence verifier, no provider traffic."""
from dataclasses import replace
import re
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_sync import _hash
from platform_core.postgres_meko_journal import PostgresMekoJournal
from platform_core.postgres_meko_recovery import RECOVERY_SCHEMA, PostgresMekoRecovery, RecoveryEvidence
from platform_core.postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS
from platform_core.postgres_persistence import PersistenceError
import test_postgres_meko_journal as fixtures


class RecoveryTests(unittest.TestCase):
    request = fixtures.JournalTests.request
    decide = fixtures.JournalTests.decide
    review = fixtures.JournalTests.review
    stage = fixtures.JournalTests.stage
    second = fixtures.JournalTests.second
    receipt = fixtures.JournalTests.receipt
    config_for = fixtures.JournalTests.config_for

    def setUp(self):
        fixtures.JournalTests.setUp(self)
        for statement in RECOVERY_SCHEMA:
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", statement.replace(' COLLATE "C"', ""))
            self.f.db.execute(sql.replace("REFERENCES uai_persistence.", "REFERENCES "))
        self.stage()
        self.op = self.row["operation"]
        self.token = self.journal.claim(self.a, self.op)
        self.evidence = RecoveryEvidence(self.receipt(), _hash(b"stopped"), _hash(b"indexed"))
        self.verified = True
        self.recovery = self.compose()

    def compose(self):
        def verify(scope, operation, claim_hash, evidence):
            return (self.verified and scope == self.scope and operation == self.op
                    and claim_hash == _hash(self.token.encode()) and evidence == self.evidence)
        return PostgresMekoRecovery(PostgresMekoJournal(self.reviews), verify_evidence=verify)

    def approve(self, **kwargs):
        args = dict(expected_revision=2, expected_state="exporting", evidence=self.evidence,
                    request_key="recovery", consent=True)
        args.update(kwargs)
        return self.recovery.review(self.human, self.op, **args)

    def test_interrupted_recovery_restart_and_old_claim_retired(self):
        ident = self.approve()
        self.assertEqual(self.approve(), ident)
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        recovered = self.compose().reconcile(self.a, ident, self.evidence)
        self.assertEqual((recovered["state"], recovered["revision"]), ("active", 4))
        self.assertTrue(self.journal.mapping_guard(self.config_for(), self.b))
        for call in (lambda: self.compose().reconcile(self.a, ident, self.evidence),
                     lambda: self.journal.accept_indexed(self.a, self.op, self.token, self.receipt()),
                     lambda: self.journal.claim(self.a, self.op), lambda: self.recovery.revoke(self.human, ident)):
            with self.assertRaises(Conflict):
                call()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.meko_recovery_consumptions").fetchone()[0], 1)
        persisted = repr(self.f.db.execute("SELECT * FROM uai_persistence.meko_recovery_reviews").fetchall())
        for value in (self.token, self.evidence.stopped_worker_hash, self.evidence.indexed_evidence_hash, "pinned text"):
            self.assertNotIn(value, persisted)

    def test_uncertain_reconciliation_never_requeues(self):
        self.journal.mark_uncertain(self.a, self.op, self.token)
        with self.assertRaises(Conflict):
            self.approve()
        ident = self.approve(expected_revision=3, expected_state="uncertain")
        self.assertEqual(self.recovery.reconcile(self.a, ident, self.evidence)["state"], "active")
        with self.assertRaises(Conflict):
            self.journal.claim(self.a, self.op)

    def test_evidence_rechecked_and_wrong_actor_denied(self):
        for actor in (self.a, self.b, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                self.recovery.review(actor, self.op, expected_revision=2, expected_state="exporting",
                                     evidence=self.evidence, request_key="denied", consent=True)
        with self.assertRaises(AccessDenied):
            self.approve(consent=False)
        self.verified = False
        with self.assertRaises(AccessDenied):
            self.approve()
        self.verified = True
        ident = self.approve()
        with self.assertRaises(AccessDenied):
            self.recovery.reconcile(self.b, ident, self.evidence)
        with self.assertRaises(AccessDenied):
            self.recovery.reconcile(self.a, ident, replace(self.evidence, indexed_evidence_hash=_hash(b"forged")))
        self.verified = False
        with self.assertRaises(AccessDenied):
            self.recovery.reconcile(self.a, ident, self.evidence)
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "exporting")

    def test_revoked_recovery_and_grant_reissue_are_denied(self):
        ident = self.approve()
        self.recovery.revoke(self.human, ident)
        with self.assertRaises(Conflict):
            self.recovery.reconcile(self.a, ident, self.evidence)
        with self.assertRaises(Conflict):
            self.approve()
        ident = self.approve(request_key="new")
        self.admin.set_approver("t", "p", self.shared, "human", False, expected_revision=1)
        self.admin.set_approver("t", "p", self.shared, "human", True, expected_revision=2)
        with self.assertRaises(AccessDenied):
            self.recovery.reconcile(self.a, ident, self.evidence)

    def test_export_review_revoked_yields_quarantined_receipt(self):
        ident = self.approve()
        self.reviews.revoke(self.human, self.row["review_id"], expected_revision=1)
        result = self.recovery.reconcile(self.a, ident, self.evidence)
        self.assertEqual((result["state"], result["document_id"]), ("quarantined", "doc-1"))
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))

    def test_native_audit_failure_rolls_back_recovery(self):
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.approve()
        self.f.fail_audit = False
        ident = self.approve()
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.recovery.reconcile(self.a, ident, self.evidence)
        self.f.fail_audit = False
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "exporting")
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.meko_sync_receipts").fetchone()[0], 0)
        self.assertEqual(self.recovery.reconcile(self.a, ident, self.evidence)["state"], "active")

    def test_recovered_mapping_collision_can_append_revision_five(self):
        self.recovery.reconcile(self.a, self.approve(), self.evidence)
        second = self.second()
        self.stage(second)
        token = self.journal.claim(self.a, second["operation"])
        self.journal.accept_indexed(self.a, second["operation"], token, self.receipt(second))
        result = self.journal.status(self.a, self.op)
        self.assertEqual((result["state"], result["revision"]), ("collision", 5))
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))

    def test_competing_original_completion_invalidates_review(self):
        ident = self.approve()
        self.journal.accept_indexed(self.a, self.op, self.token, self.receipt())
        with self.assertRaises(Conflict):
            self.recovery.reconcile(self.a, ident, self.evidence)
        self.assertFalse(any("meko_recovery_" in sql for m in (*MIGRATIONS, *SUPPORTED_MIGRATIONS)
                             for sql in m.statements))
