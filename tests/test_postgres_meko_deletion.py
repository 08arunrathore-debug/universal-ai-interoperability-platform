"""SQL-shaped retention and deletion candidate tests, not live provider evidence."""
from dataclasses import replace
import re
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_sync import DeletedReceipt, _hash
from platform_core.postgres_meko_deletion import DELETE_SCHEMA, PostgresMekoDeletion
from platform_core.postgres_meko_journal import PostgresMekoJournal
from platform_core.postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS
from platform_core.postgres_persistence import PersistenceError
import test_postgres_meko_journal as fixtures


class DeletionTests(unittest.TestCase):
    request = fixtures.JournalTests.request
    decide = fixtures.JournalTests.decide
    review = fixtures.JournalTests.review
    stage = fixtures.JournalTests.stage
    second = fixtures.JournalTests.second
    receipt = fixtures.JournalTests.receipt
    config_for = fixtures.JournalTests.config_for

    def setUp(self):
        fixtures.JournalTests.setUp(self)
        self.f.db.execute("ALTER TABLE uai_persistence.project_retention ADD COLUMN revision")
        for statement in DELETE_SCHEMA:
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", statement.replace(' COLLATE "C"', ""))
            self.f.db.execute(sql.replace("REFERENCES uai_persistence.", "REFERENCES "))
        self.op = self.row["operation"]
        self.verified = True
        self.delete = self.compose()

    def compose(self):
        def verifier(scope, operation, claim_hash, receipt, evidence_hash):
            return (self.verified and scope == self.scope and operation == self.op
                    and claim_hash == _hash(self.token.encode()) and receipt == self.deleted_receipt()
                    and evidence_hash == _hash(b"confirmed"))
        return PostgresMekoDeletion(PostgresMekoJournal(self.reviews), verify_deleted=verifier)

    def retention_policy(self, hold=0):
        self.f.db.execute("INSERT INTO uai_persistence.project_retention "
                          "(tenant_id,project_id,hold,revision) VALUES ('t','p',?,1)", (hold,))

    def activate(self):
        self.stage()
        token = self.journal.claim(self.a, self.op)
        return self.journal.accept_indexed(self.a, self.op, token, self.receipt())

    def quarantine(self):
        row = self.activate()
        return self.delete.quarantine(self.human, self.op, expected_revision=row["revision"])

    def approve(self, **kwargs):
        args = dict(expected_revision=4, expected_document_id="doc-1", request_key="delete", consent=True)
        args.update(kwargs)
        return self.delete.review(self.human, self.op, **args)

    def deleted_receipt(self):
        return DeletedReceipt(self.op, self.scope.datapack, "doc-1", True)

    def finish(self, service=None, receipt=None, **kwargs):
        return (service or self.delete).accept_deleted(self.a, self.op, self.token,
            receipt or self.deleted_receipt(), evidence_hash=kwargs.get("evidence_hash", _hash(b"confirmed")))

    def test_sweep_revoked_queued_and_expired_active_without_purge(self):
        self.retention_policy(hold=1)
        self.activate()
        second = self.second()
        self.stage(second)
        self.reviews.revoke(self.human, second["review_id"], expected_revision=1)
        self.retention.configure("t", "p", self.private, self.record["knowledge_id"], days=1, expected_revision=0)
        self.f.db.execute("UPDATE uai_persistence.knowledge_retention SET expires_at=1")
        preview = self.delete.sweep(self.human)
        self.assertEqual(preview["quarantined"], 0)
        self.assertEqual({r["disposition"] for r in preview["items"]},
                         {"no_verified_document", "retention_policy_blocks_delete"})
        actual = self.delete.sweep(self.human, execute=True)
        self.assertEqual(actual["quarantined"], 2)
        self.assertEqual(self.delete.sweep(self.human, execute=True)["quarantined"], 0)
        self.assertEqual(self.journal.status(self.a, second["operation"])["document_id"], None)
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        self.assertGreater(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_revisions").fetchone()[0], 0)

    def test_hold_missing_and_reissued_policy_prevents_claim(self):
        self.quarantine()
        with self.assertRaises(AccessDenied):
            self.approve()
        self.retention_policy(hold=1)
        with self.assertRaises(AccessDenied):
            self.approve()
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=2")
        ident = self.approve()
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=3")
        with self.assertRaises(AccessDenied):
            self.delete.claim(self.a, ident)
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=4")
        with self.assertRaises(AccessDenied):
            self.delete.claim(self.a, ident)

    def test_exact_review_restart_and_positive_receipt(self):
        self.retention_policy()
        self.quarantine()
        ident = self.approve()
        self.assertEqual(ident, self.approve())
        self.token = self.delete.claim(self.a, ident)
        restarted = self.compose()
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        with self.assertRaises(Conflict):
            restarted.claim(self.a, ident)
        result = self.finish(restarted)
        self.assertEqual((result["state"], result["revision"], result["document_id"]), ("deleted", 6, "doc-1"))
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        with self.assertRaises(Conflict):
            self.finish()
        self.assertNotIn(self.token, repr(self.f.db.execute("SELECT * FROM uai_persistence.meko_sync_events").fetchall()))

    def test_worker_denial_wrong_doc_revocation_and_stale_grant(self):
        self.retention_policy()
        self.quarantine()
        for actor in (self.a, self.b, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                self.delete.review(actor, self.op, expected_revision=4, expected_document_id="doc-1",
                                   request_key="wrong", consent=True)
        with self.assertRaises(Conflict):
            self.approve(expected_document_id="wrong")
        with self.assertRaises(AccessDenied):
            self.approve(consent=False)
        ident = self.approve()
        self.delete.revoke(self.human, ident)
        with self.assertRaises(AccessDenied):
            self.delete.claim(self.a, ident)
        ident = self.approve(request_key="new")
        self.admin.set_approver("t", "p", self.shared, "human", False, expected_revision=1)
        self.admin.set_approver("t", "p", self.shared, "human", True, expected_revision=2)
        with self.assertRaises(AccessDenied):
            self.delete.claim(self.a, ident)

    def test_hold_after_claim_and_uncertain_blocks_scope(self):
        self.retention_policy()
        self.quarantine()
        self.token = self.delete.claim(self.a, self.approve())
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        with self.assertRaises(AccessDenied):
            self.finish()
        self.delete.mark_uncertain(self.a, self.op, self.token)
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "delete_uncertain")
        row = self.second()
        self.stage(row)
        with self.assertRaises(Conflict):
            self.journal.claim(self.a, row["operation"])
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))

    def test_malformed_receipt_and_verifier_fail_closed(self):
        self.retention_policy()
        self.quarantine()
        self.token = self.delete.claim(self.a, self.approve())
        for receipt in (replace(self.deleted_receipt(), deleted=1),
                        replace(self.deleted_receipt(), document_id="other")):
            with self.assertRaises(AccessDenied):
                self.finish(receipt=receipt)
        self.verified = False
        with self.assertRaises(AccessDenied):
            self.finish()
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "deleting")

    def test_audit_failure_rolls_back_and_outage_aborts_sweep(self):
        self.retention_policy()
        self.quarantine()
        ident = self.approve()
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.delete.claim(self.a, ident)
        self.f.fail_audit = False
        self.token = self.delete.claim(self.a, ident)
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.finish()
        self.f.fail_audit = False
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "deleting")
        self.assertEqual(self.finish()["state"], "deleted")
        self.f.failure = ("meko_sync_operations", "08006")
        with self.assertRaises(PersistenceError):
            self.delete.sweep(self.human, execute=True)

    def test_deleted_document_id_stays_reserved_and_schema_unactivated(self):
        self.retention_policy()
        self.quarantine()
        self.token = self.delete.claim(self.a, self.approve())
        self.finish()
        second = self.second()
        self.stage(second)
        token = self.journal.claim(self.a, second["operation"])
        self.assertEqual(self.journal.accept_indexed(self.a, second["operation"], token,
                                                      self.receipt(second))["state"], "collision")
        self.assertEqual(self.journal.status(self.a, self.op)["state"], "deleted")
        self.assertFalse(any("meko_delete_" in sql for m in (*MIGRATIONS, *SUPPORTED_MIGRATIONS)
                             for sql in m.statements))
