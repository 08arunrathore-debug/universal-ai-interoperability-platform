"""SQL-shaped native journal tests, not real PostgreSQL/provider evidence."""
from dataclasses import replace
import re
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_provider import MekoDocument
from platform_core.meko_sync import IndexedReceipt
from platform_core.postgres_meko import PostgresMekoAuthority
from platform_core.postgres_meko_journal import JOURNAL_SCHEMA, PostgresMekoJournal
from platform_core.postgres_meko_review import PostgresMekoExportReviews
from platform_core.postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS
from platform_core.postgres_persistence import PersistenceError
import test_postgres_meko_review as fixtures


class JournalTests(unittest.TestCase):
    def setUp(self):
        fixtures.ExportReviewTests.setUp(self)
        fixtures.ExportReviewTests.compose(self)
        for statement in JOURNAL_SCHEMA:
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", statement.replace(' COLLATE "C"', ""))
            self.f.db.execute(sql.replace("REFERENCES uai_persistence.", "REFERENCES "))
        self.scope = replace(self.scope, dispatch_enabled=True)
        self.reviews = PostgresMekoExportReviews(PostgresMekoAuthority(self.store.database, self.scope))
        self.journal = PostgresMekoJournal(self.reviews)
        self.row = self.review(self.ident, "first")

    request = fixtures.ExportReviewTests.request
    decide = fixtures.ExportReviewTests.decide

    def review(self, ident, key, reviews=None):
        reviews = reviews or self.reviews
        preview = reviews.authority.preview_export(self.human, ident)
        review_id = reviews.review_export(self.human, ident, expected_payload_hash=preview["payload_hash"],
                                          request_key=key, consent=True)
        return {**preview, "review_id": review_id}

    def second(self):
        source = self.store.publish(self.a, "p", self.private, "Second", "Second synthetic rule", "second")
        request = self.prom.request_promotion(self.a, "p", self.private, source["knowledge_id"], 1,
                                              self.shared, "second")
        return self.review(self.decide(request)["promotion_id"], "second")

    def stage(self, row=None):
        return self.journal.stage(self.a, (row or self.row)["review_id"])

    def receipt(self, row=None, doc="doc-1"):
        row = row or self.row
        return IndexedReceipt(row["operation"], self.scope.datapack, doc, row["payload_hash"], True)

    def config_for(self, row=None, doc="doc-1"):
        row = row or self.row
        return replace(self.config, documents=(MekoDocument(doc, row["knowledge_id"], 1,
                       row["content_hash"], row["promotion_binding"]),))

    def test_restart_stage_claim_receipt_and_live_mapping(self):
        staged = self.stage()
        self.assertEqual(staged["state"], "queued")
        self.assertEqual(self.stage(), staged)
        op = staged["operation"]
        config = self.config_for()
        self.assertFalse(self.journal.mapping_guard(config, self.b))
        token = self.journal.claim(self.a, op)
        restarted = PostgresMekoJournal(self.reviews)
        self.assertEqual(restarted.status(self.a, op)["state"], "exporting")
        self.assertNotIn("claim_hash", restarted.status(self.a, op))
        self.assertNotIn(token, repr(self.f.db.execute("SELECT * FROM uai_persistence.meko_sync_events").fetchall()))
        with self.assertRaises(Conflict):
            restarted.claim(self.a, op)
        with self.assertRaises(Conflict):
            restarted.accept_indexed(self.a, op, "0"*64, self.receipt())
        active = restarted.accept_indexed(self.a, op, token, self.receipt())
        self.assertEqual((active["state"], active["revision"], active["document_id"]), ("active", 3, "doc-1"))
        self.assertTrue(restarted.mapping_guard(config, self.b))
        self.assertFalse(restarted.mapping_guard(config, Principal("other", "b")))
        self.assertFalse(restarted.mapping_guard(self.config_for(doc="forged"), self.b))
        with self.assertRaises(Conflict):
            restarted.accept_indexed(self.a, op, token, self.receipt())
        self.reviews.revoke(self.human, self.row["review_id"], expected_revision=1)
        self.assertFalse(restarted.mapping_guard(config, self.b))

    def test_scope_and_independent_worker_claim_opt_in(self):
        for actor in (self.b, self.human, Principal("other", "a")):
            with self.assertRaises(AccessDenied):
                self.journal.stage(actor, self.row["review_id"])
        self.stage()
        disabled = PostgresMekoJournal(PostgresMekoExportReviews(
            PostgresMekoAuthority(self.store.database, replace(self.scope, dispatch_enabled=False))))
        with self.assertRaises(AccessDenied):
            disabled.claim(self.a, self.row["operation"])
        foreign = PostgresMekoExportReviews(PostgresMekoAuthority(self.store.database,
                                                                replace(self.scope, worker="b")))
        foreign_row = self.review(self.ident, "foreign", foreign)
        with self.assertRaises(AccessDenied):
            PostgresMekoJournal(foreign).stage(self.b, foreign_row["review_id"])
        foreign = PostgresMekoExportReviews(PostgresMekoAuthority(self.store.database,
                                                                replace(self.scope, datapack="other")))
        with self.assertRaises(AccessDenied):
            PostgresMekoJournal(foreign).status(self.a, self.row["operation"])

    def test_uncertainty_blocks_pack_and_no_blind_reclaim(self):
        self.stage()
        second = self.second()
        self.stage(second)
        token = self.journal.claim(self.a, self.row["operation"])
        with self.assertRaises(Conflict):
            self.journal.claim(self.a, second["operation"])
        self.journal.mark_uncertain(self.a, self.row["operation"], token)
        for row in (self.row, second):
            with self.assertRaises(Conflict):
                self.journal.claim(self.a, row["operation"])
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        with self.assertRaises(Conflict):
            self.journal.accept_indexed(self.a, self.row["operation"], token, self.receipt())

    def test_receipt_collision_denies_both_and_fences_pack(self):
        self.stage()
        token = self.journal.claim(self.a, self.row["operation"])
        self.journal.accept_indexed(self.a, self.row["operation"], token, self.receipt())
        second = self.second()
        self.stage(second)
        token = self.journal.claim(self.a, second["operation"])
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        collided = self.journal.accept_indexed(self.a, second["operation"], token, self.receipt(second))
        self.assertEqual(collided["state"], "collision")
        self.assertEqual(self.journal.status(self.a, self.row["operation"])["state"], "collision")
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        self.assertFalse(self.journal.mapping_guard(self.config_for(second), self.b))

    def test_bound_receipt_and_revoked_review_quarantines(self):
        self.stage()
        op = self.row["operation"]
        token = self.journal.claim(self.a, op)
        receipt = self.receipt()
        for invalid in (replace(receipt, datapack="other"), replace(receipt, indexed=1),
                        replace(receipt, operation="bad"), replace(receipt, payload_hash="sha256:"+"0"*64)):
            with self.assertRaises(AccessDenied):
                self.journal.accept_indexed(self.a, op, token, invalid)
        self.reviews.revoke(self.human, self.row["review_id"], expected_revision=1)
        self.assertEqual(self.journal.accept_indexed(self.a, op, token, receipt)["state"], "quarantined")
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))

    def test_atomic_audit_rollback_and_outage(self):
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.stage()
        self.f.fail_audit = False
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.meko_sync_scopes").fetchone()[0], 0)
        self.stage()
        op = self.row["operation"]
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.journal.claim(self.a, op)
        self.f.fail_audit = False
        token = self.journal.claim(self.a, op)
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.journal.accept_indexed(self.a, op, token, self.receipt())
        self.f.fail_audit = False
        self.assertEqual(self.journal.status(self.a, op)["state"], "exporting")
        self.journal.accept_indexed(self.a, op, token, self.receipt())
        self.f.failure = ("meko_sync_receipts", "08006")
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
        self.f.failure = None
        self.assertTrue(self.journal.mapping_guard(self.config_for(), self.b))

    def test_conflicting_review_and_unactivated_schema(self):
        self.stage()
        new = self.review(self.ident, "another")
        with self.assertRaises(Conflict):
            self.stage(new)
        self.assertFalse(any("meko_sync_" in sql for m in (*MIGRATIONS, *SUPPORTED_MIGRATIONS)
                             for sql in m.statements))
        records = self.f.db.execute("SELECT * FROM uai_persistence.meko_sync_operations").fetchall()
        self.assertNotIn("pinned text", repr(records))
        self.assertNotIn("first", repr(records))

    def test_corrupt_history_denies_mapping(self):
        self.stage()
        token = self.journal.claim(self.a, self.row["operation"])
        self.journal.accept_indexed(self.a, self.row["operation"], token, self.receipt())
        self.f.db.execute("DELETE FROM uai_persistence.meko_sync_events WHERE revision=2")
        self.assertFalse(self.journal.mapping_guard(self.config_for(), self.b))
