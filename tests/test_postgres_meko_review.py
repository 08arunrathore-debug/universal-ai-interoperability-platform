"""Candidate review persistence using SQL-shaped native promotion fixtures.

No real PostgreSQL server, migration activation, or provider calls.
"""
from dataclasses import replace
import re
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.postgres_meko import PostgresMekoAuthority
from platform_core.postgres_meko_review import PostgresMekoExportReviews, REVIEW_SCHEMA
from platform_core.postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS
from platform_core.postgres_persistence import PersistenceError
import test_postgres_meko as fixtures


class ExportReviewTests(unittest.TestCase):
    setUp = fixtures.PostgresMekoTests.setUp
    request = fixtures.PostgresMekoTests.request
    decide = fixtures.PostgresMekoTests.decide
    expire = fixtures.PostgresMekoTests.expire

    def compose(self):
        # SQLite-backed SQL-shaped fixture only. PostgreSQL regex/collation
        # syntax is not exercised here; retain actual PK/unique/FK constraints.
        for statement in REVIEW_SCHEMA:
            sql = statement.replace(' COLLATE "C"', "")
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", sql)
            sql = sql.replace("REFERENCES uai_persistence.", "REFERENCES ")
            self.f.db.execute(sql)
        return PostgresMekoExportReviews(self.authority)

    def issue(self, review, **overrides):
        preview = self.authority.preview_export(self.human, self.ident)
        args = dict(expected_payload_hash=preview["payload_hash"], request_key="request-1", consent=True)
        args.update(overrides)
        ident = review.review_export(self.human, self.ident, **args)
        return {**preview, "review_id": ident, "reviewer": self.human.user_id}

    def events(self):
        return self.f.db.execute("""SELECT actor_id,operation,resource_id,resource_version
            FROM uai_persistence.knowledge_audit WHERE operation LIKE 'meko.review.%'
            ORDER BY resource_version""").fetchall()

    def test_append_only_review_restart_idempotence_and_exact_callback(self):
        review = self.compose()
        row = self.issue(review)
        restarted = PostgresMekoExportReviews(self.authority)
        self.assertEqual(self.issue(restarted), row)
        self.assertTrue(restarted.authorize_export(self.scope, row))
        self.assertEqual(self.events(), [("human", "meko.review.export", row["review_id"], 1)])
        for key, value in (("review_id", "forged"), ("reviewer", "a"),
                           ("operation", "sha256:"+"0"*64), ("payload_hash", "sha256:"+"1"*64),
                           ("knowledge_id", "wrong"), ("content_hash", "sha256:"+"2"*64),
                           ("promotion_binding", "sha256:"+"3"*64)):
            self.assertFalse(restarted.authorize_export(self.scope, {**row, key: value}))
        self.assertFalse(restarted.authorize_export(replace(self.scope, datapack="other"), row))
        other = PostgresMekoExportReviews(PostgresMekoAuthority(self.store.database,
                                                                replace(self.scope, datapack="other")))
        self.assertFalse(other.authorize_export(other.scope, row))
        persisted = self.f.db.execute("SELECT * FROM uai_persistence.meko_export_reviews").fetchall()
        self.assertNotIn("pinned text", repr(persisted))
        self.assertNotIn("request-1", repr(persisted))

    def test_independent_consent_and_stale_preview(self):
        review = self.compose()
        preview = self.authority.preview_export(self.human, self.ident)
        for actor in (self.a, self.b, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                review.review_export(actor, self.ident, expected_payload_hash=preview["payload_hash"],
                                     request_key="forbidden", consent=True)
        with self.assertRaises(AccessDenied):
            self.issue(review, consent=False)
        with self.assertRaises(Conflict):
            self.issue(review, expected_payload_hash="sha256:"+"0"*64)
        self.assertEqual(self.events(), [])

    def test_terminal_revocation_and_no_replay(self):
        review = self.compose()
        row = self.issue(review)
        with self.assertRaises(AccessDenied):
            review.revoke(self.a, row["review_id"], expected_revision=1)
        with self.assertRaises(Conflict):
            review.revoke(self.human, row["review_id"], expected_revision=2)
        review.revoke(self.human, row["review_id"], expected_revision=1)
        self.assertFalse(review.authorize_export(self.scope, row))
        with self.assertRaises(Conflict):
            self.issue(review)
        with self.assertRaises(Conflict):
            review.revoke(self.human, row["review_id"], expected_revision=1)
        self.assertEqual(self.events(), [("human", "meko.review.export", row["review_id"], 1),
                                         ("human", "meko.review.revoked", row["review_id"], 2)])
        new = self.issue(review, request_key="request-2")
        self.assertTrue(review.authorize_export(self.scope, new))
        self.assertFalse(review.authorize_export(self.scope, row))

    def test_native_approver_and_worker_grant_regrant_invalidates_review(self):
        review = self.compose()
        row = self.issue(review)
        self.admin.set_approver("t", "p", self.shared, "human", False, expected_revision=1)
        self.admin.set_approver("t", "p", self.shared, "human", True, expected_revision=2)
        self.assertFalse(review.authorize_export(self.scope, row))
        with self.assertRaises(Conflict):
            self.issue(review)
        row = self.issue(review, request_key="fresh")
        self.admin.set_grant("t", "p", self.shared, "a", None, expected_revision=1)
        self.admin.set_grant("t", "p", self.shared, "a", "writer", expected_revision=2)
        self.assertFalse(review.authorize_export(self.scope, row))

    def test_native_promotion_revocation_and_expiry(self):
        review = self.compose()
        row = self.issue(review)
        self.expire()
        self.assertFalse(review.authorize_export(self.scope, row))
        # Even a denied/expired source can still have its historical egress
        # review revoked by an authorized current human.
        review.revoke(self.human, row["review_id"], expected_revision=1)
        self.assertFalse(review.authorize_export(self.scope, row))

    def test_audit_failure_rolls_back_issuance_and_revocation(self):
        review = self.compose()
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.issue(review)
        self.f.fail_audit = False
        self.assertEqual(self.f.db.execute("SELECT COUNT(*) FROM uai_persistence.meko_export_reviews").fetchone()[0], 0)
        row = self.issue(review)
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            review.revoke(self.human, row["review_id"], expected_revision=1)
        self.f.fail_audit = False
        self.assertTrue(review.authorize_export(self.scope, row))
        self.assertEqual(len(self.events()), 1)

    def test_storage_outage_fails_closed_and_candidate_not_activated(self):
        review = self.compose()
        row = self.issue(review)
        self.f.failure = ("meko_export_reviews", "08006")
        self.assertFalse(review.authorize_export(self.scope, row))
        self.f.failure = None
        self.assertTrue(review.authorize_export(self.scope, row))
        self.assertFalse(any("meko_export_reviews" in statement
                             for migration in (*MIGRATIONS, *SUPPORTED_MIGRATIONS)
                             for statement in migration.statements))

    def test_request_key_reuse_must_match_promotion(self):
        review = self.compose()
        self.issue(review)
        second = self.store.publish(self.a, "p", self.private, "Second", "Other public rule", "second")
        req = self.prom.request_promotion(self.a, "p", self.private, second["knowledge_id"], 1, self.shared, "second")
        approved = self.decide(req)
        preview = self.authority.preview_export(self.human, approved["promotion_id"])
        with self.assertRaises(Conflict):
            review.review_export(self.human, approved["promotion_id"],
                                 expected_payload_hash=preview["payload_hash"], request_key="request-1", consent=True)

    def test_promoted_source_revoked_and_scope_revocation_isolated(self):
        review = self.compose()
        row = self.issue(review)
        foreign = PostgresMekoExportReviews(PostgresMekoAuthority(self.store.database,
                                                                  replace(self.scope, datapack="second-pack")))
        with self.assertRaises(Conflict):
            foreign.revoke(self.human, row["review_id"], expected_revision=1)
        self.assertTrue(review.authorize_export(self.scope, row))
        self.prom.revoke_promotion(self.a, "p", self.shared, self.ident, expected_revision=2)
        self.assertFalse(review.authorize_export(self.scope, row))
        review.revoke(self.human, row["review_id"], expected_revision=1)
