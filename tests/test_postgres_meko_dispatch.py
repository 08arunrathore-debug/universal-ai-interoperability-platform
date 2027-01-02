"""SQL-shaped native dispatch authorization tests, no network or provider."""
from dataclasses import replace
import json
import re
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_sync import _hash
from platform_core.postgres_meko import PostgresMekoAuthority
from platform_core.postgres_meko_deletion import PostgresMekoDeletion
from platform_core.postgres_meko_dispatch import DISPATCH_SCHEMA, PostgresMekoDispatchGate
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_meko_journal import PostgresMekoJournal
from platform_core.postgres_meko_review import PostgresMekoExportReviews
import test_postgres_meko_deletion as fixtures


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.DeletionTests("test_exact_review_restart_and_positive_receipt")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.journal = self.f.journal
        self.deletion = PostgresMekoDeletion(self.journal, verify_deleted=lambda *_: False)
        self.gate = PostgresMekoDispatchGate(self.journal, deletion=self.deletion)
        for statement in DISPATCH_SCHEMA:
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", statement.replace(' COLLATE "C"', ""))
            self.f.f.db.execute(sql.replace("REFERENCES uai_persistence.", "REFERENCES "))

    def export(self):
        self.f.stage()
        return self.journal.claim(self.f.a, self.f.op)

    def delete(self):
        self.f.retention_policy()
        self.f.quarantine()
        return self.deletion.claim(self.f.a, self.f.approve())

    def test_exact_export_is_read_only_and_redacted(self):
        claim = self.export()
        self.f.f.flags.clear()
        candidate = self.gate.prepare_export(self.f.a, self.f.op, claim)
        self.assertEqual(self.f.f.flags, [True])
        self.assertEqual(_hash(candidate.payload), self.f.row["payload_hash"])
        self.assertEqual(json.loads(candidate.payload)["operation"], self.f.op)
        self.assertNotIn("pinned text", repr(candidate))
        self.assertNotIn(claim, repr(candidate))
        self.assertTrue(self.gate.recheck_export(self.f.a, claim, candidate))
        for altered in (replace(candidate, payload=b"changed"), replace(candidate, payload=bytearray(candidate.payload)),
                        replace(candidate, revision=3),
                        replace(candidate, scope_binding="foreign")):
            with self.assertRaises(AccessDenied):
                self.gate.recheck_export(self.f.a, claim, altered)
        self.assertEqual(self.journal.status(self.f.a, self.f.op)["state"], "exporting")

    def test_wrong_principal_claim_and_disabled_dispatch(self):
        claim = self.export()
        for actor in (self.f.human, self.f.b, Principal("other", self.f.a.user_id)):
            with self.assertRaises(AccessDenied):
                self.gate.prepare_export(actor, self.f.op, claim)
        with self.assertRaises(Conflict):
            self.gate.prepare_export(self.f.a, self.f.op, "0"*64)
        disabled = PostgresMekoJournal(PostgresMekoExportReviews(PostgresMekoAuthority(
            self.f.store.database, replace(self.f.scope, dispatch_enabled=False))))
        with self.assertRaises(ValueError):
            PostgresMekoDispatchGate(disabled)
        with self.assertRaises(ValueError):
            PostgresMekoDispatchGate(self.journal, deletion=self.f.delete)

    def test_lost_datapack_reservation_fails_closed(self):
        claim = self.export()
        candidate = self.gate.prepare_export(self.f.a, self.f.op, claim)
        self.f.f.db.execute("UPDATE uai_persistence.meko_sync_scopes SET datapack_binding=?",
                            (_hash(b"changed reservation"),))
        with self.assertRaises(AccessDenied):
            self.gate.recheck_export(self.f.a, claim, candidate)

    def test_review_revoked_after_snapshot_and_claim_retired(self):
        claim = self.export()
        candidate = self.gate.prepare_export(self.f.a, self.f.op, claim)
        self.f.reviews.revoke(self.f.human, self.f.row["review_id"], expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.gate.recheck_export(self.f.a, claim, candidate)
        self.journal.mark_uncertain(self.f.a, self.f.op, claim)
        with self.assertRaises(Conflict):
            self.gate.recheck_export(self.f.a, claim, candidate)

    def test_reissued_worker_grant_fences_export(self):
        claim = self.export()
        candidate = self.gate.prepare_export(self.f.a, self.f.op, claim)
        self.f.admin.set_grant("t", "p", self.f.shared, "a", None, expected_revision=1)
        self.f.admin.set_grant("t", "p", self.f.shared, "a", "writer", expected_revision=2)
        with self.assertRaises(AccessDenied):
            self.gate.recheck_export(self.f.a, claim, candidate)

    def test_deletion_exact_document_and_retention_recheck(self):
        claim = self.delete()
        self.f.f.flags.clear()
        candidate = self.gate.prepare_delete(self.f.a, self.f.op, claim)
        self.assertEqual(self.f.f.flags, [True])
        self.assertEqual(candidate.document_id, "doc-1")
        self.assertNotIn("doc-1", repr(candidate))
        self.assertTrue(self.gate.recheck_delete(self.f.a, claim, candidate))
        with self.assertRaises(AccessDenied):
            self.gate.recheck_delete(self.f.a, claim, replace(candidate, document_id="other"))
        self.f.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        with self.assertRaises(AccessDenied):
            self.gate.recheck_delete(self.f.a, claim, candidate)
        self.f.f.db.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=3")
        with self.assertRaises(AccessDenied):
            self.gate.recheck_delete(self.f.a, claim, candidate)
        self.assertEqual(self.journal.status(self.f.a, self.f.op)["state"], "deleting")

    def test_deletion_revocation_and_uncertainty(self):
        claim = self.delete()
        candidate = self.gate.prepare_delete(self.f.a, self.f.op, claim)
        self.deletion.revoke(self.f.human, candidate.review_id)
        with self.assertRaises(AccessDenied):
            self.gate.recheck_delete(self.f.a, claim, candidate)
        self.deletion.mark_uncertain(self.f.a, self.f.op, claim)
        with self.assertRaises(Conflict):
            self.gate.recheck_delete(self.f.a, claim, candidate)
        with self.assertRaises(AccessDenied):
            PostgresMekoDispatchGate(self.journal).prepare_delete(self.f.a, self.f.op, claim)


    def intents(self):
        return self.f.f.db.execute("SELECT * FROM uai_persistence.meko_dispatch_intents").fetchall()

    def test_export_reservation_is_durable_and_redacted(self):
        claim = self.export()
        self.f.f.flags.clear()
        candidate = self.gate.reserve_export(self.f.a, self.f.op, claim)
        self.assertEqual(self.f.f.flags, [False])
        self.assertEqual(candidate.payload_hash, self.f.row["payload_hash"])
        self.assertEqual(len(self.intents()), 1)
        self.assertEqual(self.intents()[0][5:8], ("export", candidate.revision, _hash(claim.encode())))
        self.assertNotIn(claim, repr(self.intents()))
        self.assertNotIn("pinned text", repr(self.intents()))
        restarted = PostgresMekoDispatchGate(PostgresMekoJournal(self.f.reviews))
        with self.assertRaises(Conflict):
            restarted.reserve_export(self.f.a, self.f.op, claim)
        self.assertTrue(restarted.recheck_export(self.f.a, claim, candidate))

    def test_denied_claim_and_revoked_review_never_reserve(self):
        claim = self.export()
        with self.assertRaises(AccessDenied):
            self.gate.reserve_export(self.f.human, self.f.op, claim)
        with self.assertRaises(Conflict):
            self.gate.reserve_export(self.f.a, self.f.op, "0"*64)
        self.f.reviews.revoke(self.f.human, self.f.row["review_id"], expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.gate.reserve_export(self.f.a, self.f.op, claim)
        self.assertEqual(self.intents(), [])

    def test_independent_export_and_deletion_reservations(self):
        token = self.export()
        self.gate.reserve_export(self.f.a, self.f.op, token)
        self.journal.accept_indexed(self.f.a, self.f.op, token, self.f.receipt())
        self.f.retention_policy()
        self.deletion.quarantine(self.f.human, self.f.op, expected_revision=3)
        claim = self.deletion.claim(self.f.a, self.f.approve())
        target = self.gate.reserve_delete(self.f.a, self.f.op, claim)
        self.assertEqual(target.document_id, "doc-1")
        self.assertEqual({row[5] for row in self.intents()}, {"export", "delete"})
        self.assertNotIn("doc-1", repr(self.intents()))
        self.assertNotIn(claim, repr(self.intents()))
        with self.assertRaises(Conflict):
            self.gate.reserve_delete(self.f.a, self.f.op, claim)

    def test_deletion_hold_denies_reservation(self):
        claim = self.delete()
        self.f.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        with self.assertRaises(AccessDenied):
            self.gate.reserve_delete(self.f.a, self.f.op, claim)
        self.assertEqual(self.intents(), [])

    def test_failed_commit_releases_no_candidate(self):
        claim = self.export()
        self.f.f.commit_failure = "08006"
        try:
            with self.assertRaises(PersistenceError):
                self.gate.reserve_export(self.f.a, self.f.op, claim)
        finally:
            self.f.f.commit_failure = None
        self.assertEqual(self.intents(), [])

    def test_missing_schema_fails_closed(self):
        claim = self.export()
        self.f.f.db.execute("DROP TABLE uai_persistence.meko_dispatch_intents")
        with self.assertRaises(PersistenceError):
            self.gate.reserve_export(self.f.a, self.f.op, claim)


    def test_wire_checkpoint_requires_exact_intent_and_order(self):
        claim = self.export()
        candidate = self.gate.prepare_export(self.f.a, self.f.op, claim)
        digest = _hash(b"contract")
        def record(phase, detail=digest, target=candidate):
            return self.gate.record_wire_step(self.f.a, claim, target, "export", phase, detail)
        with self.assertRaises(AccessDenied):
            record("prepare_started")
        self.gate.reserve_export(self.f.a, self.f.op, claim)
        with self.assertRaises(Conflict):
            record("post_started")
        with self.assertRaises(AccessDenied):
            record("prepare_started", target=replace(candidate, payload=b"changed"))
        record("prepare_started")
        with self.assertRaises(Conflict):
            record("prepare_started")
        key_hash = _hash(b"key")
        record("upload_identified", key_hash)
        with self.assertRaises(AccessDenied):
            record("post_started", _hash(b"other key"))
        record("post_started", key_hash)
        self.assertEqual(len(self.gate.wire_progress(self.f.human, self.f.op, "export")["checkpoints"]), 3)

    def test_checkpoint_history_read_only_and_scoped(self):
        claim = self.export()
        candidate = self.gate.reserve_export(self.f.a, self.f.op, claim)
        self.gate.record_wire_step(self.f.a, claim, candidate, "export", "prepare_started", _hash(b"contract"))
        self.journal.mark_uncertain(self.f.a, self.f.op, claim)
        restarted = PostgresMekoDispatchGate(PostgresMekoJournal(self.f.reviews))
        self.f.f.flags.clear()
        info = restarted.wire_progress(self.f.human, self.f.op, "export")
        self.assertEqual(self.f.f.flags, [True])
        self.assertEqual(info["state"], "uncertain")
        self.assertEqual(info["checkpoints"], (("prepare_started", _hash(b"contract")),))
        self.assertNotIn(claim, repr(info))
        for actor in (self.f.a, self.f.b, Principal("other", self.f.human.user_id)):
            with self.assertRaises(AccessDenied):
                restarted.wire_progress(actor, self.f.op, "export")
        with self.assertRaises(AccessDenied):
            restarted.wire_progress(self.f.human, self.f.op, "delete")
        with self.assertRaises(Conflict):
            self.gate.record_wire_step(self.f.a, claim, candidate, "export", "upload_identified", _hash(b"key"))

    def test_corrupt_wire_history_fails_closed(self):
        claim = self.export()
        candidate = self.gate.reserve_export(self.f.a, self.f.op, claim)
        self.gate.record_wire_step(self.f.a, claim, candidate, "export", "prepare_started", _hash(b"contract"))
        self.f.f.db.execute("UPDATE uai_persistence.meko_wire_checkpoints SET phase=2")
        with self.assertRaises(AccessDenied):
            self.gate.wire_progress(self.f.human, self.f.op, "export")
        with self.assertRaises(AccessDenied):
            self.gate.record_wire_step(self.f.a, claim, candidate, "export", "upload_identified", _hash(b"key"))
