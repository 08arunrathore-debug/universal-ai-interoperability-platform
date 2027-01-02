"""Synthetic independent Ed25519 signatures, no live provider evidence."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied
from platform_core.meko_evidence_attestation import (
    SignedEvidence, SignedMekoEvidenceVerifier, attestation_message, evidence_subject,
)
from platform_core.meko_sync import ExportScope, IndexedReceipt, DeletedReceipt, _hash
from platform_core.postgres_meko_recovery import RecoveryEvidence, PostgresMekoRecovery
from platform_core.postgres_meko_reconciliation import ReconciliationEvidence
import test_postgres_meko_recovery as fixtures


class SignedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.scope = ExportScope("t", "p", "ns", "pack", "http://127.0.0.1:1234/mcp",
                                 "worker", True, True)
        self.op, self.claim = _hash(b"op"), _hash(b"claim")
        self.evidence = RecoveryEvidence(IndexedReceipt(self.op, "pack", "doc", _hash(b"body"), True),
                                         _hash(b"fenced"), _hash(b"indexed"))
        self.fence, self.outcome = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.now = 1000

    def sign(self, subject, start=None, end=None):
        start = self.now if start is None else start
        end = start + 100 if end is None else end
        return SignedEvidence(subject, start, end,
            self.fence.sign(attestation_message(subject, "fence", start, end)),
            self.outcome.sign(attestation_message(subject, "outcome", start, end)))

    def compose(self, *records, **overrides):
        keys = dict(fence_public_key=self.fence.public_key().public_bytes_raw(),
                    outcome_public_key=self.outcome.public_key().public_bytes_raw())
        keys.update(overrides)
        return SignedMekoEvidenceVerifier(self.scope, records, **keys)

    def recovery_record(self):
        return self.sign(evidence_subject(self.scope, "recovery", (self.op, self.claim), self.evidence))

    def test_exact_claim_scope_and_positive_receipt(self):
        verifier = self.compose(self.recovery_record())
        with patch("platform_core.meko_evidence_attestation.time.time", return_value=self.now):
            self.assertTrue(verifier.verify_recovery(self.scope, self.op, self.claim, self.evidence))
            self.assertFalse(verifier.verify_recovery(self.scope, self.op, _hash(b"other"), self.evidence))
            self.assertFalse(verifier.verify_recovery(replace(self.scope, project="other"),
                                                     self.op, self.claim, self.evidence))
            self.assertFalse(verifier.verify_recovery(self.scope, self.op, self.claim, replace(
                self.evidence, receipt=replace(self.evidence.receipt, document_id="other"))))
            self.assertFalse(verifier.verify_recovery(self.scope, self.op, self.claim, replace(
                self.evidence, receipt=replace(self.evidence.receipt, indexed=False))))
            self.assertFalse(verifier.verify_recovery(self.scope, self.op, self.claim, replace(
                self.evidence, stopped_worker_hash=_hash(b"other"))))

    def test_independent_keys_signatures_expiry_and_inventory(self):
        record = self.recovery_record()
        with self.assertRaises(ValueError):
            self.compose(record, fence_public_key=self.outcome.public_key().public_bytes_raw())
        with self.assertRaises(ValueError):
            self.compose(record, record)
        with self.assertRaises(ValueError):
            self.sign(record.subject, end=self.now + 3601)
        for candidate in (replace(record, fence_signature=b"x"*64),
                          replace(record, outcome_signature=record.fence_signature),
                          replace(record, expires_at=record.expires_at+1)):
            with patch("platform_core.meko_evidence_attestation.time.time", return_value=self.now):
                self.assertFalse(self.compose(candidate).verify_recovery(
                    self.scope, self.op, self.claim, self.evidence))
        verifier = self.compose(record)
        for instant in (self.now-1, record.expires_at, record.expires_at+1):
            with patch("platform_core.meko_evidence_attestation.time.time", return_value=instant):
                self.assertFalse(verifier.verify_recovery(self.scope, self.op, self.claim, self.evidence))

    def test_reconciliation_exact_snapshot_and_kind(self):
        deletion = ReconciliationEvidence(_hash(b"fence"), _hash(b"outcome"),
                                           DeletedReceipt(self.op, "pack", "doc", True))
        collision = replace(deletion, receipt=None)
        snapshot = ("delete_uncertain", _hash(b"target"), "review", 4, self.claim, self.op, "pack", "doc")
        collision_snapshot = (((self.op, "collision", 3, None, _hash(b"payload")),),
                              ((self.op, _hash(b"owner"), "doc"),))
        records = [self.sign(evidence_subject(self.scope, "deletion", snapshot, deletion)),
                   self.sign(evidence_subject(self.scope, "collision", collision_snapshot, collision))]
        verifier = self.compose(*records)
        with patch("platform_core.meko_evidence_attestation.time.time", return_value=self.now):
            self.assertTrue(verifier.verify_reconciliation(self.scope, "deletion", snapshot, deletion))
            self.assertTrue(verifier.verify_reconciliation(self.scope, "collision", collision_snapshot, collision))
            self.assertFalse(verifier.verify_reconciliation(self.scope, "deletion", snapshot[:-1]+("wrong",), deletion))
            self.assertFalse(verifier.verify_reconciliation(self.scope, "collision", snapshot, collision))
            self.assertFalse(verifier.verify_reconciliation(self.scope, "deletion", snapshot, collision))

    def test_native_review_and_consumption_recheck_expiry(self):
        fixture = fixtures.RecoveryTests("test_interrupted_recovery_restart_and_old_claim_retired")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.scope = fixture.scope
        subject = evidence_subject(self.scope, "recovery", (
            fixture.op, _hash(fixture.token.encode())), fixture.evidence)
        record = self.sign(subject)
        verifier = self.compose(record)
        native = PostgresMekoRecovery(fixture.journal, verify_evidence=verifier.verify_recovery)
        with patch("platform_core.meko_evidence_attestation.time.time", return_value=self.now):
            preview = native.preview(fixture.human, fixture.op, fixture.evidence)
            review = native.review(fixture.human, fixture.op, expected_revision=2,
                expected_state="exporting", evidence=fixture.evidence, request_key="signed",
                consent=True, expected_preview_binding=preview["evidence_binding"])
        with patch("platform_core.meko_evidence_attestation.time.time", return_value=record.expires_at):
            with self.assertRaises(AccessDenied):
                native.reconcile(fixture.a, review, fixture.evidence)
        self.assertEqual(fixture.journal.status(fixture.a, fixture.op)["state"], "exporting")
        renewed = self.compose(self.sign(subject, start=record.expires_at))
        worker = PostgresMekoRecovery(fixture.journal, verify_evidence=renewed.verify_recovery)
        with patch("platform_core.meko_evidence_attestation.time.time", return_value=record.expires_at+1):
            self.assertEqual(worker.reconcile(fixture.a, review, fixture.evidence)["state"], "active")
