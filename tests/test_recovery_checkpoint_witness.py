"""Real SQLite and Ed25519 tests for independent checkpoint publication."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from platform_core.postgres_recovery_acceptance import AcceptancePolicy
from platform_core.postgres_recovery_readiness import RecoveryObjectives
from platform_core.recovery_acceptance_ledger import AcceptanceLedger, initialize_ledger
from platform_core.recovery_ledger_checkpoints import (
    SignedCheckpoint, capture_baseline, capture_successor,
)
from platform_core.recovery_checkpoint_witness import (
    CheckpointWitness, initialize_witness, publish_verified,
)
from platform_core.recovery import RecoveryError


class WitnessTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root=Path(temporary.name)
        (root/"operator").mkdir(mode=0o700)
        (root/"witness").mkdir(mode=0o700)
        self.ledger=initialize_ledger(root/"operator"/"ledger.sqlite")
        self.path=root/"witness"/"checkpoint.sqlite"
        self.time=datetime(2026,12,13,9,tzinfo=timezone.utc)
        self.signer=Ed25519PrivateKey.generate()
        self.key=self.public(self.signer)
        self.id="a"*64
        self.baseline=self.sign(capture_baseline(self.ledger,ledger_id=self.id,now=self.time,consent=True))
        self.trust={"ledger_id":self.id,"public_key":self.key,
                    "expected_baseline_digest":self.baseline.fingerprint()}
        self.witness=initialize_witness(self.path,self.baseline,**self.trust,consent=True)
        self.template=AcceptancePolicy(
            challenge="b"*64,source_database="source",target_database="target",
            archive_digest="c"*64,manifest_digest="d"*64,
            objectives=RecoveryObjectives(120,60),operator="operator",reviewer="reviewer",
            operator_key=self.public(Ed25519PrivateKey.generate()),
            reviewer_key=self.public(Ed25519PrivateKey.generate()),
            valid_from=self.time,valid_until=self.at(3600))

    def at(self,seconds):
        return self.time+timedelta(seconds=seconds)

    @staticmethod
    def public(key):
        return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

    def sign(self,checkpoint):
        return SignedCheckpoint(checkpoint,self.signer.sign(checkpoint.payload()))

    def propose(self,prior,seconds):
        return self.sign(capture_successor(
            self.ledger,prior,ledger_id=self.id,public_key=self.key,
            expected_previous_digest=prior.fingerprint(),now=self.at(seconds)))

    def mutate(self,prior=None,seconds=1):
        prior=prior or self.baseline
        writer=self.witness.open_guarded(self.ledger,minimum_digest=prior.fingerprint())
        writer.issue(self.template,now=self.at(seconds),consent=True)
        return self.propose(prior,seconds+1)

    def publish(self,successor,prior=None):
        return publish_verified(self.witness,self.ledger,successor,
            expected_previous_digest=(prior or self.baseline).fingerprint(),consent=True)

    def test_persistent_verified_publication_and_idempotent_repeat(self):
        self.assertEqual(self.path.stat().st_mode&0o777,0o600)
        proposal=self.mutate()
        self.assertEqual(self.witness.publication_status(proposal,
            expected_previous_digest=self.baseline.fingerprint())["state"],"not_published")
        report=self.publish(proposal)
        self.assertTrue(report["witness_published"])
        self.assertFalse(report["cross_store_atomic"])
        self.assertFalse(report["activation_allowed"])
        reopened=CheckpointWitness(self.path,**self.trust)
        self.assertEqual(reopened.latest(),proposal)
        self.assertEqual(reopened.publish(proposal,
            expected_previous_digest=self.baseline.fingerprint(),consent=True),proposal)
        next_proposal=self.mutate(proposal,3)
        self.publish(next_proposal,proposal)
        self.assertEqual(reopened.publication_status(proposal,
            expected_previous_digest=self.baseline.fingerprint())["state"],"published_historical")

    def test_competing_valid_successors_have_exactly_one_winner(self):
        proposal=self.mutate()
        alternate=self.sign(replace(proposal.checkpoint,observed_at=self.at(3)))
        def attempt(item):
            try:
                return CheckpointWitness(self.path,**self.trust).publish(item,
                    expected_previous_digest=self.baseline.fingerprint(),consent=True)
            except RecoveryError as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(attempt,(proposal,alternate)))
        winners=[item for item in results if isinstance(item,SignedCheckpoint)]
        self.assertEqual(len(winners),1)
        self.assertIn("checkpoint witness compare-and-swap conflict",results)
        self.assertEqual(self.witness.latest(),winners[0])
        loser=alternate if winners[0]==proposal else proposal
        self.assertEqual(self.witness.publication_status(loser,
            expected_previous_digest=self.baseline.fingerprint())["state"],"conflict")

    def test_uncertain_publication_inspection_before_and_after_commit(self):
        proposal=self.mutate()
        pin=self.baseline.fingerprint()
        with patch("platform_core.recovery_checkpoint_witness._insert",
                   side_effect=RuntimeError("fixture private failure")):
            with self.assertRaises(RecoveryError) as caught:
                self.publish(proposal)
            self.assertNotIn("fixture private",str(caught.exception))
        self.assertEqual(self.witness.publication_status(proposal,
            expected_previous_digest=pin)["state"],"not_published")
        original=self.witness.publish
        def committed_then_failed(*args,**kwargs):
            original(*args,**kwargs)
            raise RecoveryError("fixture lost acknowledgement")
        with patch.object(self.witness,"publish",side_effect=committed_then_failed):
            with self.assertRaisesRegex(RecoveryError,"lost acknowledgement"):
                self.publish(proposal)
        self.assertEqual(self.witness.publication_status(proposal,
            expected_previous_digest=pin)["state"],"published_current")
        self.assertTrue(self.publish(proposal)["checkpoint_verified"])

    def test_rollback_of_ledger_or_witness_detected(self):
        older_ledger=self.ledger.path.read_bytes()
        older_witness=self.path.read_bytes()
        proposal=self.mutate()
        self.publish(proposal)
        self.ledger.path.write_bytes(older_ledger)
        with self.assertRaisesRegex(RecoveryError,"differs from independently anchored"):
            self.witness.open_guarded(self.ledger)
        self.path.write_bytes(older_witness)
        with self.assertRaisesRegex(RecoveryError,"rolled back or diverged"):
            self.witness.latest(minimum_digest=proposal.fingerprint())

    def test_unpublished_mutation_blocks_new_guarded_writer(self):
        proposal=self.mutate()
        with self.assertRaisesRegex(RecoveryError,"differs from independently anchored"):
            self.witness.open_guarded(self.ledger)
        self.publish(proposal)
        self.assertIsNotNone(self.witness.open_guarded(self.ledger))

    def test_invalid_transition_and_signature_refused(self):
        proposal=self.mutate()
        invalid=(
            self.sign(replace(proposal.checkpoint,sequence=2)),
            self.sign(replace(proposal.checkpoint,entries=())),
            self.sign(replace(proposal.checkpoint,observed_at=self.at(-1))),
            SignedCheckpoint(proposal.checkpoint,b"x"*64),
        )
        for item in invalid:
            with self.subTest(item=item.checkpoint.sequence),self.assertRaises(RecoveryError):
                self.witness.publish(item,expected_previous_digest=self.baseline.fingerprint(),consent=True)
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_local_mismatch_refuses_publication(self):
        proposal=self.mutate()
        with sqlite3.connect(self.ledger.path) as conn:
            conn.execute("DELETE FROM issued")
        with self.assertRaisesRegex(RecoveryError,"differs from independently anchored"):
            self.publish(proposal)
        self.assertEqual(self.witness.latest(),self.baseline)

    def test_changed_history_and_wrong_trust_refused(self):
        proposal=self.mutate()
        self.publish(proposal)
        with sqlite3.connect(self.path) as conn:
            conn.execute("DELETE FROM history WHERE sequence=0")
        with self.assertRaisesRegex(RecoveryError,"baseline mismatch"):
            self.witness.latest()
        wrong=CheckpointWitness(self.path,**{**self.trust,"ledger_id":"f"*64})
        with self.assertRaisesRegex(RecoveryError,"identity mismatch"):
            wrong.latest()

    def test_private_initialization_consent_and_retention_bounds(self):
        with self.assertRaises(RecoveryError):
            initialize_witness(self.path,self.baseline,**self.trust,consent=True)
        with self.assertRaises(ValueError):
            initialize_witness(self.path,self.baseline,**self.trust)
        proposal=self.mutate()
        with self.assertRaises(ValueError):
            self.witness.publish(proposal,expected_previous_digest=self.baseline.fingerprint())
        with patch("platform_core.recovery_checkpoint_witness._MAX_CHECKPOINTS",1):
            with self.assertRaisesRegex(RecoveryError,"retention bound"):
                self.publish(proposal)
        self.assertEqual(self.witness.latest(),self.baseline)
        self.path.chmod(0o644)
        with self.assertRaises(RecoveryError):
            self.witness.latest()
