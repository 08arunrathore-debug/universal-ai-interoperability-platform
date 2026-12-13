"""Durable, private recovery acceptance ledger regressions."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from platform_core.postgres_recovery_acceptance import AcceptancePolicy, Approval, approval_payload
from platform_core.postgres_recovery_readiness import (
    EvidenceCheck, RecoveryObjectives, RecoveryObservation, _REQUIRED,
)
from platform_core.recovery_acceptance_ledger import AcceptanceLedger, initialize_ledger
from platform_core.recovery import RecoveryError
from platform_core.recovery_ledger_checkpoints import (
    LedgerCheckpoint, SignedCheckpoint, CheckpointedAcceptanceLedger,
    capture_baseline, capture_successor, verify_checkpoint, checkpoint_bytes, parse_checkpoint,
)


class AcceptanceLedgerTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path=Path(temporary.name)/"acceptance.sqlite"
        self.ledger=initialize_ledger(self.path)
        self.incident=datetime(2026,12,13,8,tzinfo=timezone.utc)
        self.operator=Ed25519PrivateKey.generate()
        self.reviewer=Ed25519PrivateKey.generate()
        self.records={name:("private fixture:"+name).encode() for name in _REQUIRED}
        self.observation=RecoveryObservation(
            environment="production_drill",archive_digest="a"*64,manifest_digest="b"*64,
            source_database="source",target_database="restored",operator="operator",
            reviewer="reviewer",incident_at=self.incident,
            checkpoint_at=self.incident-timedelta(seconds=60),
            restore_started_at=self.at(10),held_verified_at=self.at(40),
            release_verified_at=self.at(80),service_restored_at=self.at(100),
            evidence=tuple(EvidenceCheck(name,True,hashlib.sha256(data).hexdigest())
                           for name,data in self.records.items()))
        self.template=AcceptancePolicy(
            challenge="c"*64,source_database="source",target_database="restored",
            archive_digest="a"*64,manifest_digest="b"*64,
            objectives=RecoveryObjectives(120,60),operator="operator",
            operator_key=self.public(self.operator),reviewer="reviewer",
            reviewer_key=self.public(self.reviewer),valid_from=self.incident,
            valid_until=self.at(3600))

    def at(self,seconds):
        return self.incident+timedelta(seconds=seconds)

    @staticmethod
    def public(key):
        return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

    def issue(self,at=105):
        return self.ledger.issue(self.template,now=self.at(at),consent=True)

    def approvals(self,policy,operator_at=110,reviewer_at=120):
        result=[]
        for role,key,seconds in (("operator",self.operator,operator_at),
                                 ("reviewer",self.reviewer,reviewer_at)):
            stamp=self.at(seconds)
            result.append(Approval(role,stamp,key.sign(approval_payload(
                policy,self.observation,role,signed_at=stamp))))
        return tuple(result)

    def consume(self,policy,*,ledger=None,records=None,approvals=None,at=130):
        return (ledger or self.ledger).consume(
            policy,self.observation,self.records if records is None else records,
            self.approvals(policy) if approvals is None else approvals,
            now=self.at(at),consent=True)

    def test_private_initialization_and_no_implicit_recreation(self):
        self.assertEqual(self.path.stat().st_mode&0o777,0o600)
        with self.assertRaises(RecoveryError):
            initialize_ledger(self.path)
        missing=AcceptanceLedger(self.path.with_name("missing.sqlite"))
        with self.assertRaises(RecoveryError):
            missing.status("a"*64)
        self.assertFalse(missing.path.exists())
        self.path.chmod(0o644)
        with self.assertRaises(RecoveryError):
            self.issue()

    def test_durable_single_use_and_receipt_fingerprint(self):
        policy=self.issue()
        self.assertNotEqual(policy.challenge,self.template.challenge)
        receipt=self.consume(policy)
        self.assertTrue(receipt["single_use_enforced"])
        self.assertFalse(receipt["activation_allowed"])
        self.assertFalse(receipt["external_evidence_verified"])
        reopened=AcceptanceLedger(self.path)
        state=reopened.status(policy.challenge)
        self.assertTrue(state["consumed"])
        self.assertEqual(state["receipt_digest"],receipt["receipt_digest"])
        self.assertEqual(state["record_digest"],receipt["record_digest"])
        self.assertNotIn(b"private fixture:",self.path.read_bytes())
        with self.assertRaisesRegex(RecoveryError,"already consumed"):
            self.consume(policy,ledger=reopened)

    def test_concurrent_consumption_has_exactly_one_success(self):
        policy=self.issue()
        approvals=self.approvals(policy)
        def attempt(_):
            try:
                return self.consume(policy,ledger=AcceptanceLedger(self.path),approvals=approvals)
            except RecoveryError as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(attempt,range(4)))
        self.assertEqual(sum(isinstance(result,dict) for result in results),1)
        self.assertEqual(results.count("recovery challenge already consumed"),3)
        self.assertTrue(self.ledger.status(policy.challenge)["consumed"])

    def test_invalid_evidence_rolls_back_without_consumption(self):
        policy=self.issue()
        with self.assertRaisesRegex(RecoveryError,"evidence digest mismatch"):
            self.consume(policy,records={**self.records,"service_health":b"modified"})
        self.assertFalse(self.ledger.status(policy.challenge)["consumed"])
        self.assertTrue(self.consume(policy)["single_use_enforced"])

    def test_unknown_or_substituted_policy_cannot_be_consumed(self):
        with self.assertRaisesRegex(RecoveryError,"not issued"):
            self.consume(self.template)
        policy=self.issue()
        modified=replace(policy,objectives=RecoveryObjectives(121,60))
        with self.assertRaisesRegex(RecoveryError,"policy mismatch"):
            self.consume(modified,approvals=self.approvals(policy))
        self.assertFalse(self.ledger.status(policy.challenge)["consumed"])

    def test_approval_must_follow_issuance(self):
        policy=self.issue(at=115)
        with self.assertRaisesRegex(RecoveryError,"predates challenge issuance"):
            self.consume(policy)
        self.assertFalse(self.ledger.status(policy.challenge)["consumed"])
        self.assertTrue(self.consume(policy,approvals=self.approvals(policy,116,120))["single_use_enforced"])

    def test_challenge_revocation_before_and_after_consumption(self):
        first=self.issue()
        second=self.issue()
        self.ledger.revoke(first.challenge,now=self.at(125),consent=True)
        with self.assertRaisesRegex(RecoveryError,"challenge revoked"):
            self.consume(first)
        receipt=self.consume(second)
        self.ledger.revoke(second.challenge,now=self.at(140),consent=True)
        state=AcceptanceLedger(self.path).status(second.challenge)
        self.assertTrue(state["revoked"])
        self.assertTrue(state["consumed"])
        self.assertEqual(state["receipt_digest"],receipt["receipt_digest"])

    def test_key_revocation_blocks_existing_and_future_challenges(self):
        first=self.issue()
        second=self.issue()
        self.consume(first)
        self.ledger.revoke_key(self.template.reviewer_key,now=self.at(140),consent=True)
        self.assertTrue(self.ledger.status(first.challenge)["revoked"])
        self.assertTrue(self.ledger.status(first.challenge)["consumed"])
        with self.assertRaisesRegex(RecoveryError,"signing key revoked"):
            self.consume(second,at=150)
        with self.assertRaisesRegex(RecoveryError,"signing key revoked"):
            self.issue(at=150)

    def test_backward_clock_and_expired_policy_rejected(self):
        policy=self.issue()
        with self.assertRaisesRegex(RecoveryError,"clock moved backwards"):
            self.ledger.revoke(policy.challenge,now=self.at(104),consent=True)
        with self.assertRaisesRegex(RecoveryError,"expired"):
            self.consume(policy,at=3601)
        self.assertFalse(self.ledger.status(policy.challenge)["consumed"])

    def test_explicit_consent_and_collision_fail_closed(self):
        with self.assertRaises(ValueError):
            self.ledger.issue(self.template,now=self.at(105))
        with patch("platform_core.recovery_acceptance_ledger.secrets.token_hex",return_value="d"*64):
            policy=self.issue()
            with self.assertRaisesRegex(RecoveryError,"challenge collision"):
                self.issue()
        with self.assertRaises(ValueError):
            self.ledger.consume(policy,self.observation,self.records,self.approvals(policy),now=self.at(130))
        with self.assertRaises(ValueError):
            self.ledger.revoke(policy.challenge,now=self.at(130))
        with self.assertRaises(ValueError):
            self.ledger.revoke_key(self.template.operator_key,now=self.at(130))
        self.assertFalse(self.ledger.status(policy.challenge)["consumed"])

    def test_changed_schema_rejected_without_repair(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("CREATE TABLE unexpected (value TEXT)")
        with self.assertRaisesRegex(RecoveryError,"schema missing or changed"):
            self.issue()
        with sqlite3.connect(self.path) as conn:
            self.assertIsNotNone(conn.execute(
                "SELECT name FROM sqlite_master WHERE name='unexpected'").fetchone())


    def checkpoint_fixture(self):
        signer=Ed25519PrivateKey.generate()
        ledger_id="e"*64
        public_key=self.public(signer)
        def sign(checkpoint):
            return SignedCheckpoint(checkpoint,signer.sign(checkpoint.payload()))
        def kwargs(anchor):
            return {"ledger_id":ledger_id,"public_key":public_key,
                    "expected_digest":anchor.fingerprint()}
        def baseline(at=104):
            return sign(capture_baseline(self.ledger,ledger_id=ledger_id,
                                         now=self.at(at),consent=True))
        def successor(anchor,at):
            return sign(capture_successor(self.ledger,anchor,ledger_id=ledger_id,
                public_key=public_key,expected_previous_digest=anchor.fingerprint(),now=self.at(at)))
        return sign,kwargs,baseline,successor

    def test_checkpoint_protects_each_write_until_successor_publication(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        first=baseline()
        self.assertEqual(verify_checkpoint(self.ledger,first,**kwargs(first))["record_count"],0)
        guarded=CheckpointedAcceptanceLedger(self.path,anchor=first,**kwargs(first))
        policy=guarded.issue(self.template,now=self.at(105),consent=True)
        with self.assertRaisesRegex(RecoveryError,"differs from independently anchored"):
            self.consume(policy,ledger=guarded)
        second=successor(first,106)
        self.assertEqual(second.checkpoint.sequence,1)
        self.assertEqual(second.checkpoint.previous_digest,first.fingerprint())
        guarded=CheckpointedAcceptanceLedger(self.path,anchor=second,**kwargs(second))
        receipt=self.consume(policy,ledger=guarded)
        self.assertFalse(receipt["activation_allowed"])
        third=successor(second,131)
        result=verify_checkpoint(self.ledger,third,**kwargs(third))
        self.assertEqual(result["record_count"],2)
        self.assertFalse(result["activation_allowed"])
        guarded=CheckpointedAcceptanceLedger(self.path,anchor=third,**kwargs(third))
        guarded.revoke(policy.challenge,now=self.at(140),consent=True)
        fourth=successor(third,141)
        self.assertEqual(verify_checkpoint(self.ledger,fourth,**kwargs(fourth))["record_count"],3)

    def test_older_ledger_and_old_signed_anchor_cannot_match_latest_pin(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        first=baseline()
        policy=self.issue()
        issued=successor(first,106)
        older_database=self.path.read_bytes()
        self.consume(policy)
        consumed=successor(issued,131)
        self.path.write_bytes(older_database)
        self.assertFalse(self.ledger.status(policy.challenge)["consumed"])
        with self.assertRaisesRegex(RecoveryError,"differs from independently anchored"):
            verify_checkpoint(self.ledger,consumed,**kwargs(consumed))
        with self.assertRaisesRegex(RecoveryError,"independently pinned latest"):
            verify_checkpoint(self.ledger,issued,**kwargs(consumed))
        guarded=CheckpointedAcceptanceLedger(self.path,anchor=consumed,**kwargs(consumed))
        with self.assertRaisesRegex(RecoveryError,"differs from independently anchored"):
            self.consume(policy,ledger=guarded,at=140)

    def test_deleted_revocation_and_modified_row_rejected_by_successor(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        policy=self.issue()
        self.ledger.revoke(policy.challenge,now=self.at(125),consent=True)
        anchored=baseline(126)
        with sqlite3.connect(self.path) as conn:
            conn.execute("DELETE FROM revoked WHERE challenge=?",(policy.challenge,))
        with self.assertRaisesRegex(RecoveryError,"anchored ledger history missing or modified"):
            successor(anchored,127)
        with self.assertRaises(RecoveryError):
            verify_checkpoint(self.ledger,anchored,**kwargs(anchored))
        with sqlite3.connect(self.path) as conn:
            conn.execute("INSERT INTO revoked VALUES (?,?)",
                         (policy.challenge,self.at(125).isoformat(timespec="microseconds")))
            conn.execute("UPDATE issued SET policy_digest=? WHERE challenge=?",("f"*64,policy.challenge))
        with self.assertRaisesRegex(RecoveryError,"anchored ledger history missing or modified"):
            successor(anchored,128)

    def test_checkpoint_envelope_roundtrip_and_invalid_signature(self):
        sign,kwargs,baseline,_=self.checkpoint_fixture()
        anchor=baseline()
        data=checkpoint_bytes(anchor)
        self.assertEqual(parse_checkpoint(data),anchor)
        self.assertEqual(parse_checkpoint(data).fingerprint(),anchor.fingerprint())
        for invalid in (b"",b" "+data,data+b"\n",b"[]",b"x"*(7*1024*1024+1)):
            with self.assertRaises(RecoveryError):
                parse_checkpoint(invalid)
        bad=SignedCheckpoint(anchor.checkpoint,bytes([anchor.signature[0]^1])+anchor.signature[1:])
        with self.assertRaisesRegex(RecoveryError,"signature invalid"):
            verify_checkpoint(self.ledger,bad,**kwargs(bad))
        wrong={**kwargs(anchor),"public_key":self.public(Ed25519PrivateKey.generate())}
        with self.assertRaisesRegex(RecoveryError,"signature invalid"):
            verify_checkpoint(self.ledger,anchor,**wrong)
        wrong={**kwargs(anchor),"ledger_id":"f"*64}
        with self.assertRaisesRegex(RecoveryError,"independently pinned latest"):
            verify_checkpoint(self.ledger,anchor,**wrong)
        changed=sign(replace(anchor.checkpoint,observed_at=self.at(103)))
        with self.assertRaises(RecoveryError):
            verify_checkpoint(self.ledger,changed,**kwargs(anchor))

    def test_checkpoint_time_inventory_and_explicit_baseline_checks(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        anchor=baseline()
        with self.assertRaisesRegex(RecoveryError,"no new ledger records"):
            successor(anchor,105)
        with self.assertRaises(ValueError):
            capture_baseline(self.ledger,ledger_id="e"*64,now=self.at(104))
        guarded=CheckpointedAcceptanceLedger(self.path,anchor=anchor,**kwargs(anchor))
        with self.assertRaisesRegex(RecoveryError,"predates anchored checkpoint"):
            guarded.issue(self.template,now=self.at(103),consent=True)
        self.issue()
        with self.assertRaisesRegex(RecoveryError,"observation time"):
            successor(anchor,104)
        for entries in (["a"*64],("a"*64,"a"*64),("bad",)):
            with self.assertRaises(ValueError):
                LedgerCheckpoint("e"*64,0,None,self.at(104),entries)
        with patch("platform_core.recovery_ledger_checkpoints._MAX_ROWS",0):
            with self.assertRaisesRegex(RecoveryError,"inventory exceeds bound"):
                baseline(106)

    def test_guarded_concurrent_writers_cannot_share_one_anchor(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        anchor=baseline()
        def attempt(_):
            ledger=CheckpointedAcceptanceLedger(self.path,anchor=anchor,**kwargs(anchor))
            try:
                return ledger.issue(self.template,now=self.at(105),consent=True)
            except RecoveryError as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes=list(pool.map(attempt,range(4)))
        self.assertEqual(sum(isinstance(item,AcceptancePolicy) for item in outcomes),1)
        self.assertEqual(outcomes.count("ledger differs from independently anchored checkpoint"),3)
        latest=successor(anchor,106)
        self.assertEqual(verify_checkpoint(self.ledger,latest,**kwargs(latest))["record_count"],1)

    def test_failed_protected_mutation_does_not_advance_checkpoint(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        policy=self.issue()
        anchor=baseline(106)
        guarded=CheckpointedAcceptanceLedger(self.path,anchor=anchor,**kwargs(anchor))
        with self.assertRaisesRegex(RecoveryError,"evidence digest mismatch"):
            self.consume(policy,ledger=guarded,records={**self.records,"service_health":b"bad"})
        self.assertTrue(verify_checkpoint(self.ledger,anchor,**kwargs(anchor))["checkpoint_verified"])
        self.assertTrue(self.consume(policy,ledger=guarded)["single_use_enforced"])
        latest=successor(anchor,131)
        self.assertEqual(verify_checkpoint(self.ledger,latest,**kwargs(latest))["record_count"],2)

    def test_multiple_unanchored_events_refuse_checkpoint_advancement(self):
        _,kwargs,baseline,successor=self.checkpoint_fixture()
        anchor=baseline()
        self.issue()
        self.issue()
        with self.assertRaisesRegex(RecoveryError,"multiple unanchored ledger events"):
            successor(anchor,106)
        with self.assertRaises(RecoveryError):
            verify_checkpoint(self.ledger,anchor,**kwargs(anchor))
