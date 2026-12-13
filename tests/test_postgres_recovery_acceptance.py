"""Offline recovery evidence acceptance tests using real Ed25519 keys."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from platform_core.postgres_recovery_acceptance import (
    AcceptancePolicy, Approval, approval_payload, verify_acceptance,
)
from platform_core.postgres_recovery_readiness import (
    EvidenceCheck, RecoveryObjectives, RecoveryObservation, _REQUIRED,
)
from platform_core.recovery import RecoveryError


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.incident=datetime(2026,12,13,8,tzinfo=timezone.utc)
        self.operator=Ed25519PrivateKey.generate()
        self.reviewer=Ed25519PrivateKey.generate()
        self.records={name:("fixture evidence:"+name).encode("ascii") for name in _REQUIRED}
        self.observation=RecoveryObservation(
            environment="production_drill",archive_digest="a"*64,manifest_digest="b"*64,
            source_database="source",target_database="restored",operator="operator",
            reviewer="reviewer",incident_at=self.incident,
            checkpoint_at=self.incident-timedelta(seconds=60),
            restore_started_at=self.incident+timedelta(seconds=10),
            held_verified_at=self.incident+timedelta(seconds=40),
            release_verified_at=self.incident+timedelta(seconds=80),
            service_restored_at=self.incident+timedelta(seconds=100),
            evidence=tuple(EvidenceCheck(name,True,hashlib.sha256(data).hexdigest())
                           for name,data in self.records.items()))
        self.policy=AcceptancePolicy(
            challenge="c"*64,source_database="source",target_database="restored",
            archive_digest="a"*64,manifest_digest="b"*64,
            objectives=RecoveryObjectives(120,60),operator="operator",
            operator_key=self.public(self.operator),reviewer="reviewer",
            reviewer_key=self.public(self.reviewer),valid_from=self.incident,
            valid_until=self.incident+timedelta(hours=1))
        self.operator_at=self.incident+timedelta(seconds=110)
        self.reviewer_at=self.incident+timedelta(seconds=120)
        self.now=self.incident+timedelta(seconds=130)

    @staticmethod
    def public(key):
        return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)

    def sign(self,role,key,at,policy=None,observation=None):
        payload=approval_payload(policy or self.policy,observation or self.observation,
                                 role,signed_at=at)
        return Approval(role,at,key.sign(payload))

    def approvals(self):
        return (self.sign("operator",self.operator,self.operator_at),
                self.sign("reviewer",self.reviewer,self.reviewer_at))

    def verify(self,*,policy=None,observation=None,records=None,approvals=None,now=None):
        return verify_acceptance(policy or self.policy,observation or self.observation,
            self.records if records is None else records,
            self.approvals() if approvals is None else approvals,
            now=self.now if now is None else now)

    def test_independent_real_signatures_and_evidence_bytes(self):
        approvals=self.approvals()
        receipt=self.verify(approvals=approvals)
        self.assertTrue(receipt["evidence_bytes_verified"])
        self.assertTrue(receipt["independent_signatures_verified"])
        self.assertTrue(receipt["eligible_for_operator_acceptance"])
        for key in ("external_evidence_verified","single_use_enforced",
                    "activation_allowed","production_activated"):
            self.assertFalse(receipt[key])
        self.assertEqual(len(receipt["receipt_digest"]),64)
        self.assertEqual(receipt,self.verify(approvals=tuple(reversed(approvals))))
        self.assertNotIn("fixture evidence",repr(receipt))

    def test_tampered_missing_extra_oversized_or_nonbyte_evidence(self):
        for data in (b"tampered",b"",b"x"*(1024*1024+1),"not bytes"):
            with self.subTest(length=len(data)),self.assertRaises(RecoveryError):
                self.verify(records={**self.records,"service_health":data})
        missing=dict(self.records)
        del missing["source_checkpoint"]
        with self.assertRaises(RecoveryError):
            self.verify(records=missing)
        with self.assertRaises(RecoveryError):
            self.verify(records={**self.records,"unexpected":b"x"})

    def test_wrong_key_and_changed_signature_rejected(self):
        first,second=self.approvals()
        bad=self.sign("reviewer",Ed25519PrivateKey.generate(),self.reviewer_at)
        with self.assertRaisesRegex(RecoveryError,"signature invalid"):
            self.verify(approvals=(first,bad))
        changed=bytes([second.signature[0]^1])+second.signature[1:]
        with self.assertRaisesRegex(RecoveryError,"signature invalid"):
            self.verify(approvals=(first,replace(second,signature=changed)))

    def test_same_key_same_actor_or_duplicate_roles_rejected(self):
        for changes in ({"reviewer_key":self.policy.operator_key},
                        {"reviewer":"OPERATOR"},{"target_database":"source"}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                replace(self.policy,**changes)
        first,second=self.approvals()
        for approvals in ((first,),(first,first),(first,second,second)):
            with self.assertRaises(RecoveryError):
                self.verify(approvals=approvals)

    def test_policy_challenge_objectives_and_key_rotation_invalidate_signatures(self):
        for changes in ({"challenge":"d"*64},{"objectives":RecoveryObjectives(121,61)},
                        {"reviewer_key":self.public(Ed25519PrivateKey.generate())}):
            with self.subTest(changes=changes),self.assertRaisesRegex(RecoveryError,"signature invalid"):
                self.verify(policy=replace(self.policy,**changes))

    def test_report_and_scope_changes_rejected(self):
        for changes in ({"archive_digest":"d"*64},{"manifest_digest":"d"*64},
                        {"target_database":"different"},{"operator":"other"}):
            with self.subTest(changes=changes),self.assertRaisesRegex(RecoveryError,"trusted policy"):
                self.verify(observation=replace(self.observation,**changes))
        modified=replace(self.observation,service_restored_at=self.incident+timedelta(seconds=99))
        with self.assertRaisesRegex(RecoveryError,"signature invalid"):
            self.verify(observation=modified)

    def test_nonproduction_failed_or_unmet_record_cannot_be_signed(self):
        failed=tuple(replace(item,passed=False) if item.name=="service_health" else item
                     for item in self.observation.evidence)
        for changes in ({"environment":"ci"},{"environment":"staging"},{"evidence":failed},
                        {"evidence":()},{"checkpoint_at":None},
                        {"checkpoint_at":self.incident-timedelta(seconds=61)}):
            with self.subTest(changes=changes),self.assertRaisesRegex(RecoveryError,"not eligible"):
                approval_payload(self.policy,replace(self.observation,**changes),
                                 "operator",signed_at=self.operator_at)

    def test_expiry_future_signature_and_review_order(self):
        with self.assertRaisesRegex(RecoveryError,"expired"):
            self.verify(now=self.policy.valid_until+timedelta(seconds=1))
        with self.assertRaisesRegex(RecoveryError,"observation window"):
            self.verify(now=self.operator_at)
        with self.assertRaisesRegex(RecoveryError,"observation window"):
            self.sign("operator",self.operator,self.incident)
        early=self.sign("reviewer",self.reviewer,self.operator_at-timedelta(seconds=1))
        with self.assertRaisesRegex(RecoveryError,"cannot precede"):
            self.verify(approvals=(self.approvals()[0],early))

    def test_policy_window_and_signature_shape(self):
        with self.assertRaises(ValueError):
            replace(self.policy,valid_until=self.incident+timedelta(days=8))
        with self.assertRaises(ValueError):
            replace(self.policy,valid_from=self.incident.replace(tzinfo=None))
        with self.assertRaises(ValueError):
            Approval("operator",self.now,b"x")
        with self.assertRaises(ValueError):
            replace(self.policy,operator_key=b"x")
