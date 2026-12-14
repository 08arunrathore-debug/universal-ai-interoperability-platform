from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_fence_backup import FenceManifest
from platform_core.postgres_persistence import PostgresTarget
from platform_core.postgres_recovery_acceptance import Approval
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.postgres_v19_promotion import PromotionPolicy, promotion_payload, _verify_approvals
from platform_core.recovery import RecoveryError


def signed_policy(target,endpoint,manifest,receipt,profiles,now,*,keys=None):
    operator,reviewer=keys if keys is not None else (Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate())
    policy=PromotionPolicy(target,endpoint,manifest,receipt,"c"*64,profiles,
        "operator",operator.public_key().public_bytes_raw(),
        "reviewer",reviewer.public_key().public_bytes_raw(),
        now-timedelta(minutes=1),now+timedelta(minutes=1))
    approvals=tuple(Approval(role,now,key.sign(promotion_payload(policy,role,signed_at=now)))
        for role,key in (("operator",operator),("reviewer",reviewer)))
    return policy,approvals


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc)
        self.policy,self.approvals=signed_policy(PostgresTarget("target","owner"),
            NativeEndpoint("db.example"),FenceManifest(RecoveryManifest(19,16,"a"*64),"b"*64),
            "d"*64,(("context","context_role"),("dispatch","dispatch_role")),self.now)

    def test_exact_policy_signature_binding(self):
        digest=_verify_approvals(self.policy,self.approvals,self.now)
        self.assertEqual(len(digest),64)
        self.assertEqual(digest,_verify_approvals(self.policy,tuple(reversed(self.approvals)),self.now))
        for policy in (replace(self.policy,target=PostgresTarget("other","owner")),
                replace(self.policy,endpoint=NativeEndpoint("other.example")),
                replace(self.policy,release_receipt="e"*64),
                replace(self.policy,challenge="f"*64),
                replace(self.policy,profiles=(("context","context_role"),))):
            with self.subTest(policy=policy),self.assertRaises(RecoveryError):
                _verify_approvals(policy,self.approvals,self.now)

    def test_invalid_signature_expiry_and_duplicate_roles(self):
        for approvals,now in ((self.approvals,self.now+timedelta(minutes=2)),
                ((self.approvals[0],self.approvals[0]),self.now),
                ((self.approvals[0],replace(self.approvals[1],signature=b"x"*64)),self.now)):
            with self.assertRaises(RecoveryError):
                _verify_approvals(self.policy,approvals,now)

    def test_distinct_reviewers_and_profile_inventory(self):
        for changes in (dict(reviewer="OPERATOR"),dict(reviewer_key=self.policy.operator_key),
                dict(profiles=(("context","owner"),)),
                dict(profiles=(("context","same"),("dispatch","same"))),
                dict(profiles=(("unknown","role"),)),
                dict(profiles=tuple(reversed(self.policy.profiles)))):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                replace(self.policy,**changes)
