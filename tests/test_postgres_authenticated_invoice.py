from dataclasses import replace
from datetime import datetime,timedelta,timezone
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import IntegrityError
from platform_core.postgres_authenticated_invoice import (
    BillingIssuerPolicy,SignedBillingEvidence,billing_evidence_payload,_verify_signature,_receipt_id,
)


class AuthenticatedInvoiceTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc)
        self.signer=Ed25519PrivateKey.generate()
        self.policy=BillingIssuerPolicy("tenant","project","provider","account","USD","issuer",
            "trusted_adapter",self.signer.public_key().public_bytes_raw(),
            (self.now-timedelta(days=1)).isoformat(),(self.now+timedelta(days=1)).isoformat())

    def signed(self,kind="invoice"):
        evidence=SignedBillingEvidence(b'{"fixture":true}',self.now.isoformat(),b"x"*64)
        return replace(evidence,signature=self.signer.sign(billing_evidence_payload(
            self.policy,kind,evidence.digest(),signed_at=evidence.signed_at)))

    def test_signature_domain_and_scope(self):
        evidence=self.signed()
        _verify_signature(self.policy,"invoice",evidence,self.now)
        for policy,kind,document in (
                (self.policy,"tariff",evidence),
                (replace(self.policy,account="other"),"invoice",evidence),
                (replace(self.policy,project_id="other"),"invoice",evidence),
                (replace(self.policy,public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw()),
                    "invoice",evidence),
                (self.policy,"invoice",replace(evidence,raw=evidence.raw+b" ")),
                (self.policy,"invoice",replace(evidence,signature=b"x"*64))):
            with self.subTest(kind=kind),self.assertRaises(IntegrityError):
                _verify_signature(policy,kind,document,self.now)

    def test_window_and_policy_validation(self):
        evidence=self.signed()
        for now in (self.now-timedelta(seconds=1),self.now+timedelta(days=2)):
            with self.assertRaises(IntegrityError):
                _verify_signature(self.policy,"invoice",evidence,now)
        for changes in (dict(currency="ZZZ"),dict(issuer_kind="unverified"),dict(public_key=b"x"),
                dict(valid_until=self.policy.valid_from)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                replace(self.policy,**changes)

    def test_provider_account_identity_not_project_or_key_dependent(self):
        invoice=dict(provider="provider",account="account",source_id="invoice",project_id="project")
        receipt=_receipt_id(invoice)
        self.assertEqual(receipt,_receipt_id(dict(invoice,project_id="other",tenant_id="other")))
        self.assertNotEqual(receipt,_receipt_id(dict(invoice,source_id="second")))
        self.assertNotEqual(receipt,_receipt_id(dict(invoice,account="other")))
