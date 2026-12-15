from datetime import datetime,timedelta,timezone
from dataclasses import replace
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import IntegrityError
from platform_core.postgres_authenticated_invoice import BillingIssuerPolicy,SignedBillingEvidence
from platform_core.postgres_billing_evidence import (
    BillingEvidenceKey,_bundle,_seal,_open,_event_id,_MAX_BUNDLE,
)


class BillingEvidenceTests(unittest.TestCase):
    def setUp(self):
        now=datetime.now(timezone.utc)
        self.key=BillingEvidenceKey("fixture-v1",b"k"*32)
        self.ident="billing-invoice-"+"a"*64
        self.digest="b"*64
        self.policy=BillingIssuerPolicy("tenant","project","provider","account","USD",
            "issuer","trusted_adapter",Ed25519PrivateKey.generate().public_key().public_bytes_raw(),
            (now-timedelta(hours=1)).isoformat(),(now+timedelta(hours=1)).isoformat())
        self.tariff=SignedBillingEvidence(b'{"fixture":"confidential-tariff"}',now.isoformat(),b"a"*64)
        self.invoice=SignedBillingEvidence(b'{"fixture":"confidential-invoice"}',now.isoformat(),b"b"*64)
        self.report={"fixture":"confidential-report"}
        self.raw=_bundle(self.policy,self.tariff,self.invoice,self.report)

    def seal(self):
        return _seal(self.key,"tenant","project",self.ident,self.digest,self.raw)

    def test_round_trip_and_random_nonce(self):
        first,second=self.seal(),self.seal()
        self.assertNotEqual(first,second)
        for text in ("confidential-tariff","confidential-invoice","confidential-report"):
            self.assertNotIn(text,first)
        self.assertEqual(_open(self.key,"tenant","project",self.ident,self.digest,first),
            (self.policy,self.tariff,self.invoice,self.report))

    def test_wrong_key_scope_or_receipt_and_tamper(self):
        envelope=self.seal()
        obj=json.loads(envelope)
        cipher=obj["ciphertext"]
        obj["ciphertext"]=("A" if cipher[0]!="A" else "B")+cipher[1:]
        corrupted=json.dumps(obj,sort_keys=True,separators=(",",":"))
        for args in (
            (replace(self.key,key=b"x"*32),"tenant","project",self.ident,self.digest,envelope),
            (replace(self.key,key_id="other"),"tenant","project",self.ident,self.digest,envelope),
            (self.key,"other","project",self.ident,self.digest,envelope),
            (self.key,"tenant","other",self.ident,self.digest,envelope),
            (self.key,"tenant","project","billing-invoice-"+"c"*64,self.digest,envelope),
            (self.key,"tenant","project",self.ident,"c"*64,envelope),
            (self.key,"tenant","project",self.ident,self.digest,corrupted),
            (self.key,"tenant","project",self.ident,self.digest,envelope+" "),
        ):
            with self.assertRaises(IntegrityError):
                _open(*args)

    def test_bounds_and_key_validation(self):
        for args in (("bad id",b"k"*32),("fixture",b"k"),("fixture","k"*32)):
            with self.assertRaises(ValueError):
                BillingEvidenceKey(*args)
        self.assertNotIn(repr(self.key.key),repr(self.key))
        with self.assertRaises(ValueError):
            _event_id("invalid")
        with self.assertRaises(ValueError):
            _seal(self.key,"tenant","project",self.ident,self.digest,b"x"*(_MAX_BUNDLE+1))
