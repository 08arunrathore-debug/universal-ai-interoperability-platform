from dataclasses import replace
from datetime import datetime,timedelta,timezone
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import Conflict,IntegrityError
from platform_core.postgres_billing_settlement import (
    SettlementPolicy,_decision,_verify_approvals,settlement_payload,_settlement_id,_usage_id,
)


class BillingSettlementTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc)
        self.operator,self.reviewer=(Ed25519PrivateKey.generate() for _ in range(2))
        self.policy=SettlementPolicy("database","tenant","project","operator","reviewer",
            self.operator.public_key().public_bytes_raw(),self.reviewer.public_key().public_bytes_raw(),
            (self.now-timedelta(hours=1)).isoformat(),(self.now+timedelta(hours=1)).isoformat())
        self.report=dict(comparison_status="matched_observed_records",measured_completed=1,
            matched_records=1,unmeasured_completed=0,unknown_outcomes=0,unmatched_invoice_lines=0,
            matched_micro="60",invoice_evidence_micro="60",calculated_priced_micro="60",
            period_end=self.now.isoformat(),currency="USD",comparison_sha256="b"*64,
            import_receipt_id="billing-invoice-"+"a"*64,import_receipt_sha256="c"*64)

    def test_approval_requires_closed_complete_match(self):
        self.assertEqual(_decision(self.policy,self.report,"approved",self.now)["approved_micro"],"60")
        for changes in (dict(comparison_status="incomplete_or_disputed"),
                dict(unmeasured_completed=1),dict(unknown_outcomes=1),dict(unmatched_invoice_lines=1),
                dict(matched_records=0),dict(measured_completed=0),dict(calculated_priced_micro="61"),
                dict(period_end=(self.now+timedelta(seconds=1)).isoformat())):
            report=dict(self.report,**changes)
            with self.subTest(changes=changes),self.assertRaises(Conflict):
                _decision(self.policy,report,"approved",self.now)
            decision=_decision(self.policy,report,"disputed",self.now)
            self.assertEqual((decision["approved_micro"],decision["held_micro"]),("0","60"))

    def test_independent_signatures_bind_exact_decision_and_target(self):
        decision=_decision(self.policy,self.report,"approved",self.now)
        sigs=(self.operator.sign(settlement_payload(self.policy,decision,"operator")),
            self.reviewer.sign(settlement_payload(self.policy,decision,"reviewer")))
        _verify_approvals(self.policy,decision,*sigs)
        for policy,d,signatures in (
                (self.policy,dict(decision,approved_micro="61"),sigs),
                (self.policy,decision,sigs[::-1]),
                (replace(self.policy,database="another"),decision,sigs)):
            with self.assertRaises(IntegrityError):
                _verify_approvals(policy,d,*signatures)
        with self.assertRaises(ValueError):
            replace(self.policy,reviewer="OPERATOR")
        with self.assertRaises(ValueError):
            replace(self.policy,reviewer_key=self.policy.operator_key)

    def test_unique_event_identifiers(self):
        self.assertEqual(_settlement_id(self.report["import_receipt_id"]),"billing-settlement-"+"a"*64)
        self.assertEqual(_usage_id("a"*64),"billing-settled-usage-"+"a"*64)
        with self.assertRaises(ValueError):
            _settlement_id("unreviewed")
        with self.assertRaises(ValueError):
            _usage_id("unreviewed")
