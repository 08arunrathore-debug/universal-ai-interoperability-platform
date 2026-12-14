"""No external provider, paid inference or fabricated historical settlement."""
import hashlib
import json
import unittest

from platform_core.context_store import AccessDenied, IntegrityError, Principal
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_billing_reconciliation import (
    PostgresBillingReconciliation, _compare, _evidence, _price, _utc,
)
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_token_accounting_candidate import usage_record


def evidence_bytes(obj):
    raw=json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
    return raw,hashlib.sha256(raw).hexdigest()


class BillingTests(unittest.TestCase):
    def setUp(self):
        self.period=(_utc("2026-01-01T00:00:00Z"),_utc("2026-02-01T00:00:00Z"))
        self.record=usage_record(tenant_id="t",project_id="p",task_id="task",
            claim_id="claim",attempt_id="attempt",outcome_binding="sha256:"+"b"*64,
            dispatch_binding="sha256:"+"c"*64,target=LocalModelTarget("fixture:tag","a"*64),
            prompt_tokens=20,completion_tokens=4,reserved_tokens=32)
        self.binding=self.record["usage_binding"]
        self.row=("task","claim","attempt","completed",4,self.record["outcome_binding"],
            "2026-01-15T12:00:00+00:00",32,self.binding,self.record["dispatch_binding"],
            "fixture:tag","a"*64,20,4,"local_provider_report")
        header=dict(version=1,tenant_id="t",project_id="p",provider="fixture",
            account="fixture-account",currency="INR",period_start="2026-01-01T00:00:00Z",
            period_end="2026-02-01T00:00:00Z")
        self.tariff=dict(header,source_id="tariff-1",rates=[dict(model="fixture:tag",
            model_digest="a"*64,prompt_micro_per_million=2000000,
            completion_micro_per_million=5000000)])
        self.invoice=dict(header,source_id="invoice-1",lines=[dict(line_id="line-1",
            usage_binding=self.binding,prompt_tokens=20,completion_tokens=4,amount_micro=60)])

    def inputs(self):
        tariff,td=evidence_bytes(self.tariff)
        invoice,idig=evidence_bytes(self.invoice)
        return tariff,invoice,td,idig

    def parse(self):
        return _evidence(*self.inputs(),"t","p")

    def compare(self,rows=None):
        _,_,period,rates,lines=self.parse()
        return _compare([self.row] if rows is None else rows,rates,lines,"t","p",period)

    def test_exact_match_and_integer_rounding(self):
        self.assertEqual(_price(1,0,(500000,0)),1)
        self.assertEqual(_price(1,0,(499999,0)),0)
        self.assertEqual(_price(1,1,(250000,250000)),1)
        self.assertEqual(_price(10**9,4096,(10**12,10**12)),1000004096000000)
        report=self.compare()
        self.assertEqual(report["comparison_status"],"matched_observed_records")
        self.assertEqual(report["calculated_priced_micro"],"60")
        self.assertEqual(report["invoice_evidence_micro"],"60")
        self.assertEqual(report["matched_micro"],"60")
        self.assertEqual(report["records"][0]["status"],"matched")

    def test_unmeasured_unknown_and_unmatched_evidence(self):
        history=("historic","claim2","attempt2","completed",3,"sha256:"+"d"*64,
            self.row[6],32,None,None,None,None,None,None,None)
        unknown=("unknown","claim3",None,"unknown",None,"sha256:"+"e"*64,
            self.row[6],32,None,None,None,None,None,None,None)
        self.invoice["lines"].append(dict(line_id="orphan",usage_binding="f"*64,
            prompt_tokens=1,completion_tokens=0,amount_micro=5))
        report=self.compare([self.row,history,unknown])
        self.assertEqual(report["comparison_status"],"incomplete_or_disputed")
        self.assertEqual((report["measured_completed"],report["unmeasured_completed"],
                          report["unknown_outcomes"],report["matched_records"]),(1,1,1,1))
        self.assertEqual(report["unmatched_invoice_line_ids"],["orphan"])
        self.assertEqual(report["invoice_evidence_micro"],"65")
        self.assertEqual(report["matched_micro"],"60")

    def test_discrepancies_never_count_as_matched(self):
        line=self.invoice["lines"][0]
        line["amount_micro"]=61
        self.assertEqual(self.compare()["records"][0]["status"],"amount_mismatch")
        line["prompt_tokens"]=21
        self.assertEqual(self.compare()["records"][0]["status"],"token_mismatch")
        self.invoice["lines"]=[]
        self.assertEqual(self.compare()["records"][0]["status"],"missing_invoice_line")
        self.tariff["rates"]=[]
        report=self.compare()
        self.assertEqual(report["records"][0]["status"],"missing_tariff")
        self.assertIsNone(report["records"][0]["calculated_micro"])
        self.assertEqual(self.compare([])["comparison_status"],"no_terminal_records")

    def test_digest_tamper_and_scope_refusal(self):
        tariff,invoice,td,idig=self.inputs()
        with self.assertRaises(IntegrityError):
            _evidence(tariff+b" ",invoice,td,idig,"t","p")
        with self.assertRaises(ValueError):
            _evidence(tariff,invoice,td,idig,"other","p")
        raw=b'{"version":1,"version":1}'
        with self.assertRaises(ValueError):
            _evidence(raw,invoice,hashlib.sha256(raw).hexdigest(),idig,"t","p")
        self.invoice["currency"]="USD"
        with self.assertRaises(ValueError):
            self.parse()
        self.invoice["currency"]="INR"
        self.invoice["period_end"]="2026-02-02T00:00:00Z"
        with self.assertRaises(ValueError):
            self.parse()

    def test_invalid_numbers_duplicate_lines_and_rates(self):
        line=self.invoice["lines"][0]
        for amount in (True,-1,1.0,10**16):
            with self.subTest(amount=amount):
                line["amount_micro"]=amount
                with self.assertRaises(ValueError):
                    self.parse()
        line["amount_micro"]=60
        self.invoice["lines"].append(dict(line,line_id="another"))
        with self.assertRaises(ValueError):
            self.parse()
        self.invoice["lines"].pop()
        self.tariff["rates"].append(dict(self.tariff["rates"][0]))
        with self.assertRaises(ValueError):
            self.parse()

    def test_stored_binding_and_inventory_validation(self):
        altered=list(self.row)
        altered[12]=21
        with self.assertRaises(IntegrityError):
            self.compare([tuple(altered)])
        with self.assertRaises(IntegrityError):
            self.compare([self.row,self.row])
        with self.assertRaises(IntegrityError):
            self.compare([self.row]*1001)
        outside=list(self.row)
        outside[6]="2026-02-01T00:00:00Z"
        with self.assertRaises(IntegrityError):
            self.compare([tuple(outside)])

    def test_no_same_reviewer_or_implicit_consent(self):
        database=PostgresDatabase(PostgresTarget("fixture","reader"),lambda:self.fail("SQL must not run"))
        service=PostgresBillingReconciliation(database)
        tariff,invoice,td,idig=self.inputs()
        for reviewer,consent in ((Principal("t","operator"),True),
                (Principal("other","reviewer"),True),(Principal("t","reviewer"),False)):
            with self.assertRaises(AccessDenied):
                service.compare(Principal("t","operator"),"p",reviewer=reviewer,
                    tariff_bytes=tariff,invoice_bytes=invoice,tariff_digest=td,
                    invoice_digest=idig,consent=consent)
