"""Disposable ordinary v19 TLS billing decision acceptance; no real payments."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,Conflict,IntegrityError,NotFound
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_authenticated_invoice import (
    BillingIssuerPolicy,SignedBillingEvidence,PostgresAuthenticatedInvoiceImport,billing_evidence_payload,
)
from platform_core.postgres_billing_evidence import BillingEvidenceKey,PostgresBillingEvidenceVault
from platform_core.postgres_billing_settlement import PostgresBillingSettlement,SettlementPolicy,settlement_payload


def verify_settlement(test,database,writer,reviewer,worker):
    now=datetime.now(timezone.utc)
    issuer_key,operator_key,reviewer_key=(Ed25519PrivateKey.generate() for _ in range(3))
    start,end=(now-timedelta(hours=1)).isoformat(),(now+timedelta(hours=1)).isoformat()
    with database.transaction(read_only=True) as conn:
        endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
    pins={}
    def exercise(project,disposition):
        with database.transaction(read_only=True) as conn:
            usage=conn.execute("""SELECT usage_binding,prompt_tokens,completion_tokens
                FROM uai_persistence.execution_token_usage WHERE tenant_id='t' AND project_id=%s""",
                (project,)).fetchall()
            test.assertEqual(len(usage),1)
        binding,prompt,completion=usage[0]
        issuer=BillingIssuerPolicy("t",project,"settlement-fixture","fixture-account","USD",
            "fixture-issuer","trusted_adapter",issuer_key.public_key().public_bytes_raw(),start,end)
        policy=SettlementPolicy(database.target.database,"t",project,writer.user_id,reviewer.user_id,
            operator_key.public_key().public_bytes_raw(),reviewer_key.public_key().public_bytes_raw(),start,end)
        header=dict(version=1,tenant_id="t",project_id=project,provider=issuer.provider,
            account=issuer.account,currency="USD",period_start=(now-timedelta(days=1)).isoformat(),
            period_end=now.isoformat())
        tariff_doc=dict(header,source_id=project+"-tariff",rates=[dict(model="fixture:tag",
            model_digest="a"*64,prompt_micro_per_million=2000000,completion_micro_per_million=5000000)])
        invoice_doc=dict(header,source_id=project+"-invoice",lines=[dict(line_id="line",usage_binding=binding,
            prompt_tokens=prompt,completion_tokens=completion,amount_micro=prompt*2+completion*5)])
        def signed(kind,document):
            raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
            value=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
            return replace(value,signature=issuer_key.sign(billing_evidence_payload(
                issuer,kind,value.digest(),signed_at=value.signed_at)))
        tariff,invoice=signed("tariff",tariff_doc),signed("invoice",invoice_doc)
        key=BillingEvidenceKey("settlement-fixture",os.urandom(32))
        importer=PostgresAuthenticatedInvoiceImport(database,endpoint=endpoint,policy=issuer,evidence_key=key)
        report=importer.import_invoice(writer,project,reviewer=reviewer,tariff=tariff,invoice=invoice,consent=True)
        test.assertTrue(report["raw_evidence_stored"])
        retained=PostgresBillingEvidenceVault(database,endpoint=endpoint,key=key).get(
            writer,project,reviewer=reviewer,import_receipt_id=report["import_receipt_id"],consent=True)
        test.assertEqual(retained,dict(policy=issuer,tariff=tariff,invoice=invoice,report=report))
        tariff,invoice,report=retained["tariff"],retained["invoice"],retained["report"]
        service=PostgresBillingSettlement(database,endpoint=endpoint,issuer=issuer,policy=policy)
        args=dict(reviewer=reviewer,tariff=tariff,invoice=invoice,import_report=report)
        if disposition=="disputed":
            test.assertEqual(report["comparison_status"],"incomplete_or_disputed")
            with test.assertRaises(Conflict):
                service.preview(writer,**args,disposition="approved")
        else:
            test.assertEqual(report["comparison_status"],"matched_observed_records")
        with test.assertRaises(AccessDenied):
            service.preview(writer,**dict(args,reviewer=worker),disposition=disposition)
        with test.assertRaises(IntegrityError):
            service.preview(writer,**dict(args,import_report=dict(report,matched_micro="999")),disposition=disposition)
        decision=service.preview(writer,**args,disposition=disposition)
        def approvals(d):
            return dict(operator_signature=operator_key.sign(settlement_payload(policy,d,"operator")),
                reviewer_signature=reviewer_key.sign(settlement_payload(policy,d,"reviewer")))
        signatures=approvals(decision)
        with test.assertRaises(NotFound):
            service.get(writer,reviewer=reviewer,import_receipt_id=report["import_receipt_id"])
        with test.assertRaises(IntegrityError):
            service.record(writer,**args,decision=decision,consent=True,
                **dict(signatures,reviewer_signature=signatures["operator_signature"]))
        with test.assertRaises(Conflict):
            service.record(writer,**args,decision=dict(decision,approved_micro="999"),consent=True,**signatures)
        recorded=service.record(writer,**args,decision=decision,consent=True,**signatures)
        test.assertFalse(recorded["decision"]["payment_performed"])
        test.assertEqual(decision["approved_micro"],"60" if disposition=="approved" else "0")
        test.assertEqual(decision["held_micro"],"60" if disposition=="disputed" else "0")
        restarted=PostgresBillingSettlement(database,endpoint=endpoint,issuer=issuer,policy=policy)
        test.assertEqual(restarted.get(writer,reviewer=reviewer,import_receipt_id=report["import_receipt_id"]),recorded)
        with test.assertRaises(Conflict):
            restarted.record(writer,**args,decision=decision,consent=True,**signatures)
        other_report=None
        if disposition=="approved":
            other=signed("invoice",dict(invoice_doc,source_id=project+"-overlap"))
            other_report=importer.import_invoice(writer,project,reviewer=reviewer,tariff=tariff,invoice=other,consent=True)
            other_args=dict(args,invoice=other,import_report=other_report)
            other_decision=service.preview(writer,**other_args,disposition="approved")
            with test.assertRaises(Conflict):
                service.record(writer,**other_args,decision=other_decision,consent=True,**approvals(other_decision))
            with test.assertRaises(NotFound):
                service.get(writer,reviewer=reviewer,import_receipt_id=other_report["import_receipt_id"])
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.audit_events
                WHERE tenant_id='t' AND project_id=%s AND operation='billing.settlement_decision'""",
                (project,)).fetchone(),(1,))
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.audit_events
                WHERE tenant_id='t' AND project_id=%s AND operation='billing.settled_usage'""",
                (project,)).fetchone(),(1 if disposition=="approved" else 0,))
            test.assertEqual(conn.execute("""SELECT usage_binding,prompt_tokens,completion_tokens
                FROM uai_persistence.execution_token_usage WHERE tenant_id='t' AND project_id=%s""",
                (project,)).fetchall(),usage)
        from native_v20_billing_schema_rehearsal import verify_billing_schema_candidate
        verify_billing_schema_candidate(test,database,report,recorded,binding,
            issuer=issuer,policy=policy,evidence_key=key,unsettled_report=other_report)
        pins[("t",project,report["import_receipt_id"])]=(issuer,key,policy)
        if other_report is not None:
            pins[("t",project,other_report["import_receipt_id"])]=(issuer,key,None)
    exercise("v19-atomic-dispatch","disputed")
    exercise("native-supervised-task","approved")
    print("Native v19 settlement: dual signatures, disputed hold, immutable audit decision, overlapping usage denial and no payments verified")
    return pins
