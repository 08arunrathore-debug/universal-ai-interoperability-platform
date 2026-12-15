"""Real v19 PostgreSQL TLS import using synthetic issuer and invoice evidence."""
from dataclasses import replace
from datetime import timedelta
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,Conflict,IntegrityError
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_authenticated_invoice import (
    BillingIssuerPolicy,SignedBillingEvidence,PostgresAuthenticatedInvoiceImport,
    billing_evidence_payload,_canonical,
)
from platform_core.postgres_persistence import PersistenceError


def verify_authenticated_import(test,database,reader,writer,reviewer,worker,tariff_doc,invoice_doc,now):
    project=invoice_doc["project_id"]
    invoice_doc=dict(invoice_doc,lines=[dict(invoice_doc["lines"][0],amount_micro=60)])
    signer=Ed25519PrivateKey.generate()
    policy=BillingIssuerPolicy("t",project,invoice_doc["provider"],invoice_doc["account"],
        "USD","fixture-issuer","trusted_adapter",signer.public_key().public_bytes_raw(),
        (now-timedelta(days=1)).isoformat(),(now+timedelta(days=1)).isoformat())
    with database.transaction(read_only=True) as conn:
        endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
        usage=conn.execute("""SELECT usage_binding FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchall()
    def signed(kind,document):
        raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
        evidence=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
        return replace(evidence,signature=signer.sign(billing_evidence_payload(
            policy,kind,evidence.digest(),signed_at=evidence.signed_at)))

    tariff=signed("tariff",tariff_doc)
    invoice=signed("invoice",invoice_doc)
    service=PostgresAuthenticatedInvoiceImport(database,endpoint=endpoint,policy=policy)
    args=dict(reviewer=reviewer,tariff=tariff,invoice=invoice,consent=True)
    with test.assertRaises(AccessDenied):
        service.import_invoice(writer,project,**dict(args,reviewer=worker))
    with test.assertRaises(IntegrityError):
        service.import_invoice(writer,project,**dict(args,invoice=replace(invoice,raw=invoice.raw+b" ")))
    with test.assertRaises(AccessDenied):
        service.import_invoice(writer,"other",**args)
    with test.assertRaises(PersistenceError):
        PostgresAuthenticatedInvoiceImport(reader,endpoint=endpoint,policy=policy).import_invoice(
            writer,project,**args)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.audit_events
            WHERE operation='billing.invoice_import' AND tenant_id='t' AND project_id=%s""",
            (project,)).fetchone(),(0,))
    report=service.import_invoice(writer,project,**args)
    test.assertEqual(report["evidence_authentication"],"pinned_ed25519_normalized_evidence")
    test.assertEqual(report["import_status"],"recorded")
    test.assertEqual(report["matched_micro"],"60")
    test.assertEqual(report["comparison_status"],"incomplete_or_disputed")
    test.assertEqual(report["billing_status"],"not_accounted")
    test.assertFalse(report["settlement_performed"])
    test.assertFalse(report["raw_evidence_stored"])
    digest=report["import_receipt_sha256"]
    test.assertEqual(digest,hashlib.sha256(b"uai-billing-import-receipt-v1\0"+
        _canonical({k:v for k,v in report.items() if k!="import_receipt_sha256"})).hexdigest())
    # A new trusted service instance cannot import the same source ID.
    restarted=PostgresAuthenticatedInvoiceImport(database,endpoint=endpoint,policy=policy)
    with test.assertRaises(Conflict):
        restarted.import_invoice(writer,project,**args)
    changed=dict(invoice_doc,lines=[dict(invoice_doc["lines"][0],amount_micro=61)])
    with test.assertRaises(Conflict):
        restarted.import_invoice(writer,project,**dict(args,invoice=signed("invoice",changed)))
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT event_id,resource_id,actor_id FROM uai_persistence.audit_events
            WHERE operation='billing.invoice_import' AND tenant_id='t' AND project_id=%s""",
            (project,)).fetchall(),[(report["import_receipt_id"],digest,writer.user_id)])
        test.assertEqual(conn.execute("""SELECT usage_binding FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchall(),usage)
    from native_v19_billing_evidence_rehearsal import verify_legacy_retention
    pins=verify_legacy_retention(test,database,reader,writer,reviewer,worker,policy,tariff,invoice,report,endpoint)
    print("Native authenticated invoice: pinned signature, exact evidence, durable unique audit commitment and no settlement verified")
    return pins
