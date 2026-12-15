"""Disposable v19 evidence storage tests with synthetic signing and encryption keys."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
import os
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,Conflict,IntegrityError,NotFound
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_authenticated_invoice import (
    BillingIssuerPolicy,SignedBillingEvidence,PostgresAuthenticatedInvoiceImport,billing_evidence_payload,
)
from platform_core.postgres_billing_evidence import BillingEvidenceKey,PostgresBillingEvidenceVault,_event_id
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_billing_transition_candidate import verify_transition_inventory


def verify_legacy_retention(test,database,reader,writer,reviewer,worker,policy,tariff,invoice,report,endpoint):
    key=BillingEvidenceKey("fixture-legacy",os.urandom(32))
    vault=PostgresBillingEvidenceVault(database,endpoint=endpoint,key=key)
    project=policy.project_id
    ident=report["import_receipt_id"]
    args=dict(reviewer=reviewer,policy=policy,tariff=tariff,invoice=invoice,report=report,consent=True)
    fetch=dict(reviewer=reviewer,import_receipt_id=ident,consent=True)
    with test.assertRaises(NotFound):
        vault.get(writer,project,**fetch)
    with test.assertRaises(IntegrityError):
        vault.retain(writer,project,**dict(args,report=dict(report,matched_micro="999")))
    with database.transaction(read_only=True) as conn:
        with test.assertRaises(IntegrityError):
            verify_transition_inventory(conn,
                pins={(policy.tenant_id,project,ident):(policy,key,None)},
                scope=(policy.tenant_id,project))
    retained=vault.retain(writer,project,**args)
    test.assertEqual(retained["evidence_id"],_event_id(ident))
    with test.assertRaises(Conflict):
        vault.retain(writer,project,**args)
    restarted=PostgresBillingEvidenceVault(database,endpoint=endpoint,key=key)
    test.assertEqual(restarted.get(writer,project,**fetch),
        dict(policy=policy,tariff=tariff,invoice=invoice,report=report))
    with test.assertRaises(AccessDenied):
        restarted.get(writer,project,**dict(fetch,reviewer=worker))
    with test.assertRaises(ValueError):
        restarted.get(writer,project,**dict(fetch,consent=False))
    with test.assertRaises(PersistenceError):
        PostgresBillingEvidenceVault(reader,endpoint=endpoint,key=key).get(writer,project,**fetch)
    with test.assertRaises(IntegrityError):
        PostgresBillingEvidenceVault(database,endpoint=endpoint,key=replace(key,key=os.urandom(32))).get(
            writer,project,**fetch)
    with database.transaction(read_only=True) as conn:
        original=conn.execute("SELECT resource_id FROM uai_persistence.audit_events WHERE event_id=%s",
            (_event_id(ident),)).fetchone()[0]
        test.assertEqual(set(json.loads(original)),{"version","key_id","nonce","ciphertext"})
        test.assertNotIn(invoice.raw.decode(),original)
    # Fault injection by the disposable owner only, followed by exact restoration.
    with database.transaction() as conn:
        conn.execute("UPDATE uai_persistence.audit_events SET resource_id=%s WHERE event_id=%s",
            (original+" ",_event_id(ident)))
    try:
        with test.assertRaises(IntegrityError):
            restarted.get(writer,project,**fetch)
    finally:
        with database.transaction() as conn:
            conn.execute("UPDATE uai_persistence.audit_events SET resource_id=%s WHERE event_id=%s",
                (original,_event_id(ident)))
    test.assertEqual(restarted.get(writer,project,**fetch)["invoice"],invoice)
    # An originally unretained invoice can transition only after the
    # independently reviewed legacy retention step authenticates its evidence.
    with database.transaction(read_only=True) as conn:
        inventory=verify_transition_inventory(conn,
            pins={(policy.tenant_id,project,ident):(policy,key,None)},
            scope=(policy.tenant_id,project))
        test.assertEqual(inventory["counts"],dict(imports=1,evidence=1,approved=0,
            disputed=0,unsettled=1,settled_usage=0))

    return {(policy.tenant_id,project,ident):(policy,key,None)}


def verify_recovered_retention(test,database,writer,reviewer,worker,digest):
    project="v19-recovered-supervised-task"
    now=datetime.now(timezone.utc)
    with database.transaction(read_only=True) as conn:
        endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
        binding=conn.execute("""SELECT usage_binding FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchone()[0]
    signer=Ed25519PrivateKey.generate()
    policy=BillingIssuerPolicy("t",project,"recovery-fixture","account","USD","fixture-issuer",
        "trusted_adapter",signer.public_key().public_bytes_raw(),
        (now-timedelta(hours=1)).isoformat(),(now+timedelta(hours=1)).isoformat())
    header=dict(version=1,tenant_id="t",project_id=project,provider=policy.provider,
        account=policy.account,currency="USD",period_start=(now-timedelta(days=1)).isoformat(),
        period_end=now.isoformat())
    def signed(kind,document):
        raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
        value=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
        return replace(value,signature=signer.sign(billing_evidence_payload(
            policy,kind,value.digest(),signed_at=value.signed_at)))
    tariff=signed("tariff",dict(header,source_id="recovered-tariff",rates=[dict(
        model="fixture:tag",model_digest="a"*64,prompt_micro_per_million=2000000,
        completion_micro_per_million=5000000)]))
    invoice=signed("invoice",dict(header,source_id="recovered-invoice",lines=[dict(
        line_id="line",usage_binding=binding,prompt_tokens=20,completion_tokens=4,amount_micro=60)]))
    key=BillingEvidenceKey("recovered-fixture",os.urandom(32))
    importer=PostgresAuthenticatedInvoiceImport(database,endpoint=endpoint,policy=policy,
        recovery_activation=digest,evidence_key=key)
    args=dict(reviewer=reviewer,tariff=tariff,invoice=invoice,consent=True)
    # A failure in ciphertext persistence rolls back the import receipt too.
    with patch("platform_core.postgres_billing_evidence._insert",side_effect=PersistenceError("fixture retention fault")):
        with test.assertRaises(PersistenceError):
            importer.import_invoice(writer,project,**args)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.audit_events
            WHERE tenant_id='t' AND project_id=%s AND operation IN
            ('billing.invoice_import','billing.evidence_retained')""",(project,)).fetchone(),(0,))
    report=importer.import_invoice(writer,project,**args)
    test.assertTrue(report["raw_evidence_stored"])
    test.assertEqual(report["matched_micro"],"60")
    vault=PostgresBillingEvidenceVault(database,endpoint=endpoint,key=key,recovery_activation=digest)
    fetch=dict(reviewer=reviewer,import_receipt_id=report["import_receipt_id"],consent=True)
    test.assertEqual(vault.get(writer,project,**fetch),dict(policy=policy,tariff=tariff,invoice=invoice,report=report))
    with test.assertRaises(PersistenceError):
        vault.get(writer,"v19-after-release",**fetch)
    for wrong in (None,"0"*64):
        with test.assertRaises(PersistenceError):
            PostgresBillingEvidenceVault(database,endpoint=endpoint,key=key,recovery_activation=wrong).get(
                writer,project,**fetch)
    print("Native recovered v19 billing evidence: atomic retention rollback, verified retrieval and historical denial")
