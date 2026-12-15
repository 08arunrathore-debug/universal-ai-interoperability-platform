"""Real committed v20 rollback-only billing write acceptance."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
import os
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,Conflict,IntegrityError
from platform_core.postgres_authenticated_invoice import BillingIssuerPolicy,SignedBillingEvidence,billing_evidence_payload
from platform_core.postgres_billing_evidence import BillingEvidenceKey
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_settlement import SettlementPolicy,settlement_payload,_settlement_id,_usage_id
from platform_core.postgres_billing_transition_candidate import _verify_import
from platform_core.postgres_billing_upgrade_rehearsal import _insert_import_projection,_insert_settlement_projection
from platform_core.postgres_v20_billing_write_rehearsal import rehearse_v20_billing_writes
from platform_core.postgres_v20_billing_read import verify_dedicated_invoice


def verify_v20_billing_writes(test,database,pins,writer,reviewer,*,policy,manifest_key):
    # This scope has fully priced usage which is already settled. Verify
    # approval preview and deduplication, then record a dispute instead.
    (tenant,project,ident),(old_issuer,old_key,_)=next(
        (k,v) for k,v in pins.items() if k[1]=="native-supervised-task" and v[2] is not None)
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        _,_,_,old_tariff,old_invoice,*_=_verify_import(conn,issuer=old_issuer,key=old_key,import_id=ident)
        baseline=conn.execute("SELECT count(*) FROM uai_persistence.billing_invoice_imports").fetchone()
    now=datetime.now(timezone.utc)
    start,end=(now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat()
    signer,operator,reviewer_key=(Ed25519PrivateKey.generate() for _ in range(3))
    issuer=replace(old_issuer,public_key=signer.public_key().public_bytes_raw(),valid_from=start,valid_until=end)
    key=BillingEvidenceKey("v20-write-fixture",os.urandom(32))
    settlement=SettlementPolicy(database.target.database,tenant,project,writer.user_id,reviewer.user_id,
        operator.public_key().public_bytes_raw(),reviewer_key.public_key().public_bytes_raw(),start,end)
    def signed(kind,document):
        raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
        value=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
        return replace(value,signature=signer.sign(billing_evidence_payload(
            issuer,kind,value.digest(),signed_at=value.signed_at)))
    tariff=signed("tariff",json.loads(old_tariff.raw))
    invoice=signed("invoice",dict(json.loads(old_invoice.raw),source_id="v20-write-rehearsal"))
    args=dict(upgrade_policy=policy,manifest_key=manifest_key,issuer=issuer,evidence_key=key,
        actor=writer,reviewer=reviewer,isolated=True,consent=True)
    with test.assertRaises(AccessDenied):
        with rehearse_v20_billing_writes(database,**dict(args,consent=False)):
            pass
    with rehearse_v20_billing_writes(database,**args) as session:
        with test.assertRaises(AccessDenied):
            session.import_invoice(tariff=tariff,invoice=invoice)
        with test.assertRaises(IntegrityError):
            session.import_invoice(tariff=tariff,invoice=replace(invoice,signature=b"x"*64),consent=True)
        def fail_import(conn,*values):
            _insert_import_projection(conn,*values)
            raise IntegrityError("injected dedicated import failure")
        with patch("platform_core.postgres_v20_billing_write_rehearsal._insert_import_projection",side_effect=fail_import):
            with test.assertRaisesRegex(IntegrityError,"injected dedicated import failure"):
                session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
        imported=session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
        test.assertTrue(imported["verified"])
        test.assertEqual(imported["disposition"],"unsettled")
        import_id=imported["import_receipt_id"]
        with test.assertRaises(Conflict):
            session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
        def sign(decision):
            return dict(operator_signature=operator.sign(settlement_payload(settlement,decision,"operator")),
                reviewer_signature=reviewer_key.sign(settlement_payload(settlement,decision,"reviewer")))
        def record(decision,**changes):
            return session.record_settlement(policy=settlement,import_id=import_id,decision=decision,
                **dict(dict(consent=True,**sign(decision)),**changes))
        approved=session.preview_settlement(policy=settlement,import_id=import_id,disposition="approved")
        with test.assertRaisesRegex(Conflict,"usage already settled"):
            record(approved)
        disputed=session.preview_settlement(policy=settlement,import_id=import_id,disposition="disputed")
        with test.assertRaises(IntegrityError):
            record(disputed,reviewer_signature=sign(disputed)["operator_signature"])
        def fail_settlement(conn,*values):
            _insert_settlement_projection(conn,*values)
            raise IntegrityError("injected settlement projection failure")
        with patch("platform_core.postgres_v20_billing_write_rehearsal._insert_settlement_projection",side_effect=fail_settlement):
            with test.assertRaisesRegex(IntegrityError,"injected settlement projection failure"):
                record(disputed)
        result=record(disputed)
        test.assertEqual(result["disposition"],"disputed")
        test.assertEqual(result["approved_micro"],0)
        test.assertEqual(result["held_micro"],imported["invoice_micro"])
        test.assertEqual(result["settled_usage_count"],0)
        test.assertFalse(result["payment_performed"])
        with test.assertRaises(Conflict):
            record(disputed)
    with test.assertRaises(AccessDenied):
        session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_invoice_imports").fetchone(),baseline)
        test.assertEqual(conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",(import_id,)).fetchone(),None)
    print("Native v20 transactional billing writes: atomic import and evidence, duplicate usage denial, signed dispute and complete rollback verified")


def verify_v20_approved_usage(test,database,writer,reviewer,*,policy,manifest_key):
    """Settle previously unused measured HTTP fixture usage without editing history."""
    tenant,project="t","native-task-api"
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        usage=conn.execute("""SELECT usage_binding,model,model_digest,prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage WHERE tenant_id=%s AND project_id=%s""",
            (tenant,project)).fetchall()
        test.assertEqual(len(usage),1)
        binding,model,digest,prompt,completion=usage[0]
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_outcomes
            WHERE tenant_id=%s AND project_id=%s""",(tenant,project)).fetchone(),(1,))
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.billing_settled_usage WHERE usage_binding=%s",
            (binding,)).fetchone())
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",
            (_usage_id(binding),)).fetchone())
        original_markers=conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone()[0]
    now=datetime.now(timezone.utc)
    start,end=(now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat()
    signer,operator,reviewer_key=(Ed25519PrivateKey.generate() for _ in range(3))
    issuer=BillingIssuerPolicy(tenant,project,"v20-approval-fixture","fixture-account","USD",
        "fixture-issuer","trusted_adapter",signer.public_key().public_bytes_raw(),start,end)
    key=BillingEvidenceKey("v20-approved-fixture",os.urandom(32))
    settlement=SettlementPolicy(database.target.database,tenant,project,writer.user_id,reviewer.user_id,
        operator.public_key().public_bytes_raw(),reviewer_key.public_key().public_bytes_raw(),start,end)
    header=dict(version=1,tenant_id=tenant,project_id=project,provider=issuer.provider,
        account=issuer.account,currency="USD",period_start=(now-timedelta(days=1)).isoformat(),
        period_end=now.isoformat())
    amount=prompt*2+completion*5
    tariff_doc=dict(header,source_id="v20-approved-tariff",rates=[dict(model=model,
        model_digest=digest,prompt_micro_per_million=2000000,completion_micro_per_million=5000000)])
    invoice_doc=dict(header,source_id="v20-approved-invoice",lines=[dict(line_id="measured-line",
        usage_binding=binding,prompt_tokens=prompt,completion_tokens=completion,amount_micro=amount)])
    def signed(kind,document):
        raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
        value=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
        return replace(value,signature=signer.sign(billing_evidence_payload(
            issuer,kind,value.digest(),signed_at=value.signed_at)))
    tariff=signed("tariff",tariff_doc)
    invoice=signed("invoice",invoice_doc)
    overlap=signed("invoice",dict(invoice_doc,source_id="v20-approved-overlap"))
    args=dict(upgrade_policy=policy,manifest_key=manifest_key,issuer=issuer,evidence_key=key,
        actor=writer,reviewer=reviewer,isolated=True,consent=True)
    with rehearse_v20_billing_writes(database,**args) as session:
        imported=session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
        ident=imported["import_receipt_id"]
        other=session.import_invoice(tariff=tariff,invoice=overlap,consent=True)["import_receipt_id"]
        def preview(import_id):
            return session.preview_settlement(policy=settlement,import_id=import_id,disposition="approved")
        def record(import_id,decision):
            return session.record_settlement(policy=settlement,import_id=import_id,decision=decision,
                operator_signature=operator.sign(settlement_payload(settlement,decision,"operator")),
                reviewer_signature=reviewer_key.sign(settlement_payload(settlement,decision,"reviewer")),
                consent=True)
        decision=preview(ident)
        test.assertEqual((decision["approved_micro"],decision["held_micro"]),(str(amount),"0"))
        conn=session._check()
        def fail_after_marker(connection,*values):
            _insert_settlement_projection(connection,*values)
            raise IntegrityError("injected approved marker failure")
        with patch("platform_core.postgres_v20_billing_write_rehearsal._insert_settlement_projection",
                side_effect=fail_after_marker):
            with test.assertRaisesRegex(IntegrityError,"injected approved marker failure"):
                record(ident,decision)
        for table,field,value in (
                ("billing_settlement_decisions","settlement_id",_settlement_id(ident)),
                ("billing_settled_usage","usage_binding",binding),
                ("audit_events","event_id",_settlement_id(ident)),
                ("audit_events","event_id",_usage_id(binding))):
            test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence."+table+" WHERE "+field+"=%s",
                (value,)).fetchone())
        result=record(ident,decision)
        test.assertEqual((result["disposition"],result["approved_micro"],result["held_micro"],
            result["settled_usage_count"],result["payment_performed"]),("approved",amount,0,1,False))
        test.assertEqual(verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=ident,
            settlement_policy=settlement),result)
        test.assertEqual(conn.execute("""SELECT tenant_id,project_id,settlement_id,marker_id,disposition
            FROM uai_persistence.billing_settled_usage WHERE usage_binding=%s""",(binding,)).fetchall(),
            [(tenant,project,_settlement_id(ident),_usage_id(binding),"approved")])
        with test.assertRaisesRegex(Conflict,"usage already settled"):
            record(other,preview(other))
        with test.assertRaises(Conflict):
            record(ident,decision)
        test.assertEqual(verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=other)["disposition"],
            "unsettled")
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone(),
            (original_markers+1,))
        test.assertEqual(conn.execute("""SELECT usage_binding,model,model_digest,prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage WHERE tenant_id=%s AND project_id=%s""",
            (tenant,project)).fetchall(),usage)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone(),
            (original_markers,))
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",
            (_usage_id(binding),)).fetchone())
    print("Native v20 approved usage: positive signed settlement, atomic marker rollback, overlapping invoice denial and source preservation verified")
