"""Disposable v20 signed one-shot durable invoice acceptance, after archive tests."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
import os
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError,Principal
from platform_core.postgres_authenticated_invoice import BillingIssuerPolicy,SignedBillingEvidence,billing_evidence_payload
from platform_core.postgres_billing_evidence import BillingEvidenceKey
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_v20_billing_read import verify_dedicated_invoice
from platform_core.postgres_v20_durable_import import (
    preview_durable_import,durable_import_payload,commit_durable_import,_persist_receipt,
)
from platform_core.postgres_v20_offline_archive import _snapshot
from platform_core.recovery import RecoveryError


def verify_durable_import(test,database,*,upgrade_policy,manifest_key,tools):
    test.assertEqual(database.target.database,"uai_ci_v19_reference")
    tenant,project="t","native-task-api"
    actor,reviewer=Principal(tenant,upgrade_policy.operator),Principal(tenant,upgrade_policy.reviewer)
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        usage=conn.execute("""SELECT usage_binding,model,model_digest,prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage WHERE tenant_id=%s AND project_id=%s""",
            (tenant,project)).fetchall()
        test.assertEqual(len(usage),1)
        binding,model,digest,prompt,completion=usage[0]
        counts=tuple(conn.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()[0]
            for table in ("billing_invoice_imports","billing_evidence_bundles","billing_settlement_decisions","billing_settled_usage"))
    now=datetime.now(timezone.utc)
    start,end=(now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat()
    signer,operator,reviewer_key=(Ed25519PrivateKey.generate() for _ in range(3))
    policy=BillingUpgradePolicy(database.target,upgrade_policy.endpoint,actor.user_id,reviewer.user_id,
        operator.public_key().public_bytes_raw(),reviewer_key.public_key().public_bytes_raw(),start,end)
    issuer=BillingIssuerPolicy(tenant,project,"v20-durable-fixture","fixture-account","USD",
        "fixture-issuer","trusted_adapter",signer.public_key().public_bytes_raw(),start,end)
    key=BillingEvidenceKey("v20-durable-fixture",os.urandom(32))
    header=dict(version=1,tenant_id=tenant,project_id=project,provider=issuer.provider,
        account=issuer.account,currency="USD",period_start=(now-timedelta(days=1)).isoformat(),
        period_end=now.isoformat())
    amount=prompt*2+completion*5
    def signed(kind,document):
        raw=json.dumps(document,sort_keys=True,separators=(",",":")).encode()
        value=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
        return replace(value,signature=signer.sign(billing_evidence_payload(
            issuer,kind,value.digest(),signed_at=value.signed_at)))
    tariff=signed("tariff",dict(header,source_id="durable-tariff",rates=[dict(model=model,
        model_digest=digest,prompt_micro_per_million=2000000,completion_micro_per_million=5000000)]))
    invoice=signed("invoice",dict(header,source_id="durable-invoice",lines=[dict(line_id="line",
        usage_binding=binding,prompt_tokens=prompt,completion_tokens=completion,amount_micro=amount)]))
    args=dict(policy=policy,upgrade_policy=upgrade_policy,manifest_key=manifest_key,issuer=issuer,
        evidence_key=key,actor=actor,reviewer=reviewer,tariff=tariff,invoice=invoice,isolated=True)
    def preview(**changes):
        return preview_durable_import(database,**dict(args,**changes))
    def signatures(plan):
        return dict(operator_signature=operator.sign(durable_import_payload(policy,plan,"operator")),
            reviewer_signature=reviewer_key.sign(durable_import_payload(policy,plan,"reviewer")))
    def commit(approved,**changes):
        return commit_durable_import(database,**dict(dict(args,plan=approved,consent=True,**signatures(approved)),**changes))
    plan=preview()
    test.assertEqual(preview(),plan)
    test.assertEqual(plan["source_manifest_sha256"],before.digest)
    test.assertEqual(plan["invoice_micro"],amount)
    with test.assertRaises(AccessDenied):
        preview(isolated=False)
    with test.assertRaises(AccessDenied):
        preview(policy=upgrade_policy)
    with test.assertRaises(AccessDenied):
        preview(reviewer=actor)
    expired=replace(policy,valid_from=(now-timedelta(minutes=30)).isoformat(),
        valid_until=(now-timedelta(minutes=20)).isoformat())
    with test.assertRaises(AccessDenied):
        preview(policy=expired)
    with test.assertRaises(AccessDenied):
        commit(plan,consent=False)
    with test.assertRaises(IntegrityError):
        commit(plan,reviewer_signature=signatures(plan)["operator_signature"])
    with test.assertRaises(IntegrityError):
        commit(plan,evidence_key=replace(key,key=os.urandom(32)))
    with test.assertRaises(IntegrityError):
        commit(plan,plan=dict(plan,invoice_micro=amount+1))
    def fail_after_receipt(conn,*values):
        _persist_receipt(conn,*values)
        raise IntegrityError("injected durable receipt failure")
    with patch("platform_core.postgres_v20_durable_import._persist_receipt",side_effect=fail_after_receipt):
        with test.assertRaisesRegex(IntegrityError,"injected durable receipt failure"):
            commit(plan)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_billing_v20_write')").fetchone(),(None,))
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",
            (plan["import_id"],)).fetchone())
    # The failed transaction consumed audit sequence numbers. Old signed
    # snapshots must not be reused after even a rolled-back write attempt.
    with test.assertRaises(IntegrityError):
        commit(plan)
    fresh=preview()
    test.assertGreater(fresh["sequence_next"],plan["sequence_next"])
    result=commit(fresh)
    test.assertTrue(result["committed"])
    test.assertTrue(result["postcommit_verified"])
    test.assertFalse(result["runtime_activated"])
    test.assertFalse(result["payment_performed"])
    test.assertEqual((result["invoice_micro"],result["disposition"]),(amount,"unsettled"))
    with database.transaction(read_only=True) as conn:
        post=capture_candidate_connection(conn,manifest_key)
        test.assertEqual(post.digest,result["post_manifest_sha256"])
        test.assertNotEqual(post,before)
        test.assertEqual(conn.execute("SELECT approval_sha256,post_manifest_sha256 FROM uai_billing_v20_write.receipt").fetchone(),
            (result["approval_sha256"],post.digest))
        test.assertEqual(tuple(conn.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()[0]
            for table in ("billing_invoice_imports","billing_evidence_bundles","billing_settlement_decisions","billing_settled_usage")),
            (counts[0]+1,counts[1]+1,counts[2],counts[3]))
        verified=verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=fresh["import_id"])
        test.assertEqual({k:result[k] for k in verified},verified)
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
        test.assertFalse(conn.execute("SELECT pg_catalog.has_table_privilege('uai_ci_dispatch','uai_billing_v20_write.receipt','SELECT')").fetchone()[0])
    with test.assertRaises(RecoveryError):
        commit(fresh)
    with test.assertRaises(RecoveryError):
        preview()
    with test.assertRaises(RecoveryError):
        _snapshot(database,upgrade_policy.endpoint,upgrade_policy,manifest_key,100000)
    print("Native v20 durable import: signed snapshot, atomic receipt, stale authorization denial, committed evidence and legacy archive refusal verified")
    from native_v20_durable_readback_rehearsal import verify_durable_readback
    verify_durable_readback(test,database,prior=policy,upgrade_policy=upgrade_policy,
        manifest_key=manifest_key,issuer=issuer,key=key,actor=actor,reviewer=reviewer,import_result=result)
    from native_v20_durable_settlement_rehearsal import verify_durable_settlement
    verify_durable_settlement(test,database,prior=policy,upgrade_policy=upgrade_policy,
        manifest_key=manifest_key,issuer=issuer,key=key,actor=actor,reviewer=reviewer,
        import_result=result,binding=binding,amount=amount,tools=tools)
