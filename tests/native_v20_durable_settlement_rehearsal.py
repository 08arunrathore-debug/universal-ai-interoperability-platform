"""Disposable PostgreSQL acceptance of a durable chained settlement."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_settlement import SettlementPolicy,settlement_payload,_usage_id,_settlement_id
from platform_core.postgres_v20_billing_read import verify_dedicated_invoice
from platform_core.postgres_v20_durable_settlement import (
    preview_durable_settlement,durable_settlement_payload,commit_durable_settlement,_persist_receipt,
)


def verify_durable_settlement(test,database,*,prior,upgrade_policy,manifest_key,issuer,key,
        actor,reviewer,import_result,binding,amount,tools):
    now=datetime.now(timezone.utc)
    operator,reviewer_key=(Ed25519PrivateKey.generate() for _ in range(2))
    policy=SettlementPolicy(database.target.database,issuer.tenant_id,issuer.project_id,
        actor.user_id,reviewer.user_id,operator.public_key().public_bytes_raw(),
        reviewer_key.public_key().public_bytes_raw(),(now-timedelta(minutes=5)).isoformat(),
        (now+timedelta(minutes=20)).isoformat())
    args=dict(policy=policy,prior=prior,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        issuer=issuer,evidence_key=key,actor=actor,reviewer=reviewer,
        prior_approval=import_result["approval_sha256"],prior_manifest=import_result["post_manifest_sha256"],
        isolated=True)
    def preview(**changes):
        return preview_durable_settlement(database,**dict(dict(args,disposition="approved"),**changes))
    def signatures(plan):
        return dict(operator_signature=operator.sign(durable_settlement_payload(policy,plan,"operator")),
            reviewer_signature=reviewer_key.sign(durable_settlement_payload(policy,plan,"reviewer")),
            decision_operator_signature=operator.sign(settlement_payload(policy,plan["decision"],"operator")),
            decision_reviewer_signature=reviewer_key.sign(settlement_payload(policy,plan["decision"],"reviewer")))
    def commit(approved,**changes):
        return commit_durable_settlement(database,**dict(dict(args,plan=approved,consent=True,
            **signatures(approved)),**changes))
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        receipt=conn.execute("SELECT * FROM uai_billing_v20_write.receipt").fetchall()
        original=conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone()[0]
        usage=conn.execute("SELECT * FROM uai_persistence.execution_token_usage WHERE usage_binding=%s",(binding,)).fetchall()
    plan=preview()
    test.assertEqual(preview(),plan)
    test.assertEqual(plan["usage_bindings"],[binding])
    test.assertEqual(plan["decision"]["approved_micro"],str(amount))
    with test.assertRaises(AccessDenied):
        preview(policy=replace(policy,operator_key=prior.operator_key,reviewer_key=prior.reviewer_key))
    with test.assertRaises(AccessDenied):
        preview(isolated=False)
    with test.assertRaises(AccessDenied):
        preview(policy=replace(policy,valid_from=(now-timedelta(minutes=30)).isoformat(),
            valid_until=(now-timedelta(minutes=20)).isoformat()))
    for changes in (dict(prior_approval="0"*64),dict(prior_manifest="0"*64),
                    dict(evidence_key=replace(key,key=b"x"*32))):
        with test.assertRaises(IntegrityError):
            preview(**changes)
    with test.assertRaises(AccessDenied):
        commit(plan,consent=False)
    with test.assertRaises(IntegrityError):
        commit(plan,reviewer_signature=signatures(plan)["operator_signature"])
    with test.assertRaises(IntegrityError):
        commit(plan,decision_reviewer_signature=signatures(plan)["decision_operator_signature"])
    with test.assertRaises(IntegrityError):
        commit(plan,plan=dict(plan,prior_receipt_sha256="0"*64))
    def fail_receipt(conn,*values):
        _persist_receipt(conn,*values)
        raise IntegrityError("injected chained settlement receipt failure")
    with patch("platform_core.postgres_v20_durable_settlement._persist_receipt",side_effect=fail_receipt):
        with test.assertRaisesRegex(IntegrityError,"injected chained settlement receipt failure"):
            commit(plan)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT * FROM uai_billing_v20_write.receipt").fetchall(),receipt)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regclass('uai_billing_v20_write.settlement_receipt')").fetchone(),(None,))
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",
            (_usage_id(binding),)).fetchone())
    with test.assertRaises(IntegrityError):
        commit(plan)
    fresh=preview()
    test.assertGreater(fresh["sequence_next"],plan["sequence_next"])
    result=commit(fresh)
    test.assertTrue(result["committed"])
    test.assertTrue(result["postcommit_verified"])
    test.assertFalse(result["runtime_activated"])
    test.assertFalse(result["payment_performed"])
    test.assertEqual((result["disposition"],result["approved_micro"],result["held_micro"],
        result["settled_usage_count"]),("approved",amount,0,1))
    ident=import_result["import_receipt_id"]
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,result["post_manifest_sha256"])
        test.assertEqual(conn.execute("SELECT * FROM uai_billing_v20_write.receipt").fetchall(),receipt)
        test.assertEqual(conn.execute("SELECT approval_sha256,post_manifest_sha256 FROM uai_billing_v20_write.settlement_receipt").fetchone(),
            (result["approval_sha256"],result["post_manifest_sha256"]))
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone(),(original+1,))
        test.assertEqual(conn.execute("SELECT settlement_id,marker_id FROM uai_persistence.billing_settled_usage WHERE usage_binding=%s",
            (binding,)).fetchone(),(_settlement_id(ident),_usage_id(binding)))
        test.assertEqual(conn.execute("SELECT * FROM uai_persistence.execution_token_usage WHERE usage_binding=%s",(binding,)).fetchall(),usage)
        verified=verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=ident,settlement_policy=policy)
        test.assertEqual({k:result[k] for k in verified},verified)
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
        test.assertFalse(conn.execute("SELECT pg_catalog.has_table_privilege('uai_ci_dispatch','uai_billing_v20_write.settlement_receipt','SELECT')").fetchone()[0])
    with test.assertRaises(IntegrityError):
        commit(fresh)
    with test.assertRaises(IntegrityError):
        preview()
    from native_v20_durable_readback_rehearsal import verify_durable_readback
    verify_durable_readback(test,database,prior=prior,upgrade_policy=upgrade_policy,
        manifest_key=manifest_key,issuer=issuer,key=key,actor=actor,reviewer=reviewer,
        import_result=import_result,settlement_policy=policy,settlement_result=result)
    print("Native v20 durable settlement: independent signed receipt chain, rollback, approved usage and replay denial verified")
    from native_v20_import_journal_rehearsal import verify_import_journal
    verify_import_journal(test,database,prior=prior,upgrade_policy=upgrade_policy,
        manifest_key=manifest_key,issuer=issuer,key=key,actor=actor,reviewer=reviewer,
        import_result=import_result,settlement_policy=policy,settlement_result=result,tools=tools)
