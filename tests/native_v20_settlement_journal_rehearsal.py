"""Disposable acceptance for mixed import/settlement journal operations."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,Conflict,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_settlement import SettlementPolicy,settlement_payload,_usage_id,_settlement_id
from platform_core.postgres_v20_billing_read import verify_dedicated_invoice
from platform_core.postgres_v20_settlement_journal import (
    preview_journal_settlement,commit_journal_settlement,journal_settlement_payload,_append,
)


def verify_settlement_journal(test,database,*,checkpoint,root_import_policy,root_settlement_policy,
        upgrade_policy,manifest_key,issuer,key,actor,reviewer,imports):
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        original=conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone()[0]
        receipts=conn.execute("SELECT * FROM uai_billing_v20_write.operation_journal ORDER BY ordinal").fetchall()
    now=datetime.now(timezone.utc)
    start,end=(now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=15)).isoformat()
    def operation(cp,entry,import_policy):
        op,rev=(Ed25519PrivateKey.generate() for _ in range(2))
        policy=SettlementPolicy(database.target.database,issuer.tenant_id,issuer.project_id,
            actor.user_id,reviewer.user_id,op.public_key().public_bytes_raw(),
            rev.public_key().public_bytes_raw(),start,end)
        args=dict(checkpoint=cp,policy=policy,import_policy=import_policy,
            root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
            upgrade_policy=upgrade_policy,manifest_key=manifest_key,issuer=issuer,evidence_key=key,
            actor=actor,reviewer=reviewer,import_id=entry["import_receipt_id"],isolated=True)
        def preview(**changes):
            return preview_journal_settlement(database,**dict(dict(args,disposition="disputed"),**changes))
        def commit(plan,**changes):
            signatures=dict(operator_signature=op.sign(journal_settlement_payload(policy,plan,"operator")),
                reviewer_signature=rev.sign(journal_settlement_payload(policy,plan,"reviewer")),
                decision_operator_signature=op.sign(settlement_payload(policy,plan["decision"],"operator")),
                decision_reviewer_signature=rev.sign(settlement_payload(policy,plan["decision"],"reviewer")))
            return commit_journal_settlement(database,**dict(dict(args,plan=plan,consent=True,**signatures),**changes))
        return preview,commit,policy
    first,first_policy=imports[0]
    preview,commit,policy=operation(checkpoint,first,first_policy)
    plan=preview()
    test.assertEqual(preview(),plan)
    test.assertEqual(plan["usage_bindings"],[])
    with test.assertRaises(Conflict):
        preview(disposition="approved")
    with test.assertRaises(AccessDenied):
        preview(policy=replace(policy,operator_key=root_import_policy.operator_key))
    with test.assertRaises(IntegrityError):
        preview(import_policy=replace(first_policy,valid_until=end))
    with test.assertRaises(IntegrityError):
        preview(evidence_key=replace(key,key=b"x"*32))
    with test.assertRaises(AccessDenied):
        commit(plan,consent=False)
    with test.assertRaises(IntegrityError):
        commit(plan,reviewer_signature=b"x"*64)
    with test.assertRaises(IntegrityError):
        commit(plan,decision_reviewer_signature=b"x"*64)
    def fail(conn,*values):
        _append(conn,*values)
        raise IntegrityError("injected settlement append failure")
    with patch("platform_core.postgres_v20_settlement_journal._append",side_effect=fail):
        with test.assertRaisesRegex(IntegrityError,"injected settlement append failure"):
            commit(plan)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT * FROM uai_billing_v20_write.operation_journal ORDER BY ordinal").fetchall(),receipts)
    with test.assertRaises(IntegrityError):
        commit(plan)
    result=commit(preview())
    cp=result["checkpoint"]
    test.assertEqual(cp["ordinal"],3)
    test.assertEqual((result["disposition"],result["approved_micro"],result["held_micro"],
        result["settled_usage_count"]),("disputed",0,first["invoice_micro"],0))
    with test.assertRaises(IntegrityError):
        preview()
    # A fresh key pair cannot settle the same journal invoice twice.
    duplicate,_,_=operation(cp,first,first_policy)
    with test.assertRaises(Conflict):
        duplicate()
    second,second_policy=imports[1]
    preview2,commit2,policy2=operation(cp,second,second_policy)
    with test.assertRaises(Conflict):
        preview2(disposition="approved")
    result2=commit2(preview2())
    final=result2["checkpoint"]
    test.assertEqual(final["ordinal"],4)
    test.assertEqual(final["catalog_sha256"],checkpoint["catalog_sha256"])
    test.assertTrue(result2["postcommit_verified"])
    test.assertFalse(result2["payment_performed"])
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,final["manifest_sha256"])
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone(),(original,))
        test.assertEqual(conn.execute("SELECT * FROM uai_billing_v20_write.operation_journal ORDER BY ordinal LIMIT 2").fetchall(),receipts)
        for item,p in ((result,policy),(result2,policy2)):
            verified=verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=item["import_receipt_id"],settlement_policy=p)
            test.assertEqual({k:item[k] for k in verified},verified)
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
    print("Native v20 settlement journal: two durable disputes, mixed receipt chain, rollback, fresh keys and overlapping approval denial verified")
    return final,{3:policy,4:policy2}


def verify_approved_journal_settlement(test,database,*,checkpoint,root_import_policy,root_settlement_policy,
        upgrade_policy,manifest_key,issuer,key,actor,reviewer,entry,import_policy,overlap,overlap_policy,
        binding,amount):
    """Accept a positive approval without altering the measured source rows."""
    now=datetime.now(timezone.utc)
    def operation(cp,item,origin):
        op,rev=(Ed25519PrivateKey.generate() for _ in range(2))
        policy=SettlementPolicy(database.target.database,issuer.tenant_id,issuer.project_id,
            actor.user_id,reviewer.user_id,op.public_key().public_bytes_raw(),rev.public_key().public_bytes_raw(),
            (now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=15)).isoformat())
        args=dict(checkpoint=cp,policy=policy,import_policy=origin,root_import_policy=root_import_policy,
            root_settlement_policy=root_settlement_policy,upgrade_policy=upgrade_policy,
            manifest_key=manifest_key,issuer=issuer,evidence_key=key,actor=actor,reviewer=reviewer,
            import_id=item["import_receipt_id"],isolated=True)
        def preview():
            return preview_journal_settlement(database,**args,disposition="approved")
        def commit(plan):
            return commit_journal_settlement(database,**args,plan=plan,consent=True,
                operator_signature=op.sign(journal_settlement_payload(policy,plan,"operator")),
                reviewer_signature=rev.sign(journal_settlement_payload(policy,plan,"reviewer")),
                decision_operator_signature=op.sign(settlement_payload(policy,plan["decision"],"operator")),
                decision_reviewer_signature=rev.sign(settlement_payload(policy,plan["decision"],"reviewer")))
        return preview,commit,policy
    ident=entry["import_receipt_id"]
    def preserved(conn):
        return (conn.execute("SELECT * FROM uai_persistence.execution_token_usage WHERE usage_binding=%s",
                (binding,)).fetchall(),
            tuple(conn.execute("SELECT * FROM uai_billing_v20_write."+table).fetchall()
                for table in ("receipt","settlement_receipt")),
            conn.execute("SELECT * FROM uai_billing_v20_write.operation_journal ORDER BY ordinal LIMIT %s",
                (checkpoint["ordinal"],)).fetchall())
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        prior=preserved(conn)
        test.assertEqual(len(prior[0]),1)
        baseline=conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone()[0]
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",
            (_usage_id(binding),)).fetchone())
    preview,commit,policy=operation(checkpoint,entry,import_policy)
    plan=preview()
    test.assertEqual(plan["usage_bindings"],[binding])
    test.assertEqual((plan["decision"]["approved_micro"],plan["decision"]["held_micro"]),(str(amount),"0"))
    def fail(conn,*values):
        _append(conn,*values)
        raise IntegrityError("injected approved journal append failure")
    with patch("platform_core.postgres_v20_settlement_journal._append",side_effect=fail):
        with test.assertRaisesRegex(IntegrityError,"injected approved journal append failure"):
            commit(plan)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(preserved(conn),prior)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_billing_v20_write.operation_journal").fetchone(),
            (checkpoint["ordinal"],))
        for table,field,value in (("billing_settlement_decisions","settlement_id",_settlement_id(ident)),
                ("billing_settled_usage","usage_binding",binding),
                ("audit_events","event_id",_settlement_id(ident)),
                ("audit_events","event_id",_usage_id(binding))):
            test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence."+table+" WHERE "+field+"=%s",
                (value,)).fetchone())
    with test.assertRaises(IntegrityError):
        commit(plan)
    fresh=preview()
    test.assertGreater(fresh["sequence_next"],plan["sequence_next"])
    result=commit(fresh)
    final=result["checkpoint"]
    test.assertEqual(final["ordinal"],checkpoint["ordinal"]+1)
    test.assertEqual(final["root_receipt_sha256"],checkpoint["root_receipt_sha256"])
    test.assertTrue(result["postcommit_verified"])
    test.assertEqual((result["disposition"],result["approved_micro"],result["held_micro"],
        result["settled_usage_count"],result["payment_performed"],result["runtime_activated"]),
        ("approved",amount,0,1,False,False))
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,final["manifest_sha256"])
        test.assertEqual(preserved(conn),prior)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_settled_usage").fetchone(),
            (baseline+1,))
        test.assertEqual(conn.execute("""SELECT settlement_id,marker_id FROM uai_persistence.billing_settled_usage
            WHERE usage_binding=%s""",(binding,)).fetchone(),(_settlement_id(ident),_usage_id(binding)))
        verified=verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=ident,settlement_policy=policy)
        test.assertEqual({k:result[k] for k in verified},verified)
        test.assertEqual(verify_dedicated_invoice(conn,issuer=issuer,key=key,
            import_id=overlap["import_receipt_id"])["disposition"],"unsettled")
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
    with test.assertRaises(IntegrityError):
        commit(fresh)
    duplicate,_,_=operation(final,entry,import_policy)
    with test.assertRaises(Conflict):
        duplicate()
    overlapping,_,_=operation(final,overlap,overlap_policy)
    with test.assertRaisesRegex(Conflict,"usage already settled"):
        overlapping()
    print("Native v20 approved journal settlement: positive usage, durable marker, rollback, stale approval and overlap denial verified")
    return final,policy
