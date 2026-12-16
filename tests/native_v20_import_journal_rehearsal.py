"""Disposable PostgreSQL acceptance for repeated signed journal imports."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import json
import os
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,Conflict,IntegrityError
from platform_core.postgres_authenticated_invoice import SignedBillingEvidence,billing_evidence_payload
from platform_core.postgres_billing_evidence import BillingEvidenceKey
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_transition_candidate import _verify_import
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_v20_billing_read import verify_dedicated_invoice
from platform_core.postgres_v20_durable_readback import read_durable_billing_chain
from platform_core.postgres_v20_import_journal import (
    checkpoint_from_settled_readback,preview_journal_import,journal_import_payload,
    commit_journal_import,_append,
)


def verify_import_journal(test,database,*,prior,upgrade_policy,manifest_key,issuer,key,
        actor,reviewer,import_result,settlement_policy,settlement_result,tools):
    root=read_durable_billing_chain(database,prior=prior,upgrade_policy=upgrade_policy,
        manifest_key=manifest_key,issuer=issuer,evidence_key=key,actor=actor,reviewer=reviewer,
        prior_approval=import_result["approval_sha256"],prior_manifest=import_result["post_manifest_sha256"],
        settlement_policy=settlement_policy,settlement_approval=settlement_result["approval_sha256"],
        settlement_manifest=settlement_result["post_manifest_sha256"],isolated=True,consent=True)
    checkpoint=checkpoint_from_settled_readback(root)
    root_issuer,root_key=issuer,key
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        _,_,_,tariff,invoice,*_=_verify_import(conn,issuer=issuer,key=key,import_id=root["import_receipt_id"])
        roots=tuple(conn.execute("SELECT * FROM uai_billing_v20_write."+t).fetchall()
            for t in ("receipt","settlement_receipt"))
        original=conn.execute("SELECT count(*) FROM uai_persistence.billing_invoice_imports").fetchone()[0]
    now=datetime.now(timezone.utc)
    start,end=(now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat()
    signer=Ed25519PrivateKey.generate()
    issuer=replace(issuer,public_key=signer.public_key().public_bytes_raw(),
        valid_from=start,valid_until=end)
    key=BillingEvidenceKey("journal-fixture",os.urandom(32))
    def signed(kind,doc,scope=issuer):
        raw=json.dumps(doc,sort_keys=True,separators=(",",":")).encode()
        value=SignedBillingEvidence(raw,now.isoformat(),b"x"*64)
        return replace(value,signature=signer.sign(billing_evidence_payload(
            scope,kind,value.digest(),signed_at=value.signed_at)))
    tariff=signed("tariff",json.loads(tariff.raw))
    template=json.loads(invoice.raw)
    def operation(cp,index):
        op,rev=(Ed25519PrivateKey.generate() for _ in range(2))
        policy=BillingUpgradePolicy(database.target,upgrade_policy.endpoint,actor.user_id,reviewer.user_id,
            op.public_key().public_bytes_raw(),rev.public_key().public_bytes_raw(),start,end)
        invoice=signed("invoice",dict(template,source_id="journal-invoice-"+str(index)))
        args=dict(checkpoint=cp,policy=policy,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
            root_import_policy=prior,root_settlement_policy=settlement_policy,
            issuer=issuer,evidence_key=key,actor=actor,reviewer=reviewer,tariff=tariff,invoice=invoice,isolated=True)
        def preview(**changes):
            return preview_journal_import(database,**dict(args,**changes))
        def commit(plan,**changes):
            signatures=dict(operator_signature=op.sign(journal_import_payload(policy,plan,"operator")),
                reviewer_signature=rev.sign(journal_import_payload(policy,plan,"reviewer")))
            return commit_journal_import(database,**dict(dict(args,plan=plan,consent=True,**signatures),**changes))
        return preview,commit,policy,invoice
    preview,commit,policy,invoice=operation(checkpoint,1)
    plan=preview()
    test.assertEqual(preview(),plan)
    for pinned in (prior,settlement_policy):
        for reused in (pinned.operator_key,pinned.reviewer_key):
            with test.assertRaises(AccessDenied):
                preview(policy=replace(policy,operator_key=reused))
            with test.assertRaises(AccessDenied):
                commit(plan,policy=replace(policy,reviewer_key=reused))
    with test.assertRaises(IntegrityError):
        preview(root_import_policy=replace(prior,operator_key=policy.operator_key))
    with test.assertRaises(IntegrityError):
        commit(plan,root_settlement_policy=replace(settlement_policy,reviewer_key=policy.reviewer_key))
    with test.assertRaises(AccessDenied):
        preview(issuer=replace(issuer,public_key=prior.operator_key))
    with test.assertRaises(AccessDenied):
        commit(plan,consent=False)
    with test.assertRaises(IntegrityError):
        commit(plan,reviewer_signature=b"x"*64)
    with test.assertRaises(IntegrityError):
        preview(checkpoint=dict(checkpoint,manifest_sha256="0"*64))
    with test.assertRaises(IntegrityError):
        commit(plan,evidence_key=replace(key,key=b"x"*32))
    def fail(conn,*values):
        _append(conn,*values)
        raise IntegrityError("injected journal append failure")
    with patch("platform_core.postgres_v20_import_journal._append",side_effect=fail):
        with test.assertRaisesRegex(IntegrityError,"injected journal append failure"):
            commit(plan)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regclass('uai_billing_v20_write.operation_journal')").fetchone(),(None,))
    with test.assertRaises(IntegrityError):
        commit(plan)
    first=commit(preview())
    cp=first["checkpoint"]
    test.assertEqual(cp["ordinal"],1)
    test.assertTrue(first["postcommit_verified"])
    with test.assertRaises(IntegrityError):
        preview()
    # Reused signing keys and duplicate invoice identity are independently denied.
    with test.assertRaises(AccessDenied):
        preview(checkpoint=cp)
    preview2,commit2,policy2,_=operation(cp,2)
    with test.assertRaises(AccessDenied):
        preview2(issuer=replace(issuer,public_key=policy.operator_key))
    with test.assertRaises(Conflict):
        preview2(invoice=invoice)
    second=commit2(preview2())
    final=second["checkpoint"]
    test.assertEqual(final["ordinal"],2)
    test.assertEqual(final["root_receipt_sha256"],checkpoint["root_receipt_sha256"])
    test.assertNotEqual(final["tip_sha256"],cp["tip_sha256"])
    test.assertFalse(second["payment_performed"])
    with test.assertRaises(IntegrityError):
        preview2()
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,final["manifest_sha256"])
        test.assertEqual(tuple(conn.execute("SELECT * FROM uai_billing_v20_write."+t).fetchall()
            for t in ("receipt","settlement_receipt")),roots)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_invoice_imports").fetchone(),(original+2,))
        test.assertEqual(conn.execute("SELECT ordinal FROM uai_billing_v20_write.operation_journal ORDER BY ordinal").fetchall(),[(1,),(2,)])
        for result in (first,second):
            verified=verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=result["import_receipt_id"])
            test.assertEqual({k:result[k] for k in verified},verified)
        test.assertFalse(conn.execute("SELECT pg_catalog.has_table_privilege('uai_ci_dispatch','uai_billing_v20_write.operation_journal','SELECT')").fetchone()[0])
    preview3,_,_,_=operation(final,3)
    next_plan=preview3()
    test.assertEqual(next_plan["parent_receipt_sha256"],final["tip_sha256"])
    with database.transaction() as conn:
        original_summary=conn.execute("SELECT result_json FROM uai_billing_v20_write.operation_journal WHERE ordinal=1").fetchone()[0]
        conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=1",('{"tampered":true}',))
    try:
        with test.assertRaises(IntegrityError):
            preview3()
    finally:
        with database.transaction() as conn:
            conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=1",(original_summary,))
    test.assertEqual(preview3(),next_plan)
    print("Native v20 import journal: two durable imports, parent checkpoint, stale and duplicate denial, rollback and tamper detection verified")
    from native_v20_settlement_journal_rehearsal import verify_settlement_journal
    settled,settlement_pins=verify_settlement_journal(test,database,checkpoint=final,root_import_policy=prior,
        root_settlement_policy=settlement_policy,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        issuer=issuer,key=key,actor=actor,reviewer=reviewer,imports=((first,policy),(second,policy2)))
    preview4,_,_,_=operation(settled,4)
    test.assertEqual(preview4()["parent_receipt_sha256"],settled["tip_sha256"])

    # Use a separate genuine measured execution generated before the
    # migration. No historical usage or settled marker is removed.
    project="native-journal-approved"
    with database.transaction(read_only=True) as conn:
        rows=conn.execute("""SELECT usage_binding,model,model_digest,prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage WHERE tenant_id=%s AND project_id=%s""",
            (issuer.tenant_id,project)).fetchall()
        test.assertEqual(len(rows),1)
        binding,model,digest,prompt,completion=rows[0]
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_outcomes
            WHERE tenant_id=%s AND project_id=%s""",(issuer.tenant_id,project)).fetchone(),(1,))
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.billing_settled_usage WHERE usage_binding=%s",
            (binding,)).fetchone())
    positive_issuer=replace(issuer,project_id=project)
    amount=prompt*2+completion*5
    header=dict(version=1,tenant_id=issuer.tenant_id,project_id=project,
        provider=positive_issuer.provider,account=positive_issuer.account,currency=positive_issuer.currency,
        period_start=(now-timedelta(days=1)).isoformat(),period_end=now.isoformat())
    positive_tariff=signed("tariff",dict(header,source_id="journal-approved-tariff",rates=[
        dict(model=model,model_digest=digest,prompt_micro_per_million=2000000,
            completion_micro_per_million=5000000)]),positive_issuer)
    def positive_import(cp,index):
        p,c,policy,_=operation(cp,index)
        invoice=signed("invoice",dict(header,source_id="journal-approved-"+str(index),lines=[
            dict(line_id="measured",usage_binding=binding,prompt_tokens=prompt,
                completion_tokens=completion,amount_micro=amount)]),positive_issuer)
        overrides=dict(issuer=positive_issuer,tariff=positive_tariff,invoice=invoice)
        return c(p(**overrides),**overrides),policy
    approved_import,approved_policy=positive_import(settled,5)
    overlap,overlap_policy=positive_import(approved_import["checkpoint"],6)
    from native_v20_settlement_journal_rehearsal import verify_approved_journal_settlement
    tip,positive_policy=verify_approved_journal_settlement(test,database,checkpoint=overlap["checkpoint"],
        root_import_policy=prior,root_settlement_policy=settlement_policy,
        upgrade_policy=upgrade_policy,manifest_key=manifest_key,issuer=positive_issuer,
        key=key,actor=actor,reviewer=reviewer,entry=approved_import,import_policy=approved_policy,
        overlap=overlap,overlap_policy=overlap_policy,binding=binding,amount=amount)

    from platform_core.postgres_v20_journal_readback import read_billing_journal
    import_pins={1:(policy,issuer,key,actor,reviewer),
        2:(policy2,issuer,key,actor,reviewer),
        5:(approved_policy,positive_issuer,key,actor,reviewer),
        6:(overlap_policy,positive_issuer,key,actor,reviewer)}
    settlement_pins[7]=positive_policy
    read_args=dict(checkpoint=tip,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=prior,root_settlement_policy=settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,isolated=True,consent=True)
    def read(**changes):
        return read_billing_journal(database,**dict(read_args,**changes))
    verified=read()
    test.assertEqual(read(),verified)
    test.assertEqual(verified["verified_operations"],7)
    test.assertTrue(verified["verified"])
    test.assertFalse(verified["payment_performed"])
    test.assertFalse(verified["runtime_activated"])
    test.assertEqual(verified["root"]["disposition"],"approved")
    test.assertEqual([(i["import_ordinal"],i["settlement_ordinal"],i["disposition"])
        for i in verified["imports"]],[(1,3,"disputed"),(2,4,"disputed"),
        (5,7,"approved"),(6,None,"unsettled")])
    test.assertEqual(verified["imports"][2]["approved_micro"],amount)
    with test.assertRaises(AccessDenied):
        read(consent=False)
    with test.assertRaises(AccessDenied):
        read(reviewer=actor)
    with test.assertRaises(IntegrityError):
        read(checkpoint=dict(tip,tip_sha256="0"*64))
    with test.assertRaises(ValueError):
        read(settlement_pins={3:settlement_pins[3],4:settlement_pins[4]})
    with test.assertRaises(IntegrityError):
        read(settlement_pins=settlement_pins | {7:settlement_pins[3]})
    with test.assertRaises(IntegrityError):
        read(import_pins=import_pins | {5:(approved_policy,positive_issuer,
            replace(key,key=b"x"*32),actor,reviewer)})
    with test.assertRaises(IntegrityError):
        read(root_issuer=replace(root_issuer,public_key=prior.operator_key))
    with test.assertRaises(IntegrityError):
        read(import_pins=import_pins | {5:(approved_policy,
            replace(positive_issuer,public_key=policy.operator_key),key,actor,reviewer)})
    with database.transaction() as conn:
        stored=conn.execute("SELECT result_json FROM uai_billing_v20_write.operation_journal WHERE ordinal=7").fetchone()[0]
        conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=7",
            ('{"tampered":true}',))
    try:
        with test.assertRaises(IntegrityError):
            read()
    finally:
        with database.transaction() as conn:
            conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=7",(stored,))
    test.assertEqual(read(),verified)
    print("Native v20 standalone journal readback: seven operations, exact trust pins, signed evidence and tamper rejection verified")

    from native_v20_journal_archive_rehearsal import verify_journal_archive
    verify_journal_archive(test,database,read_args=read_args,verified=verified,tools=tools)
