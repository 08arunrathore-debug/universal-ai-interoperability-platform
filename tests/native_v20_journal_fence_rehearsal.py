"""Disposable held journal fencing and separate rollback acceptance."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_fence_backup import _verify_hold
from platform_core.postgres_recovery_release import ReleaseEvidence,_install_guards
from platform_core.postgres_v20_journal_fence import (
    preview_journal_recovery,journal_recovery_payload,fence_held_billing_journal,
)
from platform_core.postgres_v20_recovery_fence import RecoveryApprovalPolicy
from platform_core.postgres_v20_durable_import import _sequence
from platform_core.recovery import RecoveryError


def verify_journal_fence(test,target,reference,path,key,*,failed,read_args,endpoint,expected_report,tools):
    op,rev=(Ed25519PrivateKey.generate() for _ in range(2))
    now=datetime.now(timezone.utc)
    approval=BillingUpgradePolicy(target.target,endpoint,"journal-recovery-operator","journal-recovery-reviewer",
        op.public_key().public_bytes_raw(),rev.public_key().public_bytes_raw(),
        (now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat())
    policy=RecoveryApprovalPolicy(approval,ReleaseEvidence(approval.operator,approval.reviewer,
        "1"*64,"2"*64,"3"*64))
    args=dict(read_args,policy=policy,reference_endpoint=endpoint)
    manifest_key=read_args["manifest_key"]
    def preview(db=target,**changes):
        return preview_journal_recovery(db,reference,path,key,**dict(args,**changes))
    def signatures(p,plan):
        return dict(operator_signature=op.sign(journal_recovery_payload(p,plan,"operator")),
            reviewer_signature=rev.sign(journal_recovery_payload(p,plan,"reviewer")))
    plan=preview()
    test.assertEqual(plan["reconciliation"],expected_report)
    sig=signatures(policy,plan)
    def fence(**changes):
        return fence_held_billing_journal(target,reference,path,key,
            **dict(dict(args,plan=plan,**sig),**changes))
    def billing(conn):
        return tuple(conn.execute("SELECT * FROM "+table+" ORDER BY "+order).fetchall()
            for table,order in (("uai_persistence.billing_invoice_imports","import_id"),
                ("uai_persistence.billing_evidence_bundles","evidence_id"),
                ("uai_persistence.billing_settlement_decisions","settlement_id"),
                ("uai_persistence.billing_settled_usage","usage_binding"),
                ("uai_persistence.execution_token_usage","usage_binding"),
                ("uai_billing_v20_write.receipt","singleton"),
                ("uai_billing_v20_write.settlement_receipt","singleton"),
                ("uai_billing_v20_write.operation_journal","ordinal")))
    with target.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        preserved=billing(conn)
    with test.assertRaises(AccessDenied):
        fence(consent=False)
    with test.assertRaises(IntegrityError):
        fence(reviewer_signature=sig["operator_signature"])
    with test.assertRaises(IntegrityError):
        fence(plan=dict(plan,operation="activate"))
    for reused in (read_args["root_issuer"].public_key,read_args["root_import_policy"].operator_key,
            read_args["import_pins"][5][0].reviewer_key,read_args["settlement_pins"][7].operator_key):
        with test.assertRaises(AccessDenied):
            preview(policy=replace(policy,approval=replace(approval,operator_key=reused)))
    expired=replace(policy,approval=replace(approval,
        valid_from=(now-timedelta(minutes=20)).isoformat(),valid_until=(now-timedelta(minutes=10)).isoformat()))
    with test.assertRaises(AccessDenied):
        preview(policy=expired)
    # An injected rollback may consume audit sequence values. Use a separate
    # restored target, never reset a sequence or retry an ambiguous outcome.
    failed_policy=replace(policy,approval=replace(approval,target=failed.target))
    failed_plan=preview(failed,policy=failed_policy)
    failed_args=dict(args,policy=failed_policy,plan=failed_plan,**signatures(failed_policy,failed_plan))
    with failed.transaction(read_only=True) as conn:
        failed_before=capture_candidate_connection(conn,manifest_key)
        failed_sequence=_sequence(conn)
    def fail(conn,tables):
        _install_guards(conn,tables)
        raise RecoveryError("injected held journal fence failure")
    with patch("platform_core.postgres_v20_journal_fence._install_guards",side_effect=fail):
        with test.assertRaisesRegex(RecoveryError,"injected held journal fence failure"):
            fence_held_billing_journal(failed,reference,path,key,**failed_args)
    with failed.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(capture_candidate_connection(conn,manifest_key),failed_before)
        test.assertGreater(_sequence(conn),failed_sequence)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_fence')").fetchone(),(None,))
    with test.assertRaises(RecoveryError):
        fence_held_billing_journal(failed,reference,path,key,**failed_args)
    with target.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
    result=fence()
    test.assertTrue(result["postcommit_verified"])
    test.assertTrue(result["held"])
    for field in ("release_authorized","runtime_activated","connect_granted","payment_performed","historical_projects_released"):
        test.assertFalse(result[field])
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,result["manifest_sha256"])
        test.assertEqual(billing(conn),preserved)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone(),(0,))
        test.assertEqual(conn.execute("SELECT schema_version,approval_sha256,sequence_next FROM uai_recovery_fence.release_receipt").fetchone(),
            (20,result["approval_sha256"],result["sequence_next"]))
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
    for table,column in (("billing_invoice_imports","source_id"),("billing_evidence_bundles","ciphertext_sha256"),
            ("billing_settlement_decisions","disposition"),("billing_settled_usage","marker_id")):
        with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
            with target.transaction() as conn:
                conn.execute("UPDATE uai_persistence."+table+" SET "+column+"="+column)
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"forbids truncate"):
        with target.transaction() as conn:
            conn.execute("TRUNCATE uai_persistence.billing_settled_usage")
    with test.assertRaises(RecoveryError):
        fence()
    print("Native v20 held journal fence: independent signatures, retained hold, rollback, preserved billing and historical mutation denial verified")

    from platform_core.postgres_v20_fenced_journal_readback import read_fenced_billing_journal
    cp=result["fence_checkpoint"]
    pins=dict(policy=policy,checkpoint=read_args["checkpoint"],fence_checkpoint=cp,
        upgrade_policy=read_args["upgrade_policy"],manifest_key=manifest_key,isolated=True,consent=True)
    def read(**changes):
        return read_fenced_billing_journal(target,path,key,**dict(pins,**changes))
    verified=read()
    test.assertTrue(verified["verified"])
    test.assertTrue(verified["held"])
    test.assertFalse(verified["release_authorized"])
    test.assertFalse(verified["runtime_activated"])
    test.assertEqual(verified["checkpoint"],cp)
    test.assertEqual(verified,read())
    with test.assertRaises(AccessDenied):
        read(consent=False)
    with test.assertRaises(ValueError):
        read(fence_checkpoint={})
    for field in ("manifest_sha256","approval_sha256","preserved_sha256","fence_sha256",
            "fence_acl_sha256","hold_acl_sha256","journal_checkpoint_sha256"):
        with test.assertRaises(RecoveryError):
            read(fence_checkpoint=dict(cp,**{field:"0"*64}))
    with test.assertRaises(RecoveryError):
        read(fence_checkpoint=dict(cp,sequence_next=cp["sequence_next"]+1))
    with test.assertRaises(RecoveryError):
        read(manifest_key=b"x"*32)
    with test.assertRaises(RecoveryError):
        read(policy=replace(policy,evidence=replace(policy.evidence,old_hosts_fenced="a"*64)))
    # Receipt and guard alterations are detectable despite intact platform rows.
    with target.transaction() as conn:
        conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports DISABLE TRIGGER recovery_guard_row")
    try:
        with test.assertRaises(RecoveryError):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports ENABLE ALWAYS TRIGGER recovery_guard_row")
    with target.transaction() as conn:
        conn.execute("UPDATE uai_recovery_fence.release_receipt SET reviewer_signature=%s",(b"x"*64,))
    try:
        with test.assertRaises(RecoveryError):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("UPDATE uai_recovery_fence.release_receipt SET reviewer_signature=%s",(sig["reviewer_signature"],))
    with target.transaction() as conn:
        conn.execute("GRANT USAGE ON SCHEMA uai_recovery_hold TO PUBLIC")
    try:
        with test.assertRaises(RecoveryError):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("REVOKE USAGE ON SCHEMA uai_recovery_hold FROM PUBLIC")
    test.assertEqual(verified,read())
    print("Native v20 fenced journal readback: independent checkpoint, historical signatures, guard and hold drift rejection verified")

    from native_v20_fenced_journal_archive_rehearsal import verify_fenced_journal_archive
    verify_fenced_journal_archive(test,target,path,key,tools=tools,pins=pins,verified=verified,reference=reference,read_args=read_args)
