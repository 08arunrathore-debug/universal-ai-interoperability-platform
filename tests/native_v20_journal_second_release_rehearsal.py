"""Disposable signed second journal release with a separate rollback target."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_fence_backup import _verify_hold,_hold_present
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_v20_durable_import import _sequence
from platform_core.postgres_v20_journal_second_release import (
    preview_second_journal_release,release_second_journal_hold,second_journal_release_payload,
    read_released_billing_journal,
    _receipt,
)
from platform_core.postgres_v20_recovery_fence import RecoveryApprovalPolicy
from platform_core.postgres_v20_fenced_journal_restore import verify_restored_fenced_journal
from platform_core.recovery import RecoveryError


def verify_second_journal_release(test,target,reference,source,key,*,failed,trust,pins,read_args):
    prior=pins["policy"]
    endpoint=prior.approval.endpoint
    op,rev=(Ed25519PrivateKey.generate() for _ in range(2))
    now=datetime.now(timezone.utc)
    approval=BillingUpgradePolicy(target.target,endpoint,"second-journal-operator","second-journal-reviewer",
        op.public_key().public_bytes_raw(),rev.public_key().public_bytes_raw(),
        (now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat())
    policy=RecoveryApprovalPolicy(approval,ReleaseEvidence(approval.operator,approval.reviewer,
        "4"*64,"5"*64,"6"*64))
    args=dict(read_args,original_source=trust["original_source"],original_key=trust["original_key"],
        policy=policy,prior=prior,reference_endpoint=endpoint,fence_checkpoint=pins["fence_checkpoint"])
    def preview(db=target,**changes):
        return preview_second_journal_release(db,reference,source,key,**dict(args,**changes))
    def signatures(p,plan):
        return dict(operator_signature=op.sign(second_journal_release_payload(p,plan,"operator")),
            reviewer_signature=rev.sign(second_journal_release_payload(p,plan,"reviewer")))
    plan=preview()
    test.assertEqual(plan,preview())
    sig=signatures(policy,plan)
    def release(**changes):
        return release_second_journal_hold(target,reference,source,key,
            **dict(dict(args,plan=plan,**sig),**changes))
    def snapshot(conn):
        return (capture_candidate_connection(conn,pins["manifest_key"]),_sequence(conn),
            conn.execute("SELECT * FROM uai_recovery_fence.release_receipt").fetchall(),
            conn.execute("SELECT * FROM uai_billing_v20_write.operation_journal ORDER BY ordinal").fetchall())
    with target.transaction(read_only=True) as conn:
        before=snapshot(conn)
    with test.assertRaises(AccessDenied):
        release(consent=False)
    with test.assertRaises(IntegrityError):
        release(reviewer_signature=sig["operator_signature"])
    with test.assertRaises(IntegrityError):
        release(plan=dict(plan,operation="activate"))
    for reused in (prior.approval.operator_key,read_args["root_issuer"].public_key,
            read_args["import_pins"][5][0].operator_key,read_args["settlement_pins"][7].reviewer_key):
        with test.assertRaises(AccessDenied):
            preview(policy=replace(policy,approval=replace(approval,operator_key=reused)))
    with test.assertRaises(AccessDenied):
        preview(policy=replace(policy,evidence=replace(policy.evidence,
            old_hosts_fenced=prior.evidence.old_hosts_fenced)))
    expired=replace(policy,approval=replace(approval,
        valid_from=(now-timedelta(minutes=20)).isoformat(),valid_until=(now-timedelta(minutes=10)).isoformat()))
    with test.assertRaises(AccessDenied):
        preview(policy=expired)
    with reference.transaction() as conn:
        conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports ADD CONSTRAINT unexpected CHECK (true)")
    try:
        # Reference drift changes the signed plan before any release write.
        with test.assertRaisesRegex(IntegrityError,"approved second journal recovery snapshot changed"):
            release()
        with target.transaction(read_only=True) as conn:
            _verify_hold(conn)
            test.assertEqual(snapshot(conn),before)
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_v20_release')").fetchone(),(None,))
    finally:
        with reference.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports DROP CONSTRAINT unexpected")
    failed_policy=replace(policy,approval=replace(approval,target=failed.target))
    failed_plan=preview(failed,policy=failed_policy)
    failed_args=dict(args,policy=failed_policy,plan=failed_plan,**signatures(failed_policy,failed_plan))
    with failed.transaction(read_only=True) as conn:
        failed_before=snapshot(conn)
    def fail(conn,*rest):
        _receipt(conn,*rest)
        raise RecoveryError("injected second journal release failure")
    with patch("platform_core.postgres_v20_journal_second_release._receipt",side_effect=fail):
        with test.assertRaisesRegex(RecoveryError,"injected second journal release failure"):
            release_second_journal_hold(failed,reference,source,key,**failed_args)
    with failed.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(snapshot(conn),failed_before)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_v20_release')").fetchone(),(None,))
    result=release()
    test.assertTrue(result["hold_removed"])
    test.assertTrue(result["postcommit_verified"])
    for field in ("historical_projects_released","runtime_activated","connect_granted","payment_performed"):
        test.assertFalse(result[field])
    with target.transaction(read_only=True) as conn:
        test.assertFalse(_hold_present(conn))
        test.assertEqual(snapshot(conn),before)
        test.assertEqual(conn.execute("SELECT approval_sha256 FROM uai_recovery_v20_release.receipt").fetchone(),
            (result["approval_sha256"],))
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
    with test.assertRaises(RecoveryError):
        release()
    with test.assertRaises(RecoveryError):
        verify_restored_fenced_journal(target,source,key,**dict(trust,endpoint=endpoint,
            manifest_key=pins["manifest_key"],isolated=True,consent=True))
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.billing_invoice_imports SET source_id=source_id")
    # Retain the actual commit checkpoint independently; never derive trust
    # from a later read of the destination receipt.
    retained=dict(result["release_checkpoint"])
    test.assertEqual(retained["approval_sha256"],result["approval_sha256"])
    def read(**changes):
        return read_released_billing_journal(target,reference,source,key,
            **dict(dict(args,release_checkpoint=retained),**changes))
    verified=read()
    test.assertTrue(verified["verified"])
    test.assertEqual(verified["release_checkpoint"],retained)
    test.assertEqual(verified,read())
    for field in ("historical_projects_released","runtime_activated","connect_granted","payment_performed"):
        test.assertFalse(verified[field])
    with test.assertRaises(AccessDenied):
        read(consent=False)
    with test.assertRaises(ValueError):
        read(release_checkpoint={"version":1})
    with test.assertRaises(IntegrityError):
        read(release_checkpoint=dict(retained,approval_sha256="0"*64))
    with test.assertRaises(IntegrityError):
        read(release_checkpoint=dict(retained,receipt_sha256="0"*64))

    # The complete checkpoint also binds the completion timestamp, which
    # is not part of either reviewer's signed approval plan.
    with target.transaction() as conn:
        completed=conn.execute("SELECT completed_at FROM uai_recovery_v20_release.receipt").fetchone()[0]
        conn.execute("UPDATE uai_recovery_v20_release.receipt SET completed_at=completed_at+interval '1 second'")
    try:
        with test.assertRaisesRegex(IntegrityError,"release checkpoint mismatch"):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("UPDATE uai_recovery_v20_release.receipt SET completed_at=%s",(completed,))
    with target.transaction() as conn:
        conn.execute("ALTER TABLE uai_recovery_v20_release.receipt ADD CONSTRAINT unexpected CHECK (true)")
    try:
        with test.assertRaisesRegex(IntegrityError,"release checkpoint mismatch"):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("ALTER TABLE uai_recovery_v20_release.receipt DROP CONSTRAINT unexpected")
    with target.transaction() as conn:
        conn.execute("UPDATE uai_recovery_v20_release.receipt SET operator_signature=reviewer_signature, reviewer_signature=operator_signature")
    try:
        with test.assertRaises(IntegrityError):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("UPDATE uai_recovery_v20_release.receipt SET operator_signature=reviewer_signature, reviewer_signature=operator_signature")
    with target.transaction() as conn:
        conn.execute("GRANT SELECT ON uai_recovery_v20_release.receipt TO PUBLIC")
    try:
        with test.assertRaisesRegex(RecoveryError,"receipt privileges changed"):
            read()
    finally:
        with target.transaction() as conn:
            conn.execute("REVOKE SELECT ON uai_recovery_v20_release.receipt FROM PUBLIC")
    test.assertEqual(verified,read())
    with target.transaction(read_only=True) as conn:
        test.assertEqual(snapshot(conn),before)
        test.assertFalse(_hold_present(conn))
    print("Native v20 second journal release and independent readback: distinct keys, independent reference, atomic hold removal, rollback and preserved historical fence verified")
