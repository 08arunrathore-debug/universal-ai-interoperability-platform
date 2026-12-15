"""Real disposable v20 second-recovery reconciliation and signed release."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_fence_backup import _verify_hold
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_v20_held_release import (
    preview_held_v20_release,held_release_payload,release_held_v20,_persist_receipt,
)
from platform_core.postgres_v20_recovery_fence import RecoveryApprovalPolicy
from platform_core.recovery import RecoveryError


def verify_held_v20_release(test,target,reference,archive,key,*,prior,upgrade_policy,
        manifest_key,endpoint,reference_endpoint,before,receipt):
    operator,reviewer=(Ed25519PrivateKey.generate() for _ in range(2))
    now=datetime.now(timezone.utc)
    approval=BillingUpgradePolicy(target.target,endpoint,"second-operator","second-reviewer",
        operator.public_key().public_bytes_raw(),reviewer.public_key().public_bytes_raw(),
        (now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat())
    policy=RecoveryApprovalPolicy(approval,ReleaseEvidence(approval.operator,approval.reviewer,
        "4"*64,"5"*64,"6"*64))
    inputs=dict(policy=policy,prior=prior,upgrade_policy=upgrade_policy,
        reference_endpoint=reference_endpoint,manifest_key=manifest_key,isolated=True)
    def preview(**changes):
        return preview_held_v20_release(target,reference,archive,key,**dict(inputs,**changes))
    plan=preview()
    signatures=dict(operator_signature=operator.sign(held_release_payload(policy,plan,"operator")),
        reviewer_signature=reviewer.sign(held_release_payload(policy,plan,"reviewer")))
    args=dict(inputs,plan=plan,consent=True,**signatures)
    def release(**changes):
        return release_held_v20(target,reference,archive,key,**dict(args,**changes))
    with test.assertRaises(AccessDenied):
        release(consent=False)
    with test.assertRaises(AccessDenied):
        preview(policy=replace(prior,approval=replace(prior.approval,target=target.target)))
    with test.assertRaises(AccessDenied):
        preview(policy=replace(policy,evidence=replace(policy.evidence,
            old_hosts_fenced=prior.evidence.old_hosts_fenced)))
    expired=replace(policy,approval=replace(approval,
        valid_from=(now-timedelta(minutes=20)).isoformat(),
        valid_until=(now-timedelta(minutes=10)).isoformat()))
    with test.assertRaises(AccessDenied):
        preview(policy=expired)
    with test.assertRaises(IntegrityError):
        release(reviewer_signature=signatures["operator_signature"])
    with test.assertRaises(IntegrityError):
        release(plan=dict(plan,operation="activate"))
    with reference.transaction() as conn:
        conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports ADD CONSTRAINT unexpected CHECK (true)")
    try:
        with test.assertRaises(RecoveryError):
            release()
    finally:
        with reference.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports DROP CONSTRAINT unexpected")
    def fail_after_receipt(conn,*values):
        _persist_receipt(conn,*values)
        raise RecoveryError("injected second-release receipt failure")
    with patch("platform_core.postgres_v20_held_release._persist_receipt",side_effect=fail_after_receipt):
        with test.assertRaisesRegex(RecoveryError,"injected second-release receipt failure"):
            release()
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_v20_release')").fetchone(),(None,))
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
    result=release()
    test.assertTrue(result["postcommit_verified"])
    test.assertTrue(result["hold_removed"])
    test.assertFalse(result["historical_projects_released"])
    test.assertFalse(result["runtime_activated"])
    test.assertFalse(result["connect_granted"])
    with target.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone(),(None,))
        test.assertEqual(conn.execute("SELECT schema_version,approval_sha256 FROM uai_recovery_v20_release.receipt").fetchone(),
            (20,result["approval_sha256"]))
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT approval_sha256,approval_json,operator_signature,reviewer_signature,completed_at FROM uai_recovery_fence.release_receipt").fetchall(),receipt)
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
        test.assertFalse(conn.execute("SELECT pg_catalog.has_table_privilege('uai_ci_dispatch','uai_recovery_v20_release.receipt','SELECT')").fetchone()[0])
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.billing_invoice_imports SET source_id=source_id")
    with test.assertRaises(RecoveryError):
        release()
    print("Native v20 second recovery: independent reference, fresh signatures, rollback, durable release and historical guard preservation verified")
