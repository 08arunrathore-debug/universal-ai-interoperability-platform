"""Disposable real v20 signed recovery fence acceptance."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_recovery_release import ReleaseEvidence,_install_guards
from platform_core.postgres_v20_recovery_fence import (
    RecoveryApprovalPolicy,preview_v20_recovery,recovery_approval_payload,fence_offline_v20,
)
from platform_core.recovery import RecoveryError


def verify_v20_fence(test,target,reference,source,key,*,failed,upgrade_policy,manifest_key,
        endpoint,reference_endpoint):
    operator,reviewer=(Ed25519PrivateKey.generate() for _ in range(2))
    now=datetime.now(timezone.utc)
    approval=BillingUpgradePolicy(target.target,endpoint,"recovery-operator","recovery-reviewer",
        operator.public_key().public_bytes_raw(),reviewer.public_key().public_bytes_raw(),
        (now-timedelta(minutes=5)).isoformat(),(now+timedelta(minutes=20)).isoformat())
    policy=RecoveryApprovalPolicy(approval,ReleaseEvidence(approval.operator,approval.reviewer,
        "1"*64,"2"*64,"3"*64))
    inputs=dict(policy=policy,upgrade_policy=upgrade_policy,reference_endpoint=reference_endpoint,
        manifest_key=manifest_key,isolated=True)
    with target.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        billing=conn.execute("""SELECT tenant_id,project_id,import_id,receipt_sha256
            FROM uai_persistence.billing_invoice_imports ORDER BY import_id""").fetchall()
        evidence=conn.execute("""SELECT evidence_id,ciphertext_sha256
            FROM uai_persistence.billing_evidence_bundles ORDER BY evidence_id""").fetchall()
    plan=preview_v20_recovery(target,reference,source,key,**inputs)
    signatures=dict(operator_signature=operator.sign(recovery_approval_payload(policy,plan,"operator")),
        reviewer_signature=reviewer.sign(recovery_approval_payload(policy,plan,"reviewer")))
    args=dict(inputs,plan=plan,consent=True,**signatures)
    def fence(**changes):
        return fence_offline_v20(target,reference,source,key,**dict(args,**changes))
    with test.assertRaises(AccessDenied):
        fence(consent=False)
    with test.assertRaises(IntegrityError):
        fence(reviewer_signature=signatures["operator_signature"])
    with test.assertRaises(IntegrityError):
        fence(plan=dict(plan,operation="activate"))
    expired=replace(policy,approval=replace(approval,
        valid_from=(now-timedelta(minutes=20)).isoformat(),
        valid_until=(now-timedelta(minutes=10)).isoformat()))
    with test.assertRaises(AccessDenied):
        fence(policy=expired)
    # A rollback can consume nontransactional audit sequence values.
    # Exercise failure on a separate restored target; never reset the
    # sequence or reuse its authorization to force another attempt.
    failed_policy=replace(policy,approval=replace(approval,target=failed.target))
    failed_inputs=dict(inputs,policy=failed_policy)
    failed_plan=preview_v20_recovery(failed,reference,source,key,**failed_inputs)
    failed_signatures=dict(operator_signature=operator.sign(recovery_approval_payload(failed_policy,failed_plan,"operator")),
        reviewer_signature=reviewer.sign(recovery_approval_payload(failed_policy,failed_plan,"reviewer")))
    with failed.transaction(read_only=True) as conn:
        failed_before=capture_candidate_connection(conn,manifest_key)
    def fail_after_guards(conn,tables):
        _install_guards(conn,tables)
        raise RecoveryError("injected v20 fence failure")
    with patch("platform_core.postgres_v20_recovery_fence._install_guards",side_effect=fail_after_guards):
        with test.assertRaisesRegex(RecoveryError,"injected v20 fence failure"):
            fence_offline_v20(failed,reference,source,key,**failed_inputs,
                plan=failed_plan,consent=True,**failed_signatures)
    with failed.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),failed_before)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_fence')").fetchone(),(None,))
    with test.assertRaises(RecoveryError):
        fence_offline_v20(failed,reference,source,key,**failed_inputs,
            plan=failed_plan,consent=True,**failed_signatures)
    with target.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
    result=fence()
    test.assertTrue(result["postcommit_verified"])
    test.assertFalse(result["runtime_activated"])
    test.assertFalse(result["connect_granted"])
    test.assertFalse(result["historical_projects_released"])
    with target.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT schema_version,approval_sha256
            FROM uai_recovery_fence.release_receipt""").fetchone(),(20,result["approval_sha256"]))
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,result["manifest_sha256"])
        test.assertEqual(conn.execute("""SELECT tenant_id,project_id,import_id,receipt_sha256
            FROM uai_persistence.billing_invoice_imports ORDER BY import_id""").fetchall(),billing)
        test.assertEqual(conn.execute("""SELECT evidence_id,ciphertext_sha256
            FROM uai_persistence.billing_evidence_bundles ORDER BY evidence_id""").fetchall(),evidence)
        test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
            'uai_ci_dispatch',current_database(),'CONNECT')""").fetchone()[0])
    for table,column in (("billing_invoice_imports","source_id"),
            ("billing_evidence_bundles","ciphertext_sha256"),
            ("billing_settlement_decisions","disposition"),("billing_settled_usage","marker_id")):
        with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
            with target.transaction() as conn:
                conn.execute("UPDATE uai_persistence."+table+" SET "+column+"="+column)
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"forbids truncate"):
        with target.transaction() as conn:
            conn.execute("TRUNCATE uai_persistence.billing_settled_usage")
    with test.assertRaises(RecoveryError):
        fence()
    print("Native v20 signed historical recovery: fresh approvals, atomic rollback, durable receipt and permanent billing guards verified")
    return policy
