"""Disposable PostgreSQL global v19 inventory and staged v20 dual approval."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

from psycopg import sql

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_billing_schema_candidate import CANDIDATE
from platform_core.postgres_billing_upgrade_rehearsal import rehearse_billing_upgrade, _copy_verified
from platform_core.recovery import RecoveryError
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_billing_transition_candidate import verify_transition_inventory
from platform_core.postgres_billing_upgrade_approval import (
    BillingUpgradePolicy,billing_upgrade_payload,preview_billing_upgrade,
    verify_billing_upgrade_approval,
)
from platform_core.postgres_persistence import PostgresTarget
from platform_core.postgres_v19_recovery_candidate import _capture_candidate_connection


def verify_global_billing_approval(test,database,pins,writer,reviewer,*,runtime_roles):
    test.assertEqual((database.target.database,database.target.role),
        ("uai_ci_v19_reference","uai_ci_owner"))
    first,second=(Ed25519PrivateKey.generate() for _ in range(2))
    now=datetime.now(timezone.utc)
    manifest_key=b"g"*32
    with database.transaction(read_only=True) as conn:
        policy=BillingUpgradePolicy(database.target,NativeEndpoint(conn.info.host,int(conn.info.port)),
            writer.user_id,reviewer.user_id,first.public_key().public_bytes_raw(),
            second.public_key().public_bytes_raw(),(now-timedelta(minutes=10)).isoformat(),
            (now+timedelta(minutes=10)).isoformat())
        before=_capture_candidate_connection(conn,manifest_key)
        inventory=verify_transition_inventory(conn,pins=pins)
        test.assertIsNone(inventory["scope"])
        test.assertEqual(inventory["counts"],dict(imports=4,evidence=4,
            approved=1,disputed=1,unsettled=2,settled_usage=1))
        test.assertEqual(verify_transition_inventory(conn,pins=dict(reversed(list(pins.items())))),
            inventory)
        plan=preview_billing_upgrade(conn,policy=policy,pins=pins,manifest_key=manifest_key)
        test.assertEqual((plan["source_version"],plan["target_version"]),(19,20))
        test.assertEqual(plan["source_manifest_sha256"],before.digest)
        test.assertEqual(plan["inventory_sha256"],inventory["sha256"])
        test.assertEqual(plan["counts"],inventory["counts"])
        test.assertEqual(plan["target_migration_sha256"],CANDIDATE.digest)
        approvals=dict(operator_signature=first.sign(billing_upgrade_payload(policy,plan,"operator")),
            reviewer_signature=second.sign(billing_upgrade_payload(policy,plan,"reviewer")))
        args=dict(policy=policy,pins=pins,manifest_key=manifest_key,plan=plan,consent=True,**approvals)
        test.assertEqual(verify_billing_upgrade_approval(conn,**args),plan)
        with test.assertRaises(AccessDenied):
            verify_billing_upgrade_approval(conn,**dict(args,consent=False))
        with test.assertRaises(IntegrityError):
            verify_billing_upgrade_approval(conn,**dict(args,reviewer_signature=approvals["operator_signature"]))
        with test.assertRaises(IntegrityError):
            verify_billing_upgrade_approval(conn,**dict(args,manifest_key=b"x"*32))
        with test.assertRaises(IntegrityError):
            verify_billing_upgrade_approval(conn,**dict(args,plan=dict(plan,target_version=21)))
        with test.assertRaises(IntegrityError):
            verify_billing_upgrade_approval(conn,**dict(args,pins=dict(list(pins.items())[:-1])))
        expired=replace(policy,valid_from=(now-timedelta(minutes=30)).isoformat(),
            valid_until=(now-timedelta(minutes=20)).isoformat())
        with test.assertRaises(AccessDenied):
            verify_billing_upgrade_approval(conn,**dict(args,policy=expired))
        with test.assertRaises(AccessDenied):
            preview_billing_upgrade(conn,policy=replace(policy,target=PostgresTarget(
                database.target.database,"wrong_owner")),pins=pins,manifest_key=manifest_key)
        with test.assertRaises(ValueError):
            replace(policy,reviewer_key=policy.operator_key)
        test.assertEqual(_capture_candidate_connection(conn,manifest_key),before)
    # The ordinary reference has live CONNECT grants. Do not treat it as
    # an isolated migration target until the disposable fixture is fenced.
    with database.transaction() as conn:
        with test.assertRaises(RecoveryError):
            rehearse_billing_upgrade(conn,**args)
    with database.transaction() as conn:
        for role in runtime_roles:
            conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(
                sql.Identifier(database.target.database),sql.Identifier(role)))
    try:
        with database.transaction() as conn:
            with test.assertRaises(AccessDenied):
                rehearse_billing_upgrade(conn,**dict(args,consent=False))
            conn.execute("CREATE SCHEMA uai_recovery_hold")
            with test.assertRaises(PersistenceError):
                rehearse_billing_upgrade(conn,**args)
            conn.execute("DROP SCHEMA uai_recovery_hold")
            with test.assertRaises(IntegrityError):
                rehearse_billing_upgrade(conn,**dict(args,reviewer_signature=approvals["operator_signature"]))
            def fail_after_copy(connection,pins):
                _copy_verified(connection,pins)
                raise IntegrityError("injected post-copy failure")
            with patch("platform_core.postgres_billing_upgrade_rehearsal._copy_verified",
                    side_effect=fail_after_copy):
                with test.assertRaises(IntegrityError):
                    rehearse_billing_upgrade(conn,**args)
            test.assertEqual(_capture_candidate_connection(conn,manifest_key),before)
            result=rehearse_billing_upgrade(conn,**args)
            test.assertTrue(result["rolled_back"])
            test.assertEqual(result["counts"],inventory["counts"])
            test.assertEqual(result["source_manifest_sha256"],before.digest)
            test.assertNotEqual(result["staged_manifest_sha256"],before.digest)
        with database.transaction(read_only=True) as conn:
            test.assertEqual(_capture_candidate_connection(conn,manifest_key),before)
    finally:
        with database.transaction() as conn:
            for role in runtime_roles:
                conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(database.target.database),sql.Identifier(role)))
    print("Native v20 global billing inventory: independent approval, isolated copy and rollback verified")

