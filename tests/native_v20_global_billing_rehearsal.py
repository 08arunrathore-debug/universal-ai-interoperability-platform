"""Disposable PostgreSQL global v19 inventory and staged v20 dual approval."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
from unittest.mock import patch

from psycopg import sql

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_billing_schema_candidate import CANDIDATE, capture_candidate_connection
from platform_core.postgres_billing_upgrade_rehearsal import rehearse_billing_upgrade, _copy_verified, commit_isolated_billing_upgrade
from platform_core.recovery import RecoveryError
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_billing_transition_candidate import verify_transition_inventory
from platform_core.postgres_billing_upgrade_approval import (
    BillingUpgradePolicy,billing_upgrade_payload,preview_billing_upgrade,
    verify_billing_upgrade_approval,
)
from platform_core.postgres_persistence import PostgresTarget, SchemaMigrator, MigrationConflict
from platform_core.postgres_v19_recovery_candidate import _capture_candidate_connection
from platform_core.postgres_authenticated_invoice import _canonical, _sha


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



def verify_committed_billing_upgrade(test,database,pins,writer,reviewer):
    """Last operation on the disposable ordinary reference; never release it."""
    test.assertEqual(database.target,PostgresTarget("uai_ci_v19_reference","uai_ci_owner"))
    operator_key,reviewer_key=(Ed25519PrivateKey.generate() for _ in range(2))
    now=datetime.now(timezone.utc)
    manifest_key=b"c"*32
    with database.transaction(read_only=True) as conn:
        policy=BillingUpgradePolicy(database.target,NativeEndpoint(conn.info.host,int(conn.info.port)),
            writer.user_id,reviewer.user_id,operator_key.public_key().public_bytes_raw(),
            reviewer_key.public_key().public_bytes_raw(),(now-timedelta(minutes=10)).isoformat(),
            (now+timedelta(minutes=10)).isoformat())
        before=_capture_candidate_connection(conn,manifest_key)
        rehearsal=preview_billing_upgrade(conn,policy=policy,pins=pins,manifest_key=manifest_key)
        plan=preview_billing_upgrade(conn,policy=policy,pins=pins,manifest_key=manifest_key,
            operation="commit_billing_upgrade")
    def signatures(value):
        return dict(operator_signature=operator_key.sign(billing_upgrade_payload(policy,value,"operator")),
            reviewer_signature=reviewer_key.sign(billing_upgrade_payload(policy,value,"reviewer")))
    args=dict(policy=policy,pins=pins,manifest_key=manifest_key,plan=plan,
        isolated=True,consent=True,**signatures(plan))
    with test.assertRaises(AccessDenied):
        commit_isolated_billing_upgrade(database,**dict(args,isolated=False))
    with test.assertRaises(IntegrityError):
        commit_isolated_billing_upgrade(database,**(args|dict(plan=rehearsal)|signatures(rehearsal)))
    with database.transaction() as conn:
        with test.assertRaises(IntegrityError):
            rehearse_billing_upgrade(conn,**{k:v for k,v in args.items() if k!="isolated"})
    def fail_after_copy(conn,pins):
        _copy_verified(conn,pins)
        raise IntegrityError("fixture copy failure")
    with patch("platform_core.postgres_billing_upgrade_rehearsal._copy_verified",side_effect=fail_after_copy):
        with test.assertRaises(IntegrityError):
            commit_isolated_billing_upgrade(database,**args)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(_capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regclass('uai_persistence.billing_upgrade_receipts')").fetchone(),(None,))
    result=commit_isolated_billing_upgrade(database,**args)
    test.assertTrue(result["committed"])
    test.assertFalse(result["runtime_activated"])
    test.assertEqual(result["counts"],plan["counts"])
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,result["staged_manifest_sha256"])
        row=conn.execute("""SELECT source_version,target_version,plan_sha256,plan_json,
            operator_signature,reviewer_signature,copied_manifest_sha256
            FROM uai_persistence.billing_upgrade_receipts""").fetchall()
        test.assertEqual(row,[(19,20,_sha(_canonical(plan)),_canonical(plan).decode("ascii"),
            args["operator_signature"],args["reviewer_signature"],result["copied_manifest_sha256"])])
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.billing_invoice_imports""").fetchone(),(4,))
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.billing_evidence_bundles""").fetchone(),(4,))
        test.assertEqual(conn.execute("""SELECT disposition,count(*) FROM uai_persistence.billing_settlement_decisions
            GROUP BY disposition ORDER BY disposition""").fetchall(),[("approved",1),("disputed",1)])
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.billing_settled_usage""").fetchone(),(1,))
        test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
            'uai_ci_dispatch',current_database(),'CONNECT')""").fetchone()[0])
        test.assertFalse(conn.execute("""SELECT pg_catalog.has_table_privilege(
            'uai_ci_dispatch','uai_persistence.billing_upgrade_receipts','SELECT')""").fetchone()[0])
    with test.assertRaises(IntegrityError):
        commit_isolated_billing_upgrade(database,**args)
    with test.assertRaises(MigrationConflict):
        SchemaMigrator(database,target_version=19).status()
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,result["staged_manifest_sha256"])
    from native_v20_billing_read_rehearsal import verify_v20_billing_reads
    verify_v20_billing_reads(test,database,pins,writer,reviewer,policy=policy,manifest_key=manifest_key)
    from native_v20_billing_write_rehearsal import verify_v20_billing_writes,verify_v20_approved_usage
    verify_v20_billing_writes(test,database,pins,writer,reviewer,policy=policy,manifest_key=manifest_key)
    verify_v20_approved_usage(test,database,writer,reviewer,policy=policy,manifest_key=manifest_key)
    print("Native v20 committed isolated copy: signed single-use receipt, replay denial and offline persistence verified")
    return policy,manifest_key
