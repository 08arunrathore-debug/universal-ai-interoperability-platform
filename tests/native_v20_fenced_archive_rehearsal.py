"""Disposable v20 fenced archive and held second restore acceptance."""
import os
from unittest.mock import Mock,patch

import psycopg

from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_fence_backup import _verify_hold
from platform_core.postgres_v20_fenced_archive import backup_fenced_v20,restore_fenced_v20
from platform_core.postgres_v20_offline_archive import restore_committed_v20
from platform_core.recovery import RecoveryError


def verify_fenced_v20_archive(test,source,target,failed,tools,root,*,policy,
        upgrade_policy,manifest_key,endpoint,reference,reference_endpoint):
    test.assertEqual((source.target.database,target.target.database,failed.target.database),
        ("uai_ci_v20_restore","uai_ci_v20_held","uai_ci_v20_failed_restore"))
    key=os.urandom(32)
    archive=root/"fenced-v20.enc"
    inputs=dict(policy=policy,upgrade_policy=upgrade_policy,manifest_key=manifest_key,tools=tools)
    with test.assertRaises(ValueError):
        backup_fenced_v20(source,archive,key,**inputs)
    with test.assertRaises(RecoveryError):
        _ordinary_refusal(source,endpoint,upgrade_policy,manifest_key)
    saved=backup_fenced_v20(source,archive,key,**inputs,writers_fenced=True)
    test.assertEqual(saved["version"],20)
    test.assertTrue(archive.read_bytes().startswith(b"UAIPPG07"))
    with test.assertRaises(RecoveryError):
        backup_fenced_v20(source,archive,key,**inputs,writers_fenced=True)
    with source.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
        historical=conn.execute("SELECT tenant_id,project_id FROM uai_recovery_fence.historical_projects ORDER BY 1,2").fetchall()
        receipt=conn.execute("SELECT approval_sha256,approval_json,operator_signature,reviewer_signature,completed_at FROM uai_recovery_fence.release_receipt").fetchall()
        test.assertTrue(historical)
    corrupt=root/"fenced-corrupt.enc"
    data=bytearray(archive.read_bytes())
    data[-1]^=1
    corrupt.touch(mode=0o600)
    corrupt.write_bytes(data)
    args=dict(inputs,endpoint=endpoint,isolated=True)
    with patch.object(tools,"restore",side_effect=AssertionError("unauthenticated restore")) as spy:
        for path,secret in ((archive,b"x"*32),(corrupt,key)):
            with test.assertRaises(RecoveryError):
                restore_fenced_v20(target,path,secret,**args)
        with test.assertRaises(RecoveryError):
            restore_committed_v20(target,archive,key,policy=upgrade_policy,manifest_key=manifest_key,
                endpoint=endpoint,tools=tools,isolated=True)
        spy.assert_not_called()
    with target.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone(),(None,))
    broken=Mock()
    broken.restore.side_effect=RecoveryError("injected archive failure")
    with test.assertRaisesRegex(RecoveryError,"injected archive failure"):
        restore_fenced_v20(failed,archive,key,**dict(args,tools=broken))
    broken.restore.assert_called_once()
    with failed.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_persistence')").fetchone(),(None,))
    result=restore_fenced_v20(target,archive,key,**args)
    test.assertEqual({k:result[k] for k in saved},saved)
    test.assertTrue(result["held"])
    test.assertFalse(result["release_authorized"])
    test.assertFalse(result["runtime_activated"])
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
        test.assertEqual(conn.execute("SELECT tenant_id,project_id FROM uai_recovery_fence.historical_projects ORDER BY 1,2").fetchall(),historical)
        test.assertEqual(conn.execute("SELECT approval_sha256,approval_json,operator_signature,reviewer_signature,completed_at FROM uai_recovery_fence.release_receipt").fetchall(),receipt)
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
        test.assertFalse(conn.execute("SELECT pg_catalog.has_table_privilege('uai_ci_dispatch','uai_recovery_fence.release_receipt','SELECT')").fetchone()[0])
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.billing_invoice_imports SET source_id=source_id")
    with test.assertRaises(RecoveryError):
        restore_fenced_v20(target,archive,key,**args)
    from native_v20_held_release_rehearsal import verify_held_v20_release
    verify_held_v20_release(test,target,reference,archive,key,prior=policy,
        upgrade_policy=upgrade_policy,manifest_key=manifest_key,endpoint=endpoint,
        reference_endpoint=reference_endpoint,before=before,receipt=receipt)
    print("Native v20 fenced archive: historical approval, exact guard inventory, held restore and durable failed-restore hold verified")


def _ordinary_refusal(database,endpoint,policy,manifest_key):
    from platform_core.postgres_v20_offline_archive import _snapshot
    return _snapshot(database,endpoint,policy,manifest_key,100000)
