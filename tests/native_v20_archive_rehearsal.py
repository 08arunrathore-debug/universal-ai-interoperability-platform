"""Disposable PostgreSQL physical v20 archive acceptance; no release."""
from dataclasses import replace
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_backup import restore
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_persistence import PostgresTarget
from platform_core.postgres_v20_offline_archive import backup_committed_v20,restore_committed_v20
from platform_core.recovery import RecoveryError


def verify_v20_archive(test,source,target,policy,manifest_key,tools):
    test.assertEqual(source.target,PostgresTarget("uai_ci_v19_reference","uai_ci_owner"))
    test.assertEqual(target.target,PostgresTarget("uai_ci_v20_restore","uai_ci_owner"))
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    key=os.urandom(32)
    with target.transaction(read_only=True) as conn:
        endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
    with tempfile.TemporaryDirectory() as directory:
        path=Path(directory)/"committed-v20.enc"
        args=dict(policy=policy,manifest_key=manifest_key,tools=tools,writers_fenced=True)
        with test.assertRaises(ValueError):
            backup_committed_v20(source,path,key,**dict(args,writers_fenced=False))
        with test.assertRaises(RecoveryError):
            backup_committed_v20(source,path,key,**dict(args,manifest_key=b"x"*32))
        meta=backup_committed_v20(source,path,key,**args)
        test.assertEqual(meta["version"],20)
        test.assertTrue(path.read_bytes().startswith(b"UAIPPG06"))
        with test.assertRaises(RecoveryError):
            backup_committed_v20(source,path,key,**args)
        restore_args=dict(endpoint=endpoint,policy=policy,manifest_key=manifest_key,tools=tools,isolated=True)
        corrupt=Path(directory)/"corrupt.enc"
        data=bytearray(path.read_bytes())
        data[-1]^=1
        corrupt.touch(mode=0o600)
        corrupt.write_bytes(data)
        with patch.object(tools,"restore",side_effect=AssertionError("unauthenticated restore")) as spy:
            with test.assertRaises(RecoveryError):
                restore_committed_v20(target,path,b"x"*32,**restore_args)
            with test.assertRaises(RecoveryError):
                restore_committed_v20(target,corrupt,key,**restore_args)
            with test.assertRaises(RecoveryError):
                restore(target,path,key,tools=tools,isolated=True)
            spy.assert_not_called()
        with test.assertRaises(ValueError):
            restore_committed_v20(source,path,key,**restore_args)
        result=restore_committed_v20(target,path,key,**restore_args)
        test.assertTrue(result["restored"])
        test.assertFalse(result["runtime_activated"])
        test.assertEqual({k:result[k] for k in meta},meta)
        with target.transaction(read_only=True) as conn:
            test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,meta["digest"])
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_upgrade_receipts").fetchone(),(1,))
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_invoice_imports").fetchone(),(4,))
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_evidence_bundles").fetchone(),(4,))
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                'uai_ci_dispatch',current_database(),'CONNECT')""").fetchone()[0])
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_table_privilege(
                'uai_ci_dispatch','uai_persistence.billing_upgrade_receipts','SELECT')""").fetchone()[0])
        with test.assertRaises(RecoveryError):
            restore_committed_v20(target,path,key,**restore_args)
    print("Native v20 encrypted physical archive: committed receipt, exact restored catalog/data and offline denial verified")
