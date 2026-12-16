"""Disposable PostgreSQL held journal restoration acceptance."""
import os
from unittest.mock import Mock

import psycopg
from psycopg import sql

from native_v19_backup_rehearsal import _fixture_connect
from platform_core.postgres_fence_backup import _verify_hold, _hold_present
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_v20_journal_restore import restore_billing_journal, _restored_snapshot
from platform_core.recovery import RecoveryError


def verify_journal_restore(test,source,path,key,*,checkpoint,policy,manifest_key,tools,metadata):
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    test.assertEqual(source.target.database,"uai_ci_v19_reference")
    names=("uai_ci_v20_journal_held","uai_ci_v20_journal_failed")
    with psycopg.connect(tools.control_dsn,autocommit=True) as conn:
        for name in names:
            conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))
            conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    def clone(name):
        return PostgresDatabase(PostgresTarget(name,source.target.role),
            lambda: _fixture_connect(tools.control_dsn,name))
    held,failed=map(clone,names)
    endpoint=policy.endpoint
    args=dict(endpoint=endpoint,checkpoint=checkpoint,upgrade_policy=policy,manifest_key=manifest_key,
        tools=tools,isolated=True,consent=True)
    def restore(db=held,archive_key=key,**changes):
        return restore_billing_journal(db,path,archive_key,**dict(args,**changes))
    rejected=Mock()
    with test.assertRaises(ValueError):
        restore(source,tools=rejected)
    with test.assertRaises(ValueError):
        restore(tools=rejected,consent=False)
    with test.assertRaises(RecoveryError):
        restore(archive_key=b"x"*32,tools=rejected)
    with test.assertRaises(RecoveryError):
        restore(checkpoint=dict(checkpoint,tip_sha256="0"*64),tools=rejected)
    rejected.restore.assert_not_called()
    with held.transaction(read_only=True) as conn:
        test.assertFalse(_hold_present(conn))
    broken=Mock()
    def fail(target,archive):
        with failed.transaction(read_only=True) as conn:
            _verify_hold(conn)
        raise RecoveryError("injected journal tool failure")
    broken.restore.side_effect=fail
    with test.assertRaisesRegex(RecoveryError,"injected journal tool failure"):
        restore(failed,tools=broken)
    with failed.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_persistence')").fetchone(),(None,))
    with test.assertRaises(RecoveryError):
        restore(failed,tools=rejected)
    rejected.restore.assert_not_called()
    result=restore()
    test.assertTrue(result["restored"])
    test.assertTrue(result["held"])
    test.assertTrue(result["physical_verified"])
    test.assertFalse(result["reconciled"])
    test.assertFalse(result["release_authorized"])
    test.assertFalse(result["runtime_activated"])
    test.assertEqual({k:result[k] for k in metadata},metadata)
    with held.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_billing_v20_write.operation_journal").fetchone(),
            (checkpoint["ordinal"],))
        for schema in ("uai_persistence","uai_billing_v20_write"):
            test.assertFalse(conn.execute("SELECT pg_catalog.has_schema_privilege('uai_ci_dispatch',%s,'USAGE')",(schema,)).fetchone()[0])
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
        test.assertEqual(_restored_snapshot(conn,endpoint,metadata,checkpoint,policy,manifest_key,100000),
            result["restored_acl_digest"])
    with test.assertRaises(RecoveryError):
        restore(tools=rejected)
    rejected.restore.assert_not_called()
    with held.transaction() as conn:
        original=conn.execute("SELECT result_json FROM uai_billing_v20_write.operation_journal WHERE ordinal=1").fetchone()[0]
        conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=1",
            ('{"changed":true}',))
    try:
        with held.transaction(read_only=True) as conn:
            with test.assertRaises(RecoveryError):
                _restored_snapshot(conn,endpoint,metadata,checkpoint,policy,manifest_key,100000)
            _verify_hold(conn)
    finally:
        with held.transaction() as conn:
            conn.execute("UPDATE uai_billing_v20_write.operation_journal SET result_json=%s WHERE ordinal=1",(original,))
    with held.transaction(read_only=True) as conn:
        test.assertEqual(_restored_snapshot(conn,endpoint,metadata,checkpoint,policy,manifest_key,100000),
            result["restored_acl_digest"])
    print("Native v20 journal restore: authenticated physical state, committed hold, replay and drift denial, grant stripping verified")
