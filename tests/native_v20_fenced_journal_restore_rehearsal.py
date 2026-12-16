"""Disposable second held restoration of an authenticated fenced journal."""
import os
from unittest.mock import Mock

import psycopg
from psycopg import sql

from native_v19_backup_rehearsal import _fixture_connect
from platform_core.context_store import AccessDenied
from platform_core.postgres_fence_backup import _verify_hold,_hold_present
from platform_core.postgres_persistence import PostgresDatabase,PostgresTarget
from platform_core.postgres_v20_fenced_journal_readback import read_fenced_billing_journal
from platform_core.postgres_v20_fenced_journal_restore import (
    restore_fenced_billing_journal,verify_restored_fenced_journal,
)
from platform_core.recovery import RecoveryError


def verify_fenced_journal_restore(test,source,path,key,*,corrupt,tools,trust,pins,metadata,reference,read_args):
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    test.assertEqual(source.target.database,"uai_ci_v20_journal_held")
    names=("uai_ci_v20_journal_second","uai_ci_v20_journal_second_failed","uai_ci_v20_journal_release_failed")
    with psycopg.connect(tools.control_dsn,autocommit=True) as conn:
        for name in names:
            conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))
            conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    def clone(name):
        return PostgresDatabase(PostgresTarget(name,source.target.role),
            lambda: _fixture_connect(tools.control_dsn,name))
    held,failed,release_failed=map(clone,names)
    endpoint=pins["policy"].approval.endpoint
    args=dict(trust,endpoint=endpoint,manifest_key=pins["manifest_key"],isolated=True,consent=True)
    def restore(db=held,archive=path,archive_key=key,**changes):
        return restore_fenced_billing_journal(db,archive,archive_key,**dict(dict(args,tools=tools),**changes))
    def verify(**changes):
        return verify_restored_fenced_journal(held,path,key,**dict(args,**changes))
    rejected=Mock()
    with test.assertRaises(ValueError):
        restore(source,tools=rejected)
    with test.assertRaises(AccessDenied):
        restore(tools=rejected,consent=False)
    with test.assertRaises(RecoveryError):
        restore(archive=corrupt,tools=rejected)
    with test.assertRaises(RecoveryError):
        restore(archive_key=b"x"*32,tools=rejected)
    with test.assertRaises(RecoveryError):
        restore(original_key=b"x"*32,tools=rejected)
    with test.assertRaises(RecoveryError):
        restore(fence_checkpoint=dict(pins["fence_checkpoint"],fence_sha256="0"*64),tools=rejected)
    rejected.restore.assert_not_called()
    with held.transaction(read_only=True) as conn:
        test.assertFalse(_hold_present(conn))
    broken=Mock()
    def fail(target,archive):
        with failed.transaction(read_only=True) as conn:
            _verify_hold(conn)
        raise RecoveryError("injected second journal restore failure")
    broken.restore.side_effect=fail
    with test.assertRaisesRegex(RecoveryError,"injected second journal restore failure"):
        restore(failed,tools=broken)
    with failed.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_persistence')").fetchone(),(None,))
    with test.assertRaises(RecoveryError):
        restore(failed,tools=rejected)
    rejected.restore.assert_not_called()
    result=restore()
    test.assertEqual({k:result[k] for k in metadata},metadata)
    test.assertTrue(result["restored"])
    test.assertTrue(result["physical_verified"])
    test.assertTrue(result["historical_fence_verified"])
    test.assertTrue(result["held"])
    test.assertFalse(result["release_authorized"])
    test.assertFalse(result["runtime_activated"])
    test.assertFalse(result["payment_performed"])
    verified=verify()
    test.assertTrue(verified["verified"])
    test.assertEqual(verified["readback_digest"],metadata["readback_digest"])
    test.assertEqual(verified["checkpoint"],pins["fence_checkpoint"])
    test.assertEqual(verified,verify())
    with test.assertRaises(ValueError):
        read_fenced_billing_journal(held,trust["original_source"],trust["original_key"],**pins)
    with held.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone(),(0,))
        test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_dispatch',current_database(),'CONNECT')").fetchone()[0])
        for schema in ("uai_persistence","uai_billing_v20_write","uai_recovery_fence","uai_recovery_hold"):
            test.assertFalse(conn.execute("SELECT pg_catalog.has_schema_privilege('uai_ci_dispatch',%s,'USAGE')",(schema,)).fetchone()[0])
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with held.transaction() as conn:
            conn.execute("UPDATE uai_persistence.billing_invoice_imports SET source_id=source_id")
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"forbids truncate"):
        with held.transaction() as conn:
            conn.execute("TRUNCATE uai_persistence.billing_settled_usage")
    with test.assertRaises(RecoveryError):
        restore(tools=rejected)
    rejected.restore.assert_not_called()
    with held.transaction() as conn:
        conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports DISABLE TRIGGER recovery_guard_row")
    try:
        with test.assertRaises(RecoveryError):
            verify()
    finally:
        with held.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports ENABLE ALWAYS TRIGGER recovery_guard_row")
    test.assertEqual(verified,verify())
    print("Native v20 second held journal restoration: authenticated archive, fresh hold, original signed fence, replay and drift denial verified")

    restore(release_failed)
    from native_v20_journal_second_release_rehearsal import verify_second_journal_release
    verify_second_journal_release(test,held,reference,path,key,failed=release_failed,
        trust=trust,pins=pins,read_args=read_args)
