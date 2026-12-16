"""Disposable PostgreSQL held journal restoration acceptance."""
import os
from dataclasses import replace
from unittest.mock import Mock

import psycopg
from psycopg import sql

from native_v19_backup_rehearsal import _fixture_connect
from platform_core.postgres_fence_backup import _verify_hold, _hold_present
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator
from platform_core.postgres_v20_journal_restore import restore_billing_journal, _restored_snapshot
from platform_core.recovery import RecoveryError


def verify_journal_restore(test,source,path,key,*,checkpoint,policy,manifest_key,tools,metadata,read_args):
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    test.assertEqual(source.target.database,"uai_ci_v19_reference")
    names=("uai_ci_v20_journal_held","uai_ci_v20_journal_failed","uai_ci_v20_journal_reference","uai_ci_v20_journal_fence_failed")
    with psycopg.connect(tools.control_dsn,autocommit=True) as conn:
        for name in names:
            conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))
            conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    def clone(name):
        return PostgresDatabase(PostgresTarget(name,source.target.role),
            lambda: _fixture_connect(tools.control_dsn,name))
    held,failed,reference,fence_failed=map(clone,names)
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

    from platform_core.postgres_billing_schema_candidate import CANDIDATE
    from platform_core.postgres_v20_journal_reconciliation import reconcile_billing_journal
    from platform_core.postgres_v20_journal_readback import read_billing_journal
    from platform_core.postgres_billing_transition_candidate import verify_transition_evidence
    from platform_core.context_store import IntegrityError,AccessDenied
    SchemaMigrator(reference,target_version=19).migrate(expected_version=0,execute=True)
    with reference.transaction() as conn:
        for statement in CANDIDATE.statements:
            conn.execute(statement)
        conn.execute("INSERT INTO uai_persistence.schema_migrations(version,digest) VALUES (%s,%s)",
            (CANDIDATE.version,CANDIDATE.digest))
    trust=dict(read_args,endpoint=endpoint,reference_endpoint=endpoint)
    def reconcile(**changes):
        return reconcile_billing_journal(held,reference,path,key,**dict(trust,**changes))
    report=reconcile()
    test.assertEqual(report,reconcile())
    test.assertTrue(report["reconciled"])
    test.assertTrue(report["held"])
    test.assertFalse(report["release_authorized"])
    test.assertFalse(report["runtime_activated"])
    test.assertEqual(report["readback_digest"],metadata["readback_digest"])
    test.assertEqual(report["verified_operations"],checkpoint["ordinal"])
    test.assertEqual(report["restored_acl_digest"],result["restored_acl_digest"])
    with test.assertRaises(AccessDenied):
        reconcile(consent=False)
    with test.assertRaises(ValueError):
        reconcile_billing_journal(held,held,path,key,**trust)
    with test.assertRaises(RecoveryError):
        reconcile(root_evidence_key=replace(read_args["root_evidence_key"],key=b"x"*32))
    with test.assertRaises(RecoveryError):
        reconcile(reviewer=read_args["actor"])
    with test.assertRaises(ValueError):
        read_billing_journal(held,**read_args)
    # Ordinary settlement verification must still reject the historical name
    # on the new target. Only the private held reconciliation path may read it.
    with held.transaction(read_only=True) as conn:
        ident=conn.execute("SELECT approval_json FROM uai_billing_v20_write.receipt").fetchone()[0]
        import json
        with test.assertRaises(IntegrityError):
            verify_transition_evidence(conn,issuer=read_args["root_issuer"],
                key=read_args["root_evidence_key"],policy=read_args["root_settlement_policy"],
                import_id=json.loads(ident)["import_id"])
        _verify_hold(conn)
    with reference.transaction() as conn:
        conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports ADD CONSTRAINT unexpected CHECK (true)")
    try:
        with test.assertRaises(RecoveryError):
            reconcile()
    finally:
        with reference.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports DROP CONSTRAINT unexpected")
    with held.transaction() as conn:
        conn.execute("GRANT SELECT ON uai_billing_v20_write.operation_journal TO PUBLIC")
    try:
        with test.assertRaises(RecoveryError):
            reconcile()
    finally:
        with held.transaction() as conn:
            conn.execute("REVOKE SELECT ON uai_billing_v20_write.operation_journal FROM PUBLIC")
    test.assertEqual(report,reconcile())
    print("Native v20 held journal reconciliation: independent migrated reference, original signed evidence, hold and ACL denial verified")

    restore(fence_failed)
    from native_v20_journal_fence_rehearsal import verify_journal_fence
    verify_journal_fence(test,held,reference,path,key,failed=fence_failed,
        read_args=read_args,endpoint=endpoint,expected_report=report,tools=tools)
