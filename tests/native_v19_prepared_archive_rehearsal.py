"""Disposable real PostgreSQL rehearsal of a prepared-only recovery archive."""
from dataclasses import replace
from unittest.mock import Mock

import psycopg

from platform_core.postgres_backup import _check_isolated_connection
from platform_core.postgres_fence_backup import _verify_hold
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_v19_fenced_archive import _restore_candidate
from platform_core.postgres_v19_promotion_archive import restore_promoted
from platform_core.postgres_v19_prepared_archive import backup_prepared,restore_prepared,release_prepared
from platform_core.postgres_v19_promotion import prepare_runtime_grants
from platform_core.postgres_v19_fence_candidate import _verify_candidate_gate
from platform_core.recovery import RecoveryError


def verify_prepared_archive(test,source,target,reference,policy,prepared,approvals,key,tools,root,prior,now):
    test.assertEqual((source.target.database,target.target.database),
        ("uai_ci_v19_fenced","uai_ci_v19_prepared_restore"))
    archive=root/"prepared-v5.enc"
    approval=prepared["approval_digest"]
    def backup(**kwargs):
        return backup_prepared(source,archive,key,tools=tools,writers_fenced=True,
            **({"policy":policy,"prepared_approval":approval}|kwargs))
    with test.assertRaises(RecoveryError):
        backup(prepared_approval="0"*64)
    test.assertFalse(archive.exists())
    with source.transaction() as conn:
        conn.execute("CREATE FUNCTION uai_recovery_promotion.unexpected() RETURNS integer LANGUAGE sql AS 'SELECT 1'")
    try:
        with test.assertRaisesRegex(RecoveryError,"unexpected prepared promotion routine"):
            backup()
        test.assertFalse(archive.exists())
    finally:
        with source.transaction() as conn:
            conn.execute("DROP FUNCTION uai_recovery_promotion.unexpected()")
    with source.transaction(read_only=True) as conn:
        usage=conn.execute("""SELECT tenant_id,project_id,task_id,prompt_tokens,completion_tokens,usage_binding
            FROM uai_persistence.execution_token_usage ORDER BY tenant_id,project_id,task_id""").fetchall()
        test.assertTrue(usage)
        projects=conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0]
    saved=backup()
    test.assertEqual(saved["preparation_evidence"]["prepared_approval"],approval)
    test.assertEqual(saved["preparation_evidence"]["policy"],policy.fingerprint())
    mock=Mock()
    for restore in (_restore_candidate,restore_promoted):
        with test.assertRaisesRegex(RecoveryError,"unsupported PostgreSQL backup format"):
            restore(target,archive,key,tools=mock,isolated=True)
    with test.assertRaisesRegex(RecoveryError,"backup authentication failed"):
        restore_prepared(target,archive,b"x"*32,tools=mock,isolated=True)
    mock.restore.assert_not_called()
    with target.transaction(read_only=True) as conn:
        _check_isolated_connection(conn,saved["manifest"].platform.server_major,require_empty=True)
    restored=restore_prepared(target,archive,key,tools=tools,isolated=True)
    test.assertEqual(restored["manifest"],saved["manifest"])
    test.assertEqual(restored["preparation_evidence"],saved["preparation_evidence"])
    test.assertFalse(restored["activation_allowed"])
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
    with test.assertRaisesRegex(RecoveryError,"fresh target-specific evidence"):
        release_prepared(target,reference,archive,key,prior,isolated=True,consent=True)
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
    evidence=ReleaseEvidence("prepared-restore-operator","prepared-restore-reviewer","4"*64,"5"*64,"6"*64)
    report=release_prepared(target,reference,archive,key,evidence,isolated=True,consent=True)
    test.assertTrue(report["postcommit_verified"])
    test.assertFalse(report["runtime_grants_allowed"])
    test.assertFalse(report["activation_allowed"])
    test.assertEqual(report["newly_fenced_projects"],0)
    test.assertNotEqual(report["receipt"],policy.release_receipt)
    test.assertEqual(report["archived_preparation_evidence"],saved["preparation_evidence"])
    with target.transaction(read_only=True) as conn:
        _check_isolated_connection(conn,report["manifest"].platform.server_major,require_empty=False)
        test.assertEqual(_verify_candidate_gate(conn),report["guarded_tables"])
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_recovery_fence.historical_projects").fetchone()[0],projects)
        test.assertEqual(conn.execute("""SELECT tenant_id,project_id,task_id,prompt_tokens,completion_tokens,usage_binding
            FROM uai_persistence.execution_token_usage ORDER BY tenant_id,project_id,task_id""").fetchall(),usage)
        for _,role in policy.profiles:
            test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege(%s,current_database(),'CONNECT')",(role,)).fetchone()[0])
            test.assertFalse(conn.execute("SELECT pg_catalog.has_schema_privilege(%s,'uai_persistence','USAGE')",(role,)).fetchone()[0])
        for sidecar in ("uai_recovery_activation","uai_recovery_promotion","uai_recovery_hold"):
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone(),(None,))
    # Signatures for the source cannot be repurposed on a new target even
    # if the caller supplies the restored target's new manifest and receipt.
    replay=replace(policy,target=target.target,manifest=report["manifest"],release_receipt=report["receipt"])
    with test.assertRaises(RecoveryError):
        prepare_runtime_grants(target,replay,approvals,key,now=now,isolated=True,consent=True)
    with target.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_promotion')").fetchone(),(None,))
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.execution_token_usage SET prompt_tokens=21")
    with test.assertRaises(RecoveryError):
        release_prepared(target,reference,archive,key,evidence,isolated=True,consent=True)
    print("Prepared v19 archival: exact source preparation, authority-free restore, fresh release and old approval denial verified")
