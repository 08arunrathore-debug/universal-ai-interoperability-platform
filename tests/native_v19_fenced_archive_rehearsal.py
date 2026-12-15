"""Hosted PostgreSQL only: real v3 fenced archive and committed release drill."""
import os
from unittest.mock import Mock

import psycopg

from platform_core.postgres_backup import _check_isolated_connection
from platform_core.postgres_persistence import MigrationConflict, SchemaMigrator
from platform_core.postgres_fence_backup import _verify_hold, _hold_present, restore_fenced
from platform_core.postgres_recovery_quarantine import _quarantine
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_v19_fence_candidate import _arm_candidate_fence, _verify_candidate_gate
from platform_core.postgres_v19_recovery_candidate import _capture_candidate_connection
from platform_core.postgres_v19_fenced_archive import (
    _backup_candidate, _restore_candidate, _release_candidate,
)
from platform_core.recovery import RecoveryError


def verify_fenced_archive(test, source, target, failed, reference, tools, key, manifest_key, record, root, dsn, role_dsns, second, prepared_restore):
    test.assertEqual((source.target.database,target.target.database,failed.target.database,
                      reference.target.database),
        ("uai_ci_v19_source","uai_ci_v19_fenced","uai_ci_v19_failed","uai_ci_v19_reference"))
    test.assertTrue(all(db.target.role=="uai_ci_owner" for db in (source,target,failed,reference)))
    prior = ReleaseEvidence("archive-operator","archive-reviewer","a"*64,"b"*64,"c"*64)
    fresh = ReleaseEvidence("restore-operator","restore-reviewer","d"*64,"e"*64,"f"*64)
    with source.transaction() as conn:
        conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
        manifest = _capture_candidate_connection(conn,manifest_key)
        _quarantine(conn,manifest)
        post = _capture_candidate_connection(conn,manifest_key)
        count = _arm_candidate_fence(conn,post,manifest_key,prior)
        # This project is not historical on the source but must become so
        # when the archive is restored and independently released.
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t','v19-after-release')")
    # A fenced database cannot be sent through the generic upgrade path.
    with test.assertRaisesRegex(MigrationConflict,"recovery sidecars"):
        SchemaMigrator(source,target_version=19).migrate(expected_version=19,execute=True)
    sealed = root/"fenced-v19.enc"
    expected = _backup_candidate(source,sealed,key,tools=tools,writers_fenced=True)
    with test.assertRaisesRegex(RecoveryError,"unsupported PostgreSQL backup format"):
        restore_fenced(target,sealed,key,tools=tools,isolated=True)
    with test.assertRaisesRegex(RecoveryError,"backup authentication failed"):
        _restore_candidate(target,sealed,b"x"*32,tools=tools,isolated=True)
    with target.transaction(read_only=True) as conn:
        _check_isolated_connection(conn,expected.platform.server_major,require_empty=True)

    # An uncertain archive-tool failure must leave the separate target held.
    broken = Mock()
    broken.restore.side_effect = RecoveryError("fixture archive restore failure")
    with test.assertRaisesRegex(RecoveryError,"fixture archive restore failure"):
        _restore_candidate(failed,sealed,key,tools=broken,isolated=True)
    broken.restore.assert_called_once()
    with failed.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertIsNone(conn.execute("SELECT pg_catalog.to_regnamespace('uai_persistence')").fetchone()[0])

    restored = _restore_candidate(target,sealed,key,tools=tools,isolated=True)
    test.assertEqual(restored["manifest"],expected)
    test.assertTrue(restored["held"])
    test.assertFalse(restored["runtime_grants_allowed"])
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
        test.assertEqual(_verify_candidate_gate(conn),count)
        test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens,usage_binding
            FROM uai_persistence.execution_token_usage""").fetchone(),
            (20,4,record["usage_binding"]))
    with test.assertRaisesRegex(RecoveryError,"fresh target-specific evidence"):
        _release_candidate(target,reference,sealed,key,prior,isolated=True,consent=True)
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
    report = _release_candidate(target,reference,sealed,key,fresh,isolated=True,consent=True)
    test.assertTrue(report["postcommit_verified"])
    test.assertTrue(report["hold_removed"])
    test.assertEqual(report["newly_fenced_projects"],1)
    test.assertFalse(report["runtime_grants_allowed"])
    test.assertFalse(report["production_activated"])
    with target.transaction(read_only=True) as conn:
        test.assertFalse(_hold_present(conn))
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_recovery_fence.historical_projects
            WHERE tenant_id='t' AND project_id='v19-after-release'""").fetchone(),(1,))
        test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens,usage_binding
            FROM uai_persistence.execution_token_usage""").fetchone(),
            (20,4,record["usage_binding"]))
        test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
            'uai_ci_dispatch',current_database(),'CONNECT')""").fetchone()[0])
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.execution_token_usage SET prompt_tokens=21")
    with test.assertRaisesRegex(RecoveryError,"offline restore hold missing"):
        _release_candidate(target,reference,sealed,key,fresh,isolated=True,consent=True)
    if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
        from native_v19_promotion_rehearsal import verify_promotion
        endpoint,digest=verify_promotion(test,target,dsn,report,key,tools,root,role_dsns,prepared_restore,reference,fresh)
        from native_v19_second_recovery import verify_second_recovery
        verify_second_recovery(test,target,second,reference,tools,key,root,endpoint,digest,fresh)
    print("Native v19 fenced archive: encrypted restore, durable failed restore hold, fresh evidence, committed recovery and independent postcommit verification")
