"""Disposable real PostgreSQL second recovery of a promoted target."""
from unittest.mock import Mock
from time import monotonic, sleep

import psycopg

from platform_core.postgres_backup import _check_isolated_connection
from platform_core.postgres_fence_backup import _verify_hold
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_v19_fenced_archive import _restore_candidate
from platform_core.postgres_v19_promotion_archive import backup_promoted,restore_promoted,release_promoted
from platform_core.postgres_v19_fence_candidate import _verify_candidate_gate
from platform_core.recovery import RecoveryError


def verify_second_recovery(test,source,target,reference,tools,key,root,endpoint,digest,prior):
    test.assertEqual((source.target.database,target.target.database),
        ("uai_ci_v19_fenced","uai_ci_v19_second"))
    archive=root/"promoted-v19.enc"
    with source.transaction(read_only=True) as conn:
        usage=conn.execute("""SELECT tenant_id,project_id,task_id,prompt_tokens,completion_tokens,usage_binding
            FROM uai_persistence.execution_token_usage ORDER BY tenant_id,project_id,task_id""").fetchall()
        encrypted_evidence=conn.execute("""SELECT event_id,tenant_id,project_id,resource_id
            FROM uai_persistence.audit_events WHERE operation='billing.evidence_retained' ORDER BY event_id""").fetchall()
        test.assertTrue(encrypted_evidence)
        projects=conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0]
        historical=conn.execute("SELECT count(*) FROM uai_recovery_fence.historical_projects").fetchone()[0]
        test.assertGreater(projects,historical)
        test.assertGreaterEqual(len(usage),2)
    saved=backup_promoted(source,archive,key,endpoint=endpoint,activation_digest=digest,
        tools=tools,writers_fenced=True)
    test.assertEqual(saved["promotion_evidence"]["activation"],digest)
    mock=Mock()
    with test.assertRaises(RecoveryError):
        _restore_candidate(target,archive,key,tools=mock,isolated=True)
    mock.restore.assert_not_called()
    with test.assertRaises(RecoveryError):
        restore_promoted(target,archive,b"x"*32,tools=mock,isolated=True)
    mock.restore.assert_not_called()
    with target.transaction(read_only=True) as conn:
        _check_isolated_connection(conn,saved["manifest"].platform.server_major,require_empty=True)
    restored=restore_promoted(target,archive,key,tools=tools,isolated=True)
    test.assertEqual(restored["manifest"],saved["manifest"])
    test.assertEqual(restored["promotion_evidence"],saved["promotion_evidence"])
    test.assertFalse(restored["activation_allowed"])
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
        for sidecar in ("uai_recovery_activation","uai_recovery_promotion"):
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone(),(None,))
    with test.assertRaisesRegex(RecoveryError,"fresh target-specific evidence"):
        release_promoted(target,reference,archive,key,prior,isolated=True,consent=True)
    with target.transaction(read_only=True) as conn:
        _verify_hold(conn)
    evidence=ReleaseEvidence("second-operator","second-reviewer","1"*64,"2"*64,"3"*64)
    report=release_promoted(target,reference,archive,key,evidence,isolated=True,consent=True)
    test.assertTrue(report["postcommit_verified"])
    test.assertFalse(report["runtime_grants_allowed"])
    test.assertFalse(report["activation_allowed"])
    test.assertEqual(report["newly_fenced_projects"],projects-historical)
    test.assertNotEqual(report["receipt"],saved["promotion_evidence"]["release"])
    with target.transaction(read_only=True) as conn:
        # The previous fresh verification connection is closed by the
        # client, but PostgreSQL can still be removing its backend from
        # pg_stat_activity. Wait for actual zero competing sessions in
        # this disposable fixture, not for a fixed delay. Never retry
        # recovery, terminate sessions, or relax the production gate.
        deadline=monotonic()+5
        while True:
            conn.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
            remaining=conn.execute("""SELECT count(*) FROM pg_catalog.pg_stat_activity
                WHERE datname=pg_catalog.current_database()
                AND pid<>pg_catalog.pg_backend_pid()""").fetchone()[0]
            if remaining==0 or monotonic()>=deadline:
                break
            sleep(0.05)
        conn.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
        _check_isolated_connection(conn,report["manifest"].platform.server_major,require_empty=False)
        test.assertEqual(_verify_candidate_gate(conn),report["guarded_tables"])
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_recovery_fence.historical_projects").fetchone()[0],projects)
        test.assertEqual(conn.execute("""SELECT tenant_id,project_id,task_id,prompt_tokens,completion_tokens,usage_binding
            FROM uai_persistence.execution_token_usage ORDER BY tenant_id,project_id,task_id""").fetchall(),usage)
        test.assertEqual(conn.execute("""SELECT event_id,tenant_id,project_id,resource_id
            FROM uai_persistence.audit_events WHERE operation='billing.evidence_retained' ORDER BY event_id""").fetchall(),
            encrypted_evidence)
        for role in saved["promotion_evidence"]["profiles"].values():
            test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege(%s,current_database(),'CONNECT')",(role,)).fetchone()[0])
        for sidecar in ("uai_recovery_activation","uai_recovery_promotion","uai_recovery_hold"):
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone(),(None,))
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.execution_token_usage SET prompt_tokens=21")
    with test.assertRaisesRegex(psycopg.errors.RaiseException,"historical project"):
        with target.transaction() as conn:
            conn.execute("UPDATE uai_persistence.audit_events SET resource_id='tampered' WHERE operation='billing.evidence_retained'")
    with test.assertRaises(RecoveryError):
        release_promoted(target,reference,archive,key,evidence,isolated=True,consent=True)
    print("Promoted v19 second recovery: inert promotion evidence, preserved usage, fresh release and permanent fences verified")
