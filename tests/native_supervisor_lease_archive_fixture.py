"""Required hosted disposable PostgreSQL archive/held restore acceptance."""
import os
from pathlib import Path
import tempfile

import psycopg
from psycopg import sql

from platform_core.postgres_backup import restore
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator
from platform_core.postgres_recovery_verification import RecoveryVerificationError
from platform_core.postgres_supervisor_lease_archive import (
    backup_lease_archive, restore_lease_archive, verify_held_lease_archive,
)
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE
from platform_core.postgres_supervisor_lease_profile import capture_lease_manifest
from platform_core.postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError
from platform_core.recovery import RecoveryError


def verify_lease_archive_roundtrip(test,database,dsn,tools,connect):
    test.assertEqual(database.target,PostgresTarget("uai_ci_test","uai_ci_owner"))
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    names=("uai_ci_lease_source","uai_ci_lease_held","uai_ci_lease_failed","uai_ci_lease_reference")
    with psycopg.connect(dsn,autocommit=True) as control:
        for name in names:
            control.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))
            control.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    def clone(name):
        return PostgresDatabase(PostgresTarget(name,database.target.role),
                                lambda:connect(dsn,name))
    source,target,failed,reference=map(clone,names)
    SchemaMigrator(source).migrate(expected_version=0,execute=True)
    SchemaMigrator(reference).migrate(expected_version=0,execute=True)
    with reference.transaction() as conn:
        for statement in CANDIDATE.statements:
            conn.execute(statement)
    with source.transaction() as conn:
        for statement in CANDIDATE.statements:
            conn.execute(statement)
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('lease-archive','project')")
        conn.execute("INSERT INTO uai_persistence.memberships VALUES ('lease-archive','project','worker','writer')")
        conn.execute("""INSERT INTO uai_persistence.supervisor_lease_events
            VALUES ('lease-archive','project','worker',1,%s,'acquired','worker',100,130),
                   ('lease-archive','project','worker',2,%s,'recovered','reviewer',130,130)""",
            ("a"*32,"a"*32))
        # Preserve a nontrivial sequence checkpoint even with no audit rows.
        test.assertEqual(conn.execute("SELECT nextval('uai_persistence.audit_events_seq_seq')").fetchone(),(1,))
        test.assertEqual(conn.execute("SELECT nextval('uai_persistence.audit_events_seq_seq')").fetchone(),(2,))
    key=os.urandom(32)
    with tempfile.TemporaryDirectory() as tmp:
        sealed=Path(tmp)/"lease.enc"
        checkpoint=backup_lease_archive(source,sealed,key,tools=tools,writers_fenced=True)
        test.assertEqual(checkpoint.sequence_next,3)
        with test.assertRaises(RecoveryError):
            restore(target,sealed,key,tools=tools,isolated=True)
        with test.assertRaises(RecoveryError):
            restore_lease_archive(target,sealed,b"x"*32,tools=tools,isolated=True)
        with target.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone(),(None,))
        report=restore_lease_archive(target,sealed,key,tools=tools,isolated=True)
        test.assertEqual(report,{"checkpoint":checkpoint,"held":True,
            "runtime_grants_allowed":False,"activation_allowed":False})
        test.assertEqual(verify_held_lease_archive(target,sealed,key,isolated=True),report)
        with target.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT generation,state FROM uai_persistence.supervisor_lease_events
                ORDER BY generation""").fetchall(),[(1,"acquired"),(2,"recovered")])
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                'uai_ci_execution',current_database(),'CONNECT')""").fetchone()[0])
        with test.assertRaises(RuntimeRoleError):
            ContextRuntimeRole(target,"uai_ci_context").configure(execute=True)
        with test.assertRaises(RecoveryVerificationError):
            capture_lease_manifest(target,key=key,writers_fenced=True)
        # Tampering with a valid terminal history must invalidate the checkpoint.
        with target.transaction() as conn:
            conn.execute("""UPDATE uai_persistence.supervisor_lease_events SET token=%s""",("b"*32,))
        with test.assertRaisesRegex(RecoveryError,"checkpoint mismatch"):
            verify_held_lease_archive(target,sealed,key,isolated=True)
        with target.transaction() as conn:
            conn.execute("""UPDATE uai_persistence.supervisor_lease_events SET token=%s""",("a"*32,))
        test.assertEqual(verify_held_lease_archive(target,sealed,key,isolated=True),report)
        with target.transaction() as conn:
            conn.execute("SELECT setval('uai_persistence.audit_events_seq_seq',5,true)")
        with test.assertRaisesRegex(RecoveryError,"checkpoint mismatch"):
            verify_held_lease_archive(target,sealed,key,isolated=True)
        with target.transaction() as conn:
            conn.execute("SELECT setval('uai_persistence.audit_events_seq_seq',2,true)")
        test.assertEqual(verify_held_lease_archive(target,sealed,key,isolated=True),report)
        # A failed tool invocation must leave the independently committed hold.
        class BrokenTools:
            def restore(self,*args):
                raise RecoveryError("synthetic interrupted restore")
        with test.assertRaises(RecoveryError):
            restore_lease_archive(failed,sealed,key,tools=BrokenTools(),isolated=True)
        with failed.transaction(read_only=True) as conn:
            test.assertTrue(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold') IS NOT NULL").fetchone()[0])
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_persistence')").fetchone(),(None,))
        with test.assertRaises(RecoveryError):
            restore_lease_archive(failed,sealed,key,tools=tools,isolated=True)
        from platform_core.postgres_recovery_release import ReleaseEvidence, _verify_release_gate
        from platform_core.postgres_supervisor_lease_release import (
            release_lease_rehearsal, _LEASE_SCOPED)
        evidence=ReleaseEvidence("operator","reviewer","a"*64,"b"*64,"c"*64)
        with test.assertRaises(ValueError):
            release_lease_rehearsal(target,reference,sealed,key,evidence,isolated=True)
        # The independently migrated reference must be empty and exact.
        with reference.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('wrong','reference')")
        with test.assertRaisesRegex(RecoveryError,"reference must be empty"):
            release_lease_rehearsal(target,reference,sealed,key,evidence,isolated=True,consent=True)
        with reference.transaction() as conn:
            conn.execute("DELETE FROM uai_persistence.projects WHERE tenant_id='wrong'")
        test.assertEqual(verify_held_lease_archive(target,sealed,key,isolated=True),report)
        release=release_lease_rehearsal(target,reference,sealed,key,evidence,isolated=True,consent=True)
        test.assertTrue(release["hold_removed"])
        test.assertTrue(release["postcommit_verified"])
        test.assertFalse(release["activation_allowed"])
        test.assertFalse(release["runtime_grants_allowed"])
        test.assertFalse(release["historical_projects_released"])
        test.assertEqual(release["guarded_tables"],len(_LEASE_SCOPED))
        test.assertEqual(release["memberships_removed"],1)
        with target.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone(),(None,))
            test.assertEqual(conn.execute("SELECT generation,state FROM uai_persistence.supervisor_lease_events ORDER BY generation").fetchall(),
                [(1,"acquired"),(2,"recovered")])
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone(),(0,))
            test.assertEqual(conn.execute("SELECT manifest_digest FROM uai_recovery_fence.release_receipt").fetchone(),(release["receipt"],))
            test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_execution',current_database(),'CONNECT')").fetchone()[0])
            with test.assertRaises(RecoveryError):
                _verify_release_gate(conn)
        for statement in (
            "UPDATE uai_persistence.supervisor_lease_events SET token=token",
            "DELETE FROM uai_persistence.supervisor_lease_events",
            "TRUNCATE uai_persistence.supervisor_lease_events",
            "INSERT INTO uai_persistence.supervisor_lease_events VALUES ('lease-archive','project','worker',3,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','acquired','worker',140,170)",
            "INSERT INTO uai_persistence.memberships VALUES ('lease-archive','project','worker','writer')"):
            with test.assertRaisesRegex(psycopg.errors.RaiseException,"recovery fence forbids truncate|historical project permanently fenced"):
                with target.transaction() as conn:
                    conn.execute(statement)
        with test.assertRaises(RuntimeRoleError):
            ContextRuntimeRole(target,"uai_ci_context").configure(execute=True)
        with test.assertRaises(RecoveryError):
            release_lease_rehearsal(target,reference,sealed,key,evidence,isolated=True,consent=True)
        with target.transaction() as conn:
            # Fresh owner-only scope is distinct from all historical scope keys.
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('new','project')")
        print("Native lease recovery release: independent reference, exact receipt, historical write barriers, no runtime grants verified")

    print("Native lease archive: real encrypted dump/restore, terminal history, hold, tamper and interrupted restore verified")
