"""CI-only physical archive rehearsal, never a live migration or restore API."""
import os
from pathlib import Path
import subprocess
import tempfile
from time import monotonic, sleep

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_backup import (
    _check_isolated_connection, _keys, _open_archive, _private_file, _seal, restore,
)
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator
from platform_core.postgres_recovery_verification import RecoveryVerificationError, capture_manifest
from platform_core.postgres_recovery_reconciliation import _SCHEMA, _bounded, _schema_fingerprint
from platform_core.postgres_token_accounting_candidate import insert_usage, usage_record
from platform_core.postgres_v19_recovery_candidate import capture_candidate_manifest, verify_candidate_manifest
from platform_core.recovery import RecoveryError


def _drain_fixture_backend(control_dsn, database_name, *, pid=None, application=None):
    """Observe backend exit from another database, never terminate a session."""
    if (pid is None)==(application is None):
        raise ValueError("exact fixture backend selector required")
    predicate="pid=%s" if pid is not None else "application_name=%s"
    value=pid if pid is not None else application
    with psycopg.connect(control_dsn,autocommit=True) as observer:
        deadline=monotonic()+5
        while True:
            observer.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
            remaining=observer.execute("SELECT count(*) FROM pg_catalog.pg_stat_activity "
                "WHERE datname=%s AND "+predicate,(database_name,value)).fetchone()[0]
            if remaining==0:
                return
            if monotonic()>=deadline:
                raise AssertionError("disposable PostgreSQL backend did not exit within fixture deadline")
            sleep(0.025)


def _fixture_connect(control_dsn,name):
    # libpq close does not wait for the server to remove its backend.
    # Await the specific closed owner's PID before another test operation
    # can open a new isolated transaction. Never wait on unrelated clients.
    class FixtureConnection(psycopg.Connection):
        def close(self):
            if self.closed:
                return
            pid=self.info.backend_pid
            super().close()
            _drain_fixture_backend(control_dsn,name,pid=pid)
    return FixtureConnection.connect(make_conninfo(control_dsn,dbname=name),autocommit=True)


class _Tools:
    def __init__(self,control_dsn):
        self.control_dsn=control_dsn

    def dump(self, target, archive, version):
        if version not in (18, 19, 20):
            raise AssertionError("unexpected rehearsal version")
        with archive.open("wb") as output:
            subprocess.run(["docker", "exec", "uai-postgres-ci", "pg_dump",
                "--no-password", "--username="+target.role, "--dbname="+target.database,
                "--format=custom", "--schema=uai_persistence", "--extension=vector",
                "--no-owner", "--no-privileges", "--no-tablespaces"],
                stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60)
        _drain_fixture_backend(self.control_dsn,target.database,application="pg_dump")

    def dump_fenced(self, target, archive):
        with archive.open("wb") as output:
            subprocess.run(["docker", "exec", "uai-postgres-ci", "pg_dump",
                "--no-password", "--username="+target.role, "--dbname="+target.database,
                "--format=custom", "--schema=uai_persistence", "--schema=uai_recovery_fence",
                "--extension=vector", "--no-owner", "--no-privileges", "--no-tablespaces"],
                stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60)
        _drain_fixture_backend(self.control_dsn,target.database,application="pg_dump")

    def dump_journal(self, target, archive):
        with archive.open("wb") as output:
            subprocess.run(["docker", "exec", "uai-postgres-ci", "pg_dump",
                "--no-password", "--username="+target.role, "--dbname="+target.database,
                "--format=custom", "--schema=uai_persistence", "--schema=uai_billing_v20_write",
                "--extension=vector", "--no-owner", "--no-privileges", "--no-tablespaces"],
                stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60)
        _drain_fixture_backend(self.control_dsn,target.database,application="pg_dump")

    def dump_fenced_journal(self, target, archive):
        with archive.open("wb") as output:
            subprocess.run(["docker", "exec", "uai-postgres-ci", "pg_dump",
                "--no-password", "--username="+target.role, "--dbname="+target.database,
                "--format=custom", "--schema=uai_persistence", "--schema=uai_billing_v20_write",
                "--schema=uai_recovery_fence",
                "--extension=vector", "--no-owner", "--no-privileges", "--no-tablespaces"],
                stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60)
        _drain_fixture_backend(self.control_dsn,target.database,application="pg_dump")

    def restore(self, target, archive):
        with archive.open("rb") as source:
            subprocess.run(["docker", "exec", "-i", "uai-postgres-ci", "pg_restore",
                "--no-password", "--username="+target.role, "--dbname="+target.database,
                "--single-transaction", "--exit-on-error", "--no-owner", "--no-privileges",
                "--no-tablespaces"], stdin=source, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, check=True, timeout=60)
        _drain_fixture_backend(self.control_dsn,target.database,application="pg_restore")


def verify_v19_archive_rehearsal(test, database, dsn, role_dsns):
    test.assertEqual(database.target, PostgresTarget("uai_ci_test", "uai_ci_owner"))
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"), "true")
    names = ("uai_ci_v19_source", "uai_ci_v19_restore", "uai_ci_v19_reference",
             "uai_ci_v19_fenced", "uai_ci_v19_failed", "uai_ci_v19_second", "uai_ci_v19_prepared_restore", "uai_ci_v20_restore", "uai_ci_v20_reference", "uai_ci_v20_failed_fence", "uai_ci_v20_held", "uai_ci_v20_failed_restore")
    with psycopg.connect(dsn, autocommit=True) as conn:
        for name in names:
            conn.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))
            conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
    def clone(name):
        return PostgresDatabase(PostgresTarget(name, database.target.role),
            lambda: _fixture_connect(dsn,name))
    source, target, reference, fenced, failed, second, prepared_restore, v20_restore, v20_reference, v20_failed_fence, v20_held, v20_failed_restore = map(clone, names)
    from platform_core.postgres_persistence import MigrationConflict
    ref_migrator = SchemaMigrator(reference,target_version=19)
    # No changes are allowed when CONNECT is not owner-only, even on an empty DB.
    with reference.transaction() as conn:
        conn.execute("GRANT CONNECT ON DATABASE uai_ci_v19_reference TO PUBLIC")
    with test.assertRaisesRegex(MigrationConflict,"isolated owner-only"):
        ref_migrator.migrate(expected_version=0,execute=True)
    with reference.transaction() as conn:
        conn.execute("REVOKE CONNECT ON DATABASE uai_ci_v19_reference FROM PUBLIC")
        conn.execute("CREATE SCHEMA uai_recovery_hold")
        conn.execute("REVOKE ALL ON SCHEMA uai_recovery_hold FROM PUBLIC")
    with test.assertRaisesRegex(MigrationConflict,"recovery sidecars"):
        ref_migrator.migrate(expected_version=0,execute=True)
    test.assertEqual(ref_migrator.status()["version"],0)
    with reference.transaction() as conn:
        conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
    test.assertEqual(ref_migrator.migrate(expected_version=0,execute=True)["version"],19)
    from platform_core.postgres_v19_held_candidate import _candidate_reference
    reference_snapshot = _candidate_reference(reference)
    tools = _Tools(dsn)
    key = os.urandom(32)
    encryption, manifest_key = _keys(key)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        archive = _private_file(root/"original")
        tools.dump(database.target, archive, 18)
        tools.restore(source.target, archive)
        from platform_core.postgres_persistence import MigrationConflict
        baseline = capture_manifest(source,expected_version=18,key=manifest_key)
        migrator = SchemaMigrator(source,target_version=19)
        test.assertEqual(migrator.migrate(expected_version=18),
            {"version":18,"target_version":19,"pending":[19],"executed":False})
        # A fault after real bundled DDL must roll back the whole migration.
        class RollbackUpgrade(Exception):
            pass
        with test.assertRaises(RollbackUpgrade):
            with source.transaction(migration=True) as conn:
                test.assertEqual(migrator._apply(conn,18),18)
                test.assertEqual(SchemaMigrator._ledger(conn,target_version=19),19)
                raise RollbackUpgrade()
        test.assertEqual(capture_manifest(source,expected_version=18,key=manifest_key),baseline)
        test.assertEqual(migrator.migrate(expected_version=18,execute=True)["applied"],[19])
        test.assertEqual(migrator.status(),{"version":19,"target_version":19,"pending":[]})
        with test.assertRaises(MigrationConflict):
            SchemaMigrator(source).status()
        with source.transaction() as conn:
            test.assertEqual(SchemaMigrator._ledger(conn,target_version=19),19)
            _check_isolated_connection(conn, conn.info.server_version//10000, require_empty=False)
            rows = conn.execute("""SELECT o.tenant_id,o.project_id,o.task_id,o.claim_id,o.attempt_id,
                    o.outcome_binding,c.dispatch_binding,a.tokens
                FROM uai_persistence.execution_outcomes o
                JOIN uai_persistence.local_dispatch_consents c USING(tenant_id,project_id,task_id,claim_id)
                JOIN uai_persistence.execution_admissions a USING(tenant_id,project_id,task_id)
                WHERE o.tenant_id='t' AND o.project_id='native-task-api'
                    AND o.status='completed' AND o.reported_tokens=4""").fetchall()
            test.assertEqual(len(rows), 1)
            tenant, project, task, claim, attempt, outcome, dispatch, reserved = rows[0]
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.execution_token_usage").fetchone(),(0,))
            record = usage_record(tenant_id=tenant, project_id=project, task_id=task,
                claim_id=claim, attempt_id=attempt, outcome_binding=outcome,
                dispatch_binding=dispatch, target=LocalModelTarget("fixture:tag","a"*64,64),
                prompt_tokens=20, completion_tokens=4, reserved_tokens=reserved)
            insert_usage(conn, record)
        def schema_snapshot(db):
            with db.transaction(read_only=True) as conn:
                return {name:_schema_fingerprint(name,_bounded(conn,query))
                        for name,query in _SCHEMA.items()}
        expected_schema = schema_snapshot(source)
        expected = capture_candidate_manifest(source, key=manifest_key)
        test.assertEqual(expected.version, 19)
        with test.assertRaises(RecoveryVerificationError):
            capture_manifest(source, expected_version=18, key=manifest_key)
        candidate = _private_file(root/"candidate")
        sealed = _private_file(root/"sealed")
        tools.dump(source.target, candidate, 19)
        test.assertEqual(verify_candidate_manifest(source, expected, key=manifest_key), expected)
        _seal(candidate, sealed, {"source":source.target.database, "version":19,
            "major":expected.server_major,"digest":expected.digest}, encryption)
        # Existing production restore must reject the candidate before invoking pg_restore.
        with test.assertRaisesRegex(RecoveryError, "unsupported backup schema version"):
            restore(target, sealed, key, tools=tools, isolated=True)
        # A genuinely competing owner connection must still fail isolation.
        # Keep it open throughout the check, then drain its exact PID.
        with _fixture_connect(dsn,target.target.database) as competing:
            test.assertEqual(competing.execute("SELECT 1").fetchone(),(1,))
            with target.transaction(read_only=True) as conn:
                with test.assertRaisesRegex(RecoveryError,"other database sessions"):
                    _check_isolated_connection(conn,expected.server_major,require_empty=True)
        with target.transaction(read_only=True) as conn:
            _check_isolated_connection(conn, expected.server_major, require_empty=True)
        plain = _private_file(root/"plain")
        decoded = _private_file(root/"decoded")
        metadata = _open_archive(sealed, plain, decoded, encryption)
        test.assertEqual(metadata["version"], 19)
        test.assertEqual(metadata["digest"], expected.digest)
        tools.restore(target.target, decoded)
        test.assertEqual(verify_candidate_manifest(target, expected, key=manifest_key), expected)
        test.assertEqual(schema_snapshot(target), expected_schema)
        with test.assertRaisesRegex(RecoveryVerificationError, "candidate manifest mismatch"):
            verify_candidate_manifest(target, expected, key=b"x"*32)
        with target.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens,usage_binding
                FROM uai_persistence.execution_token_usage""").fetchone(),
                (20,4,record["usage_binding"]))
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                'uai_ci_dispatch',current_database(),'CONNECT')""").fetchone()[0])
        from native_v19_fence_rehearsal import verify_candidate_fence_rehearsal
        verify_candidate_fence_rehearsal(test, target, expected, manifest_key, record,
                                        reference_snapshot, source.target.database)
        from native_v19_fenced_archive_rehearsal import verify_fenced_archive
        verify_fenced_archive(test, source, fenced, failed, reference, tools, key, manifest_key, record, root, dsn, role_dsns, second, prepared_restore)
        # A restored accounting row must not be silently omitted or modified.
        for statement in ("UPDATE uai_persistence.execution_token_usage SET prompt_tokens=21",
                          "DELETE FROM uai_persistence.execution_token_usage"):
            with target.transaction() as conn:
                conn.execute(statement)
            with test.assertRaisesRegex(RecoveryVerificationError, "candidate manifest mismatch"):
                verify_candidate_manifest(target, expected, key=manifest_key)
        with target.transaction() as conn:
            conn.execute("CREATE TABLE uai_persistence.unexpected_candidate_relation(id integer)")
        with test.assertRaisesRegex(RecoveryVerificationError, "relation inventory mismatch"):
            capture_candidate_manifest(target, key=manifest_key)
    # Both clones remain owner-only in the disposable container; no release.
    # Only after all reference reconciliation is finished, use the disposable
    # reference for real restricted-role dispatch accounting.
    from native_v19_dispatch_rehearsal import verify_v19_dispatch
    verify_v19_dispatch(test,reference,role_dsns["dispatch"])
    if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
        from native_v19_activation_rehearsal import verify_v19_activation
        policy,upgrade_manifest_key=verify_v19_activation(test,reference,dsn,role_dsns)
        from native_v20_archive_rehearsal import verify_v20_archive
        verify_v20_archive(test,reference,v20_restore,policy,upgrade_manifest_key,tools,
            clean_reference=v20_reference,failed_fence=v20_failed_fence,
            held=v20_held,failed_restore=v20_failed_restore)
        # The durable import changes the committed original source; run only
        # after all previous archive and recovery checks finish.
        from native_v20_durable_import_rehearsal import verify_durable_import
        verify_durable_import(test,reference,upgrade_policy=policy,manifest_key=upgrade_manifest_key,tools=tools)
    test.assertEqual(SchemaMigrator(database).status()["version"], 18)
    print("Native v19 candidate: encrypted dump/restore, exact usage rows, missing/changed data rejection and legacy restore refusal verified")
