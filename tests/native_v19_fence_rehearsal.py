"""Rollback-only test on the isolated candidate restore."""
import psycopg

from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_persistence import MigrationConflict
from platform_core.postgres_recovery_quarantine import _quarantine
from platform_core.postgres_recovery_release import ReleaseEvidence, _verify_release_gate, _SCOPED
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.postgres_token_accounting_candidate import insert_usage, usage_record
from platform_core.postgres_v19_recovery_candidate import _capture_candidate_connection
from platform_core.postgres_v19_fence_candidate import _arm_candidate_fence, _verify_candidate_gate
from platform_core.recovery import RecoveryError


class _RollbackFence(Exception):
    pass


def verify_candidate_fence_rehearsal(test, database, restored_manifest, key, record):
    test.assertEqual(database.target.database, "uai_ci_v19_restore")
    test.assertEqual(database.target.role, "uai_ci_owner")
    evidence = ReleaseEvidence("v19-operator", "v19-reviewer", "a"*64, "b"*64, "c"*64)
    with test.assertRaises(_RollbackFence):
        with database.transaction() as conn:
            _quarantine(conn, restored_manifest)
            post = _capture_candidate_connection(conn, key)
            with test.assertRaises(ValueError):
                _arm_candidate_fence(conn, RecoveryManifest(18, post.server_major, post.digest), key, evidence)
            with test.assertRaisesRegex(RecoveryError, "manifest mismatch"):
                _arm_candidate_fence(conn, restored_manifest, key, evidence)
            count = _arm_candidate_fence(conn, post, key, evidence)
            test.assertEqual(count, len(_SCOPED)+1)
            test.assertEqual(_verify_candidate_gate(conn, role="uai_ci_dispatch"), count)
            with test.assertRaises(MigrationConflict):
                _verify_release_gate(conn)
            for statement in (
                    "INSERT INTO uai_persistence.execution_token_usage SELECT * FROM uai_persistence.execution_token_usage",
                    "UPDATE uai_persistence.execution_token_usage SET prompt_tokens=21",
                    "UPDATE uai_persistence.execution_token_usage SET tenant_id='new-tenant'",
                    "DELETE FROM uai_persistence.execution_token_usage",
                    "TRUNCATE uai_persistence.execution_token_usage"):
                with test.assertRaisesRegex(psycopg.errors.RaiseException, "recovery fence|historical project"):
                    with conn.transaction():
                        conn.execute(statement)
            # ALWAYS triggers also apply to sessions using replica mode. Do not
            # disable constraints or alter session replication configuration.
            for trigger in ("recovery_guard_row", "recovery_guard_truncate"):
                with conn.transaction():
                    conn.execute("ALTER TABLE uai_persistence.execution_token_usage DISABLE TRIGGER "+trigger)
                    with test.assertRaisesRegex(RecoveryError, "trigger inventory changed"):
                        _verify_candidate_gate(conn)
                    conn.execute("ALTER TABLE uai_persistence.execution_token_usage ENABLE ALWAYS TRIGGER "+trigger)
                test.assertEqual(_verify_candidate_gate(conn), count)
            with conn.transaction():
                conn.execute("ALTER TABLE uai_recovery_fence.release_receipt DROP COLUMN schema_version")
                with test.assertRaisesRegex(RecoveryError, "version-19 recovery receipt"):
                    _verify_candidate_gate(conn)
                conn.execute("""ALTER TABLE uai_recovery_fence.release_receipt ADD COLUMN
                    schema_version integer NOT NULL DEFAULT 19 CHECK(schema_version=19)""")
            # New scope with the same project ID in another tenant is not
            # historical. Insert an explicitly synthetic FK-complete chain,
            # not a replay of any prior execution or call to a model provider.
            tenant, project, task = "fresh-tenant", record["project_id"], "fresh-task"
            scope = (tenant, project)
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)", scope)
            conn.execute("""INSERT INTO uai_persistence.task_intents VALUES
                (%s,%s,%s,'requester','fresh-key','fresh-binding','agent','fixture',
                '["text.generate"]',32,90,'fixture')""", (*scope,task))
            conn.execute("INSERT INTO uai_persistence.execution_budgets VALUES (%s,%s,128)", scope)
            conn.execute("""INSERT INTO uai_persistence.execution_admissions VALUES
                (%s,%s,%s,'reviewer','worker','fresh-binding','deployment',32,'fixture')""", (*scope,task))
            conn.execute("""INSERT INTO uai_persistence.execution_claims VALUES
                (%s,%s,%s,'worker','fresh-binding','fresh-claim','fixture')""", (*scope,task))
            conn.execute("""INSERT INTO uai_persistence.execution_attempts VALUES
                (%s,%s,%s,'fresh-claim','fresh-attempt','fresh-action','text.generate',
                 'fixture','fixture','fixture')""", (*scope,task))
            outcome, dispatch = "sha256:"+"d"*64, "sha256:"+"e"*64
            conn.execute("""INSERT INTO uai_persistence.execution_outcomes VALUES
                (%s,%s,%s,'fresh-claim','fresh-attempt','completed','worker','fixture',4,%s,'fixture')""",
                (*scope,task,outcome))
            conn.execute("""INSERT INTO uai_persistence.local_dispatch_consents VALUES
                (%s,%s,%s,'fresh-claim','reviewer','fixture',%s,'fixture')""", (*scope,task,dispatch))
            fresh = usage_record(tenant_id=tenant,project_id=project,task_id=task,
                claim_id="fresh-claim",attempt_id="fresh-attempt",outcome_binding=outcome,
                dispatch_binding=dispatch,target=LocalModelTarget("fixture:tag","a"*64,64),
                prompt_tokens=10,completion_tokens=4,reserved_tokens=32)
            insert_usage(conn, fresh)
            with test.assertRaisesRegex(psycopg.errors.RaiseException, "historical project"):
                with conn.transaction():
                    conn.execute("""UPDATE uai_persistence.execution_token_usage SET tenant_id=%s
                        WHERE tenant_id=%s AND project_id=%s""", (record["tenant_id"],*scope))
            test.assertEqual(conn.execute("""SELECT tenant_id,prompt_tokens,completion_tokens
                FROM uai_persistence.execution_token_usage ORDER BY tenant_id""").fetchall(),
                sorted([(record["tenant_id"],20,4),(tenant,10,4)]))
            test.assertEqual(_verify_candidate_gate(conn), count)
            raise _RollbackFence()
    # The candidate restore stays isolated and unchanged in logical content.
    with database.transaction(read_only=True) as conn:
        test.assertEqual(_capture_candidate_connection(conn,key), restored_manifest)
        test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_fence')").fetchone(),(None,))
    print("Native v19 historical token fences: receipt version, mutations, guard drift, fresh tenant scope and rollback verified")
