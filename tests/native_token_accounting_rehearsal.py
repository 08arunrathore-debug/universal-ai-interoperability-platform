"""Disposable owner-only rollback rehearsal; never install a candidate on a live DB."""
import psycopg
from psycopg import sql

from platform_core.native_deployment import _PROFILES
from platform_core.postgres_runtime_role import ExternalActionRuntimeRole, RuntimeRoleError

from platform_core.context_store import Conflict
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_persistence import SchemaMigrator
from platform_core.postgres_token_accounting_candidate import CANDIDATE, insert_usage, usage_record


class _RollbackRehearsal(Exception):
    pass


def verify_token_accounting_candidate(test, database, roles):
    test.assertEqual((database.target.database,database.target.role),("uai_ci_test","uai_ci_owner"))
    with test.assertRaises(_RollbackRehearsal):
        with database.transaction() as conn:
            test.assertEqual(SchemaMigrator._ledger(conn),18)
            # This task is produced by the preceding native HTTP fixture,
            # whose synthetic provider reports exactly 20 prompt / 4 output.
            rows=conn.execute("""SELECT o.tenant_id,o.project_id,o.task_id,o.claim_id,o.attempt_id,
                    o.outcome_binding,c.dispatch_binding,a.tokens
                FROM uai_persistence.execution_outcomes o
                JOIN uai_persistence.local_dispatch_consents c USING(tenant_id,project_id,task_id,claim_id)
                JOIN uai_persistence.execution_admissions a USING(tenant_id,project_id,task_id)
                WHERE o.tenant_id='t' AND o.project_id='native-task-api'
                    AND o.status='completed' AND o.reported_tokens=4""").fetchall()
            test.assertEqual(len(rows),1)
            tenant,project,task,claim,attempt,outcome,dispatch,reserved=rows[0]
            for statement in CANDIDATE.statements:
                conn.execute(statement)
            fields=dict(tenant_id=tenant,project_id=project,task_id=task,claim_id=claim,
                attempt_id=attempt,outcome_binding=outcome,dispatch_binding=dispatch,
                target=LocalModelTarget("fixture:tag","a"*64,64),prompt_tokens=20,
                completion_tokens=4,reserved_tokens=reserved)
            for change in ({"completion_tokens":5},{"claim_id":"other-claim"},
                           {"attempt_id":"other-attempt"},{"outcome_binding":"sha256:"+"0"*64},
                           {"dispatch_binding":"sha256:"+"0"*64}):
                with test.assertRaises(psycopg.errors.ForeignKeyViolation):
                    with conn.transaction():
                        insert_usage(conn,usage_record(**(fields|change)))
            with test.assertRaises(Conflict):
                insert_usage(conn,usage_record(**(fields|{"tenant_id":"other-tenant"})))
            record=usage_record(**fields)
            result=insert_usage(conn,record)
            test.assertEqual(result["billing_status"],"not_accounted")
            test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens,model_digest,source,usage_binding
                FROM uai_persistence.execution_token_usage""").fetchone(),
                (20,4,"a"*64,"local_provider_report",record["usage_binding"]))
            with test.assertRaises(psycopg.errors.UniqueViolation):
                with conn.transaction():
                    insert_usage(conn,record)
            for role in roles.values():
                for privilege in ("SELECT","INSERT","UPDATE","DELETE"):
                    test.assertFalse(conn.execute("""SELECT pg_catalog.has_table_privilege(
                        %s,'uai_persistence.execution_token_usage',%s)""",
                        (role.target.role,privilege)).fetchone()[0])
            # Inspect the proposed role inventory against real PostgreSQL catalogs.
            profiles = dict(_PROFILES, external=ExternalActionRuntimeRole)
            test.assertEqual(set(profiles), set(roles))
            readers = {"attempt": ("SELECT",), "dispatch": ("SELECT", "INSERT")}
            for name in ("attempt", "dispatch", "context", "management-dashboard"):
                profile = profiles[name](database, roles[name].target.role)
                with test.assertRaises(RuntimeRoleError):
                    profile._inspect(conn, version=18)
                expected = [("TABLE", "uai_persistence.execution_token_usage", privilege)
                            for privilege in readers.get(name, ())]
                test.assertEqual(profile._inspect(conn, version=19), expected)
                for _, _, privilege in expected:
                    conn.execute(sql.SQL("GRANT {} ON TABLE uai_persistence.execution_token_usage TO {}")
                                 .format(sql.SQL(privilege), sql.Identifier(roles[name].target.role)))
                test.assertEqual(profile._inspect(conn, version=19), [])
            for name, db in roles.items():
                for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE",
                                  "REFERENCES", "TRIGGER"):
                    test.assertEqual(conn.execute("""SELECT pg_catalog.has_table_privilege(
                        %s,'uai_persistence.execution_token_usage',%s)""",
                        (db.target.role,privilege)).fetchone()[0],
                        privilege in readers.get(name, ()))
            # Column-level grants must also be rejected; a table-only check is insufficient.
            context_role = roles["context"].target.role
            conn.execute(sql.SQL("GRANT SELECT (prompt_tokens) ON uai_persistence.execution_token_usage TO {}")
                         .format(sql.Identifier(context_role)))
            with test.assertRaises(RuntimeRoleError):
                profiles["context"](database, context_role)._inspect(conn, version=19)
            conn.execute(sql.SQL("REVOKE SELECT (prompt_tokens) ON uai_persistence.execution_token_usage FROM {}")
                         .format(sql.Identifier(context_role)))
            test.assertEqual(profiles["context"](database, context_role)._inspect(conn, version=19), [])
            # Candidate DDL and synthetic usage are never committed.
            raise _RollbackRehearsal()
    with database.transaction(read_only=True) as conn:
        test.assertEqual(SchemaMigrator._ledger(conn),18)
        test.assertIsNone(conn.execute("SELECT pg_catalog.to_regclass('uai_persistence.execution_token_usage')").fetchone()[0])
    print("Staged native token accounting: completed-outcome and consent FKs, replay denial, restricted roles and rollback rehearsal verified")
