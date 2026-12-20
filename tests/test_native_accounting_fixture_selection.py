"""The accounting rehearsal must not confuse equal-token workflow outcomes."""
import sqlite3
import unittest

from native_accounting_fixture_selection import select_original_dispatch


class AccountingFixtureSelectionTests(unittest.TestCase):
    def test_original_scope_request_and_consent_are_required(self):
        with sqlite3.connect(":memory:") as conn:
            conn.executescript("""
                ATTACH DATABASE ':memory:' AS uai_persistence;
                CREATE TABLE uai_persistence.execution_outcomes (
                    tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,status,reported_tokens);
                CREATE TABLE uai_persistence.local_dispatch_consents (
                    tenant_id,project_id,task_id,claim_id,dispatch_binding);
                CREATE TABLE uai_persistence.execution_admissions (
                    tenant_id,project_id,task_id,tokens);
                CREATE TABLE uai_persistence.task_intents (
                    tenant_id,project_id,task_id,requester,request_key);
            """)
            def seed(tenant, project, task, requester, key):
                scope=(tenant,project,task)
                conn.execute("INSERT INTO uai_persistence.task_intents VALUES (?,?,?,?,?)",
                             (*scope,requester,key))
                conn.execute("INSERT INTO uai_persistence.execution_outcomes VALUES (?,?,?,?,?,?,?,?)",
                             (*scope,"claim-"+task,"attempt-"+task,"outcome-"+task,"completed",4))
                conn.execute("INSERT INTO uai_persistence.local_dispatch_consents VALUES (?,?,?,?,?)",
                             (*scope,"claim-"+task,"dispatch-"+task))
                conn.execute("INSERT INTO uai_persistence.execution_admissions VALUES (?,?,?,?)",
                             (*scope,32))
            seed("t","native-task-api","original","writer","native-task-api")
            seed("t","native-task-api","dependent","writer","native-workflow-result")
            seed("t","native-task-api","other-writer","other","native-task-api")
            seed("other","native-task-api","other-tenant","writer","native-task-api")
            seed("t","other-project","other-project","writer","native-task-api")
            self.assertEqual(select_original_dispatch(conn),[
                ("t","native-task-api","original","claim-original","attempt-original",
                 "outcome-original","dispatch-original",32)])
            conn.execute("DELETE FROM uai_persistence.local_dispatch_consents WHERE task_id='original'")
            self.assertEqual(select_original_dispatch(conn),[])
