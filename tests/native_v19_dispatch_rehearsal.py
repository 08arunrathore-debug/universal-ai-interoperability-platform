"""Disposable CI only: explicit v19 dispatch, actual role grants and rollback."""
import asyncio
from unittest.mock import patch

import psycopg
from psycopg.conninfo import make_conninfo

from platform_core.context_store import Conflict, Principal
from platform_core.postgres_execution_admission import PostgresExecutionAdmission
from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
from platform_core.postgres_local_dispatch import PostgresLocalDispatch
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator
from platform_core.postgres_runtime_role import LocalDispatchRuntimeRole
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.postgres_token_accounting_candidate import insert_usage


def verify_v19_dispatch(test, database, dispatch_dsn):
    test.assertEqual(database.target,PostgresTarget("uai_ci_v19_reference","uai_ci_owner"))
    role="uai_ci_dispatch"
    project="v19-atomic-dispatch"
    with database.transaction() as conn:
        test.assertEqual(SchemaMigrator._ledger(conn,target_version=19),19)
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.projects LIMIT 1").fetchone())
        # Fixture-only grants, after this database has served as the independent
        # recovery reference. Never apply them to the source/held restore.
        profile=LocalDispatchRuntimeRole(database,role)
        for kind,resource,privilege in profile._inspect(conn,version=19):
            conn.execute(f'GRANT {privilege} ON {kind} {resource} TO "{role}"')
        test.assertEqual(profile._inspect(conn,version=19),[])
        conn.execute("GRANT CONNECT ON DATABASE uai_ci_v19_reference TO uai_ci_dispatch")
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor,kind in (("writer","human"),("reviewer","human"),("worker","service")):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,actor))
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,3,%s)",(actor,kind))
        conn.execute("""INSERT INTO uai_persistence.model_deployments
            (tenant_id,project_id,model_id,model,digest,max_tokens,enabled,revision)
            VALUES ('t',%s,'model','fixture:tag',%s,64,1,1)""",(project,"a"*64))
        conn.execute("""INSERT INTO uai_persistence.agents
            (tenant_id,project_id,agent_id,model_id,capabilities,enabled,revision)
            VALUES ('t',%s,'agent','model','["text.generate"]',1,1)""",(project,))
        conn.execute("INSERT INTO uai_persistence.execution_budgets VALUES ('t',%s,128)",(project,))

    dsn=make_conninfo(dispatch_dsn,dbname=database.target.database)
    runtime=PostgresDatabase(PostgresTarget(database.target.database,role),
        lambda:psycopg.connect(dsn,autocommit=True))
    writer,reviewer,worker=(Principal("t",name) for name in ("writer","reviewer","worker"))
    intents=PostgresTaskIntentStore(database)
    admissions=PostgresExecutionAdmission(database)
    class Client:
        calls=0
        async def complete(self,target,messages,tokens):
            self.calls+=1
            test.assertEqual(target.digest,"a"*64)
            test.assertEqual(tokens,32)
            return {"text":"Synthetic atomic result","usage":{"prompt_tokens":20,"completion_tokens":4}}
    client=Client()
    service=PostgresLocalDispatch(runtime,client=client,accounting_version=19)

    def prepare(request_key):
        task=intents.submit(writer,project,"agent","Summarize synthetic data",request_key,
            ["text.generate"],[],max_tokens=32,max_runtime_seconds=90)
        ident=task["task_id"]
        intents.decide(reviewer,project,ident,True,expected_revision=1,binding=task["binding"])
        preview=admissions.preview(reviewer,project,ident,worker.user_id)
        admitted=admissions.approve(reviewer,project,ident,worker.user_id,binding=preview["binding"],consent=True)
        claim=admissions.claim(worker,project,ident,binding=admitted["binding"])
        binding=service.preview(reviewer,project,ident,claim["claim_id"])["dispatch_binding"]
        service.approve(reviewer,project,ident,claim["claim_id"],dispatch_binding=binding,consent=True)
        return ident,claim["claim_id"],binding

    def execute(item):
        ident,claim,binding=item
        return asyncio.run(service.run(worker,project,ident,claim,dispatch_binding=binding))

    try:
        with runtime.transaction(read_only=True) as conn:
            test.assertEqual(LocalDispatchRuntimeRole(runtime,role,runtime_only=True)._inspect(conn,version=19),[])
        good=prepare("good")
        outcome=execute(good)
        test.assertEqual(outcome["status"],"completed")
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens,model,model_digest,
                outcome_binding,dispatch_binding FROM uai_persistence.execution_token_usage
                WHERE tenant_id='t' AND project_id=%s AND task_id=%s""",(project,good[0])).fetchone(),
                (20,4,"fixture:tag","a"*64,outcome["outcome_binding"],good[2]))
        with test.assertRaises(Conflict):
            execute(good)
        test.assertEqual(client.calls,1)

        bad=prepare("bad")
        def fail_after_append(conn,record):
            insert_usage(conn,record)
            raise Conflict("fixture after usage insert")
        with patch("platform_core.postgres_local_dispatch.insert_usage",side_effect=fail_after_append):
            with test.assertRaisesRegex(Conflict,"fixture after usage insert"):
                execute(bad)
        with database.transaction(read_only=True) as conn:
            for table in ("execution_outcomes","execution_token_usage"):
                test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence."+table+
                    " WHERE tenant_id='t' AND project_id=%s AND task_id=%s",(project,bad[0])).fetchone(),(0,))
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_outbox
                WHERE tenant_id='t' AND project_id=%s AND task_id=%s AND kind='execution.completed'""",
                (project,bad[0])).fetchone(),(0,))
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_attempts
                WHERE tenant_id='t' AND project_id=%s AND task_id=%s""",(project,bad[0])).fetchone(),(1,))
        with test.assertRaises(Conflict):
            execute(bad)
        test.assertEqual(client.calls,2)

        # Record-only completion has no provider report. It must remain
        # unmeasured even when prompt-token reports are available elsewhere.
        record_only=prepare("record-only")
        attempts=PostgresExecutionAttempts(database)
        started=attempts.start(worker,project,record_only[0],record_only[1],"text.generate")
        attempts.finish(worker,project,record_only[0],record_only[1],started["attempt_id"],
            action_binding=started["action_binding"],result="Synthetic record only",reported_tokens=3)
        blocked=prepare("blocked")
        with database.transaction() as conn:
            conn.execute("REVOKE INSERT ON uai_persistence.execution_token_usage FROM uai_ci_dispatch")
        with test.assertRaisesRegex(Conflict,"accounting unavailable"):
            execute(blocked)
        test.assertEqual(client.calls,2)
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_attempts
                WHERE tenant_id='t' AND project_id=%s AND task_id=%s""",(project,blocked[0])).fetchone(),(0,))
    finally:
        with database.transaction() as conn:
            conn.execute("REVOKE CONNECT ON DATABASE uai_ci_v19_reference FROM uai_ci_dispatch")
    print("Native v19 dispatch: restricted-role usage persistence, atomic outcome/outbox rollback and no inference replay")
