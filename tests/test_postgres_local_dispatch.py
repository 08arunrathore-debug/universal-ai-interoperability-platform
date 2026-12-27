"""SQL-shaped native dispatch tests; no actual provider calls."""
import asyncio
import unittest
from datetime import timedelta
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, NotFound
from platform_core.postgres_persistence import PersistenceError
from platform_core.model_gateway import GatewayUnavailable
from platform_core.postgres_local_dispatch import PostgresLocalDispatch
from test_postgres_execution_attempts import AttemptFixture


class Client:
    def __init__(self):
        self.calls=[]
        self.callback=None
        self.result={"text":"a bounded answer","usage":{"prompt_tokens":8,"completion_tokens":4}}

    async def complete(self,target,messages,tokens):
        self.calls.append((target,messages,tokens))
        if self.callback:
            self.callback()
        return self.result


async def inline(fn,*args):
    return fn(*args)


class DispatchTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.local_dispatch_consents(tenant_id,project_id,task_id,claim_id,
                reviewer,payload_hash,dispatch_binding,approved_at,PRIMARY KEY(tenant_id,project_id,task_id));
        """)
        self.client=Client()
        self.dispatch=PostgresLocalDispatch(self.database,client=self.client)
        clock=patch("platform_core.postgres_local_dispatch._clock",side_effect=lambda conn:self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        p=patch("platform_core.postgres_local_dispatch._db_call",side_effect=inline)
        p.start()
        self.addCleanup(p.stop)

    def dispatch_preview(self):
        return self.dispatch.preview(self.r,"p",self.ident,self.claim["claim_id"])

    def consent(self):
        self.binding=self.dispatch_preview()["dispatch_binding"]
        self.dispatch.approve(self.r,"p",self.ident,self.claim["claim_id"],dispatch_binding=self.binding,consent=True)

    def execute(self,binding=None,actor=None):
        return asyncio.run(self.dispatch.run(actor or self.w,"p",self.ident,self.claim["claim_id"],
            dispatch_binding=binding or self.binding))

    def test_explicit_consent_and_only_one_inference(self):
        self.binding=self.dispatch_preview()["dispatch_binding"]
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertEqual(self.client.calls,[])
        self.consent()
        outcome=self.execute()
        self.assertEqual(outcome["status"],"completed")
        self.assertEqual(outcome["billing_status"],"not_accounted")
        self.assertEqual(outcome["trust_level"],"untrusted")
        target,messages,tokens=self.client.calls[0]
        self.assertEqual(target.digest,"a"*64)
        self.assertIn("summarize",messages[0]["content"])
        self.assertEqual(tokens,256)
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(len(self.client.calls),1)

    def test_reviewer_and_worker_identity(self):
        preview=self.dispatch_preview()
        with self.assertRaises(AccessDenied):
            self.dispatch.approve(self.a,"p",self.ident,self.claim["claim_id"],
                dispatch_binding=preview["dispatch_binding"],consent=True)
        with self.assertRaises(ValueError):
            self.dispatch.approve(self.r,"p",self.ident,self.claim["claim_id"],
                dispatch_binding=preview["dispatch_binding"],consent=False)
        self.consent()
        with self.assertRaises(NotFound):
            self.execute(actor=self.w2)
        self.assertEqual(self.client.calls,[])

    def test_existing_attempt_is_never_dispatched(self):
        self.consent()
        self.start()
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(self.client.calls,[])

    def test_changed_model_blocks_before_provider(self):
        self.consent()
        self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.execute()
        self.assertEqual(self.client.calls,[])

    def test_revocation_during_inference_blocks_commit(self):
        self.consent()
        self.client.callback=lambda:self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.execute()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0],0)

    def test_missing_usage_leaves_attempt_unreplayable(self):
        self.consent()
        self.client.result={"text":"answer","usage":None}
        with self.assertRaises(GatewayUnavailable):
            self.execute()
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(len(self.client.calls),1)
        self.clock+=timedelta(seconds=100)
        self.assertEqual(self.recover()["status"],"unknown")

    def test_deadline_and_output_bounds(self):
        self.consent()
        self.client.result={"text":"answer","usage":{"prompt_tokens":1,"completion_tokens":257}}
        with self.assertRaises(GatewayUnavailable):
            self.execute()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0],0)

    def test_late_response_not_committed(self):
        self.consent()
        self.client.callback=lambda:setattr(self,"clock",self.clock+timedelta(seconds=100))
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0],0)


    def test_read_only_assigned_claim_and_dispatch_handoff(self):
        before=self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0]
        claim=self.dispatch.claim_handoff(self.r,"p",self.ident)
        self.assertEqual(claim["claim_id"],self.claim["claim_id"])
        self.assertEqual(set(claim),{"task_id","claim_id","worker","deadline","dispatch_enabled"})
        self.assertFalse(claim["dispatch_enabled"])
        with self.assertRaises(AccessDenied):
            self.dispatch.claim_handoff(self.a,"p",self.ident)
        with self.assertRaises(AccessDenied):
            self.dispatch.claim_handoff(self.w,"p",self.ident)
        with self.assertRaises(AccessDenied):
            self.dispatch.dispatch_handoff(self.w,"p",self.ident)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0],before)
        self.consent()
        handoff=self.dispatch.dispatch_handoff(self.w,"p",self.ident)
        self.assertEqual(set(handoff),{"task_id","claim_id","dispatch_binding","deadline","dispatch_enabled"})
        self.assertEqual(handoff["dispatch_binding"],self.binding)
        self.assertEqual(handoff["claim_id"],claim["claim_id"])
        self.assertFalse(handoff["dispatch_enabled"])
        self.assertEqual(self.dispatch.dispatch_handoff(self.w,"p",self.ident),handoff)
        self.assertTrue(self.f.flags[-1])
        with self.assertRaises(NotFound):
            self.dispatch.dispatch_handoff(self.w2,"p",self.ident)
        with self.assertRaises(AccessDenied):
            self.dispatch.dispatch_handoff(self.r,"p",self.ident)
        self.assertEqual(self.client.calls,[])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_attempts").fetchone()[0],0)
        outcome=self.execute(binding=handoff["dispatch_binding"])
        self.assertEqual(outcome["status"],"completed")
        for fn,actor in ((self.dispatch.claim_handoff,self.r),(self.dispatch.dispatch_handoff,self.w)):
            with self.assertRaises(Conflict):
                fn(actor,"p",self.ident)
        self.assertEqual(len(self.client.calls),1)

    def test_handoff_rejects_stale_consent_and_deadline(self):
        self.consent()
        self.f.db.execute("UPDATE uai_persistence.local_dispatch_consents SET payload_hash='tampered'")
        with self.assertRaises(Conflict):
            self.dispatch.dispatch_handoff(self.w,"p",self.ident)
        self.clock+=timedelta(seconds=100)
        for fn,actor in ((self.dispatch.claim_handoff,self.r),(self.dispatch.dispatch_handoff,self.w)):
            with self.assertRaises(Conflict):
                fn(actor,"p",self.ident)
        self.assertEqual(self.client.calls,[])


class V19DispatchTests(DispatchTests):
    def setUp(self):
        super().setUp()
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.execution_token_usage(
                tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,dispatch_binding,
                model,model_digest,prompt_tokens,completion_tokens,usage_binding,
                PRIMARY KEY(tenant_id,project_id,task_id));
        """)
        # The fixture emulates only SQL shape; real PG covers actual grants.
        original=self.f.execute
        def execute(sql,args=()):
            if "pg_catalog.has_table_privilege" in sql:
                return self.f.db.execute("SELECT 1,1")
            return original(sql,args)
        self.f.execute=execute
        self.dispatch=PostgresLocalDispatch(self.database,client=self.client,accounting_version=19)

    def test_exact_provider_report_persisted_once(self):
        self.consent()
        outcome=self.execute()
        rows=self.f.db.execute("""SELECT tenant_id,project_id,task_id,claim_id,attempt_id,
            outcome_binding,dispatch_binding,model,model_digest,prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage""").fetchall()
        self.assertEqual(rows,[("t","p",self.ident,self.claim["claim_id"],outcome["attempt_id"],
            outcome["outcome_binding"],self.binding,"fixture:tag","a"*64,8,4)])
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(len(self.client.calls),1)

    def test_usage_insert_failure_rolls_back_terminal_outcome(self):
        self.consent()
        self.f.fail=("INSERT INTO uai_persistence.execution_token_usage","XX000")
        with self.assertRaises(PersistenceError):
            self.execute()
        self.f.fail=None
        for table in ("execution_outcomes","execution_token_usage"):
            self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_attempts").fetchone()[0],1)
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(len(self.client.calls),1)
        self.clock+=timedelta(seconds=100)
        self.assertEqual(self.recover()["status"],"unknown")
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_token_usage").fetchone()[0],0)

    def test_missing_ledger_privilege_blocks_before_inference(self):
        self.consent()
        original=self.f.execute
        def execute(sql,args=()):
            if "pg_catalog.has_table_privilege" in sql:
                return self.f.db.execute("SELECT 0,1")
            return original(sql,args)
        self.f.execute=execute
        with self.assertRaisesRegex(Conflict,"accounting unavailable"):
            self.execute()
        self.assertEqual(self.client.calls,[])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_attempts").fetchone()[0],0)
