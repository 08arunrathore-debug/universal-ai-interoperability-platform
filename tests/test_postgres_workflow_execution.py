"""Native consent scoping and recovery using SQL-shaped fixtures."""
import asyncio
import unittest
from datetime import timedelta
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, IntegrityError, NotFound
from platform_core.postgres_local_dispatch import PostgresLocalDispatch
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_execution import PostgresWorkflowDispatch, PostgresWorkflowRecovery
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from test_postgres_execution_attempts import AttemptFixture
from test_postgres_local_dispatch import Client, inline


class WorkflowExecutionTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.f.db.execute("""CREATE TABLE uai_persistence.local_dispatch_consents
            (tenant_id,project_id,task_id,claim_id,reviewer,payload_hash,dispatch_binding,approved_at,
            PRIMARY KEY(tenant_id,project_id,task_id))""")
        context=PostgresDatabase(PostgresTarget("db","context"),lambda:None)
        context.transaction=self.f.transaction
        self.registry=PostgresWorkflowRegistry(context,self.database)
        self.graph=self.registry.create(self.a,"p",{self.ident:[]})
        self.wid,self.digest=self.graph["workflow_id"],self.graph["content_hash"]
        self.client=Client()
        self.dispatch=PostgresWorkflowDispatch(self.database,self.wid,self.digest,client=self.client)
        self.recovery=PostgresWorkflowRecovery(self.database,self.wid,self.digest)
        for target in ("platform_core.postgres_local_dispatch._clock","platform_core.postgres_workflow_planner._clock","platform_core.postgres_workflow_execution._clock"):
            p=patch(target,side_effect=lambda conn:self.clock)
            p.start()
            self.addCleanup(p.stop)
        p=patch("platform_core.postgres_local_dispatch._db_call",side_effect=inline)
        p.start()
        self.addCleanup(p.stop)

    def dispatch_preview(self,dispatch=None,actor=None):
        return (dispatch or self.dispatch).preview(actor or self.r,"p",self.ident,self.claim["claim_id"])

    def approve(self,dispatch=None):
        dispatch=dispatch or self.dispatch
        binding=self.dispatch_preview(dispatch)["dispatch_binding"]
        dispatch.approve(self.r,"p",self.ident,self.claim["claim_id"],dispatch_binding=binding,consent=True)
        return binding

    def run_dispatch(self,binding,dispatch=None,actor=None):
        return asyncio.run((dispatch or self.dispatch).run(actor or self.w,"p",self.ident,
            self.claim["claim_id"],dispatch_binding=binding))

    def close(self):
        self.registry.close(self.a,"p",self.wid,expected_digest=self.digest,consent=True)

    def inspect(self,actor=None):
        return self.recovery.inspect(actor or self.r,"p",self.ident,self.claim["claim_id"])

    def test_exact_workflow_consent_cannot_be_reused(self):
        other=self.registry.create(self.a,"p",{self.ident:[]})
        foreign=PostgresWorkflowDispatch(self.database,other["workflow_id"],other["content_hash"],client=self.client)
        generic=PostgresLocalDispatch(self.database,client=self.client)
        binding=self.approve()
        self.assertNotEqual(binding,self.dispatch_preview(foreign)["dispatch_binding"])
        self.assertNotEqual(binding,self.dispatch_preview(generic)["dispatch_binding"])
        for dispatch in (foreign,generic):
            with self.assertRaises(Conflict):
                self.run_dispatch(binding,dispatch)
        with self.assertRaises(NotFound):
            self.run_dispatch(binding,actor=self.w2)
        self.assertEqual(self.client.calls,[])
        result=self.run_dispatch(binding)
        self.assertEqual(result["status"],"completed")
        self.assertNotIn("result",result)
        self.assertEqual(self.inspect()["status"],"completed")
        with self.assertRaises(Conflict):
            self.run_dispatch(binding)
        self.assertEqual(len(self.client.calls),1)

    def test_close_before_dispatch_blocks_provider_but_recovery_still_available(self):
        binding=self.approve()
        self.close()
        with self.assertRaises(Conflict):
            self.run_dispatch(binding)
        self.assertEqual(self.client.calls,[])
        self.assertFalse(self.inspect()["quarantine_available"])
        self.clock+=timedelta(seconds=100)
        self.assertTrue(self.inspect()["quarantine_available"])
        with self.assertRaises(ValueError):
            self.recovery.recover_expired(self.r,"p",self.ident,claim_id=self.claim["claim_id"],consent=False)
        receipt=self.recovery.recover_expired(self.r,"p",self.ident,claim_id=self.claim["claim_id"],consent=True)
        self.assertEqual(receipt["status"],"unknown")
        self.assertFalse(self.inspect()["quarantine_available"])
        with self.assertRaises(Conflict):
            self.recovery.recover_expired(self.r,"p",self.ident,claim_id=self.claim["claim_id"],consent=True)

    def test_close_during_provider_does_not_recall_completed_work(self):
        binding=self.approve()
        self.client.callback=self.close
        self.assertEqual(self.run_dispatch(binding)["status"],"completed")
        self.assertEqual(len(self.client.calls),1)

    def test_recovery_rejects_wrong_scope_and_unexpired_claim(self):
        other_task=self.task("other")
        other=self.registry.create(self.a,"p",{other_task:[]})
        recovery=PostgresWorkflowRecovery(self.database,other["workflow_id"],other["content_hash"])
        with self.assertRaises(NotFound):
            recovery.inspect(self.r,"p",self.ident,self.claim["claim_id"])
        with self.assertRaises(AccessDenied):
            self.inspect(self.w)
        with self.assertRaises(Conflict):
            self.recovery.recover_expired(self.r,"p",self.ident,claim_id=self.claim["claim_id"],consent=True)
        with self.assertRaises(IntegrityError):
            PostgresWorkflowRecovery(self.database,self.wid,"sha256:"+"0"*64).inspect(
                self.r,"p",self.ident,self.claim["claim_id"])

    def test_started_attempt_requires_inspection_and_no_replay(self):
        binding=self.approve()
        self.start()
        self.assertEqual(self.inspect()["status"],"started")
        with self.assertRaises(Conflict):
            self.run_dispatch(binding)
        self.assertEqual(self.client.calls,[])
        self.clock+=timedelta(seconds=100)
        self.assertEqual(self.inspect()["status"],"expired")
        self.assertEqual(self.recovery.recover_expired(self.r,"p",self.ident,
            claim_id=self.claim["claim_id"],consent=True)["status"],"unknown")

    def test_close_after_attempt_before_input_blocks_provider(self):
        binding=self.approve()
        original=self.dispatch._start
        def close_after_start(*args):
            record=original(*args)
            self.close()
            return record
        with patch.object(self.dispatch,"_start",side_effect=close_after_start):
            with self.assertRaises(Conflict):
                self.run_dispatch(binding)
        self.assertEqual(self.client.calls,[])
        self.assertEqual(self.inspect()["status"],"started")

    def test_task_only_consent_does_not_authorize_scoped_dispatch(self):
        generic=PostgresLocalDispatch(self.database,client=self.client)
        direct=self.approve(generic)
        with self.assertRaises(Conflict):
            self.run_dispatch(direct)
        self.assertEqual(self.client.calls,[])
