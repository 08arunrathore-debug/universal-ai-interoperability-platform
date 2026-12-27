"""Admission behavior with SQL-shaped fixture; real CI covers native grants."""
import unittest
from unittest.mock import patch
from platform_core.context_store import Principal, AccessDenied, Conflict, NotFound
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin, PostgresExecutionAdmission
from test_postgres_context_store import Fixture

class AdmissionFixture:
    # Shared fixture helpers; concrete test class below.

    def setUp(self):
        self.f=Fixture()
        self.addCleanup(self.f.db.close)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.task_intents(tenant_id,project_id,task_id,requester,request_key,
                binding,target_agent,objective,capabilities,max_tokens,max_runtime_seconds,created_at,
                PRIMARY KEY(tenant_id,project_id,task_id),UNIQUE(tenant_id,project_id,requester,request_key));
            CREATE TABLE uai_persistence.task_intent_refs(tenant_id,project_id,task_id,context_id,version,
                PRIMARY KEY(tenant_id,project_id,task_id,context_id,version));
            CREATE TABLE uai_persistence.task_intent_events(tenant_id,project_id,task_id,revision,event_id,
                status,actor_id,created_at,PRIMARY KEY(tenant_id,project_id,task_id,revision));
            CREATE TABLE uai_persistence.model_deployments(tenant_id,project_id,model_id,model,digest,max_tokens,
                enabled,revision,PRIMARY KEY(tenant_id,project_id,model_id));
            CREATE TABLE uai_persistence.agents(tenant_id,project_id,agent_id,model_id,capabilities,
                enabled,revision,PRIMARY KEY(tenant_id,project_id,agent_id));
            CREATE TABLE uai_persistence.execution_budgets(tenant_id,project_id,token_limit,PRIMARY KEY(tenant_id,project_id));
            CREATE TABLE uai_persistence.execution_admissions(tenant_id,project_id,task_id,reviewer,worker,binding,
                deployment_binding,tokens,created_at,PRIMARY KEY(tenant_id,project_id,task_id));
            CREATE TABLE uai_persistence.execution_claims(tenant_id,project_id,task_id,worker,binding,claim_id,
                claimed_at,PRIMARY KEY(tenant_id,project_id,task_id));
            INSERT INTO uai_persistence.memberships VALUES ('t','p','reviewer','writer'),('t','p','worker','writer'),('t','p','worker2','writer');
            INSERT INTO uai_persistence.principal_attributes VALUES
                ('t','alice',2,'human'),('t','reviewer',2,'human'),('t','worker',2,'service'),('t','worker2',2,'service');
        """)
        db=PostgresDatabase(PostgresTarget("db","owner"),lambda:None)
        db.transaction=self.f.transaction
        p=patch("platform_core.postgres_persistence.SchemaMigrator._ledger",return_value=12)
        p.start()
        self.addCleanup(p.stop)
        self.admin=DeploymentAdmin(db)
        self.budget=ExecutionBudgetAdmin(db)
        self.intents=PostgresTaskIntentStore(db)
        self.database=db
        self.service=PostgresExecutionAdmission(db)
        self.a,self.r,self.w,self.w2=(Principal("t",u) for u in ("alice","reviewer","worker","worker2"))
        self.admin.provision_model("t","p","m",LocalModelTarget("fixture:tag","a"*64,512))
        self.admin.provision_agent("t","p","agent","m",["text.generate"])
        self.budget.provision("t","p",512)

    def task(self,key="one",approved=True):
        t=self.intents.submit(self.a,"p","agent","summarize",key,["text.generate"],[],max_tokens=256)
        if approved:
            self.intents.decide(self.r,"p",t["task_id"],True,expected_revision=1,binding=t["binding"])
        return t["task_id"]

    def preview(self,ident):
        return self.service.preview(self.r,"p",ident,"worker")

    def admit(self,ident):
        return self.service.approve(self.r,"p",ident,"worker",binding=self.preview(ident)["binding"],consent=True)

class AdmissionTests(AdmissionFixture,unittest.TestCase):
    def test_explicit_consent_and_single_use_claim(self):
        ident=self.task()
        preview=self.preview(ident)
        with self.assertRaises(ValueError):
            self.service.approve(self.r,"p",ident,"worker",binding=preview["binding"],consent=False)
        with self.assertRaises(NotFound):
            self.service.claim(self.w,"p",ident,binding=preview["binding"])
        admitted=self.admit(ident)
        self.assertFalse(admitted["dispatch_enabled"])
        with self.assertRaises(NotFound):
            self.service.claim(self.w2,"p",ident,binding=admitted["binding"])
        claim=self.service.claim(self.w,"p",ident,binding=admitted["binding"])
        self.assertFalse(claim["dispatch_enabled"])
        self.assertTrue(claim["claim_id"])
        with self.assertRaises(Conflict):
            self.service.claim(self.w,"p",ident,binding=admitted["binding"])
        with self.assertRaises(Conflict):
            self.admit(ident)

    def test_budget_is_cumulative_and_fail_closed(self):
        self.admit(self.task())
        self.admit(self.task("two"))
        with self.assertRaises(Conflict):
            self.admit(self.task("three"))
        with self.assertRaises(Conflict):
            self.budget.provision("t","p",100000)
        self.assertEqual(self.f.db.execute("SELECT SUM(tokens) FROM uai_persistence.execution_admissions").fetchone()[0],512)

    def test_independent_review_and_assigned_worker(self):
        ident=self.task()
        with self.assertRaises(AccessDenied):
            self.service.preview(self.a,"p",ident,"worker")
        with self.assertRaises(AccessDenied):
            self.service.preview(self.r,"p",ident,"alice")
        with self.assertRaises(Conflict):
            self.preview(self.task("unapproved",approved=False))

    def test_deployment_changes_invalidate_binding(self):
        ident=self.task()
        preview=self.preview(ident)
        self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.admit(ident)
        self.admin.set_model_enabled("t","p","m",True,expected_revision=2)
        with self.assertRaises(Conflict):
            self.service.approve(self.r,"p",ident,"worker",binding=preview["binding"],consent=True)
        admitted=self.admit(ident)
        self.admin.set_agent_enabled("t","p","agent",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.service.claim(self.w,"p",ident,binding=admitted["binding"])

    def test_current_cancellation_and_revocation(self):
        ident=self.task()
        admitted=self.admit(ident)
        self.intents.cancel(self.a,"p",ident,expected_revision=2)
        with self.assertRaises(Conflict):
            self.service.claim(self.w,"p",ident,binding=admitted["binding"])
        other=self.task("other")
        admitted=self.admit(other)
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','reviewer')")
        with self.assertRaises(AccessDenied):
            self.service.claim(self.w,"p",other,binding=admitted["binding"])

    def test_audit_atomicity_and_unknown_commit(self):
        ident=self.task()
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.admit(ident)
        self.f.fail=None
        admitted=self.admit(ident)
        self.f.commit_failure="08006"
        with self.assertRaises(PersistenceError):
            self.service.claim(self.w,"p",ident,binding=admitted["binding"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],0)

    def test_admission_handoff_only_assigned_worker_and_no_claim(self):
        ident=self.task("handoff")
        with self.assertRaises(NotFound):
            self.service.handoff(self.w,"p",ident)
        admitted=self.admit(ident)
        before=self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0]
        expected={"task_id":ident,"binding":admitted["binding"],"reserved_tokens":256,"dispatch_enabled":False}
        self.assertEqual(self.service.handoff(self.w,"p",ident),expected)
        self.assertEqual(self.service.handoff(self.w,"p",ident),expected)
        self.assertTrue(self.f.flags[-1])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0],before)
        with self.assertRaises(NotFound):
            self.service.handoff(self.w2,"p",ident)
        with self.assertRaises(AccessDenied):
            self.service.handoff(self.r,"p",ident)
        self.service.claim(self.w,"p",ident,binding=expected["binding"])
        with self.assertRaises(Conflict):
            self.service.handoff(self.w,"p",ident)
