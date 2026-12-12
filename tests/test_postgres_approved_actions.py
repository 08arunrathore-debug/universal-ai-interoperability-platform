"""SQL-shaped approved external action tests; no live third-party mutations."""
import asyncio
import unittest
from unittest.mock import patch
from platform_core.context_store import Principal, AccessDenied, Conflict, IntegrityError
from platform_core.content_policy import ContentRejected
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_approved_actions import PostgresApprovedActions, HandlerBinding, ExternalActionUnavailable
from test_postgres_context_store import Fixture


class Handler:
    def __init__(self):
        self.calls=0
        self.callback=None
    def validate(self,payload):
        if set(payload)!={"message"} or not isinstance(payload["message"],str):
            raise ValueError("invalid fixture payload")
    async def execute(self,payload):
        self.calls+=1
        if self.callback:
            self.callback()
        return {"receipt":payload["message"]}


async def inline(fn,*args):
    return fn(*args)


class ExternalActionTests(unittest.TestCase):
    def setUp(self):
        self.f=Fixture()
        self.addCleanup(self.f.db.close)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.external_action_requests(tenant_id,project_id,action_id,requester,request_key,kind,
                destination,config_digest,payload,binding,created_at,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_decisions(tenant_id,project_id,action_id,reviewer,worker,binding,
                approved,decided_at,expires_at,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_claims(tenant_id,project_id,action_id,claim_id,worker,binding,approved,
                claimed_at,deadline,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_outcomes(tenant_id,project_id,action_id,claim_id,status,actor,result,
                recorded_at,binding,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_reconciliations(tenant_id,project_id,action_id,actor,outcome_status,
                finding,evidence,recorded_at,binding,PRIMARY KEY(tenant_id,project_id,action_id));
            INSERT INTO uai_persistence.memberships VALUES ('t','p','reviewer','writer'),('t','p','worker','writer'),('t','p','worker2','writer');
            INSERT INTO uai_persistence.principal_attributes VALUES ('t','alice',2,'human'),('t','reviewer',2,'human'),
                ('t','worker',2,'service'),('t','worker2',2,'service');
        """)
        self.db=PostgresDatabase(PostgresTarget("db","owner"),lambda:None)
        self.db.transaction=self.f.transaction
        self.h=Handler()
        self.actions=PostgresApprovedActions(self.db,{("t","p","fixture"):HandlerBinding("fixed target","a"*64,self.h)})
        self.a,self.r,self.w,self.w2=(Principal("t",v) for v in ("alice","reviewer","worker","worker2"))
        self.now=1000.0
        for p in (patch("platform_core.postgres_approved_actions._time",side_effect=lambda conn:self.now),
                  patch("platform_core.postgres_approved_actions._db_call",side_effect=inline)):
            p.start()
            self.addCleanup(p.stop)
        self.ident=self.submit()["action_id"]

    def submit(self,message="test",key="one"):
        return self.actions.submit(self.a,"p","fixture",{"message":message},key)

    def approve(self,approved=True):
        self.binding=self.actions.preview(self.r,"p",self.ident,"worker")["approval_binding"]
        self.actions.decide(self.r,"p",self.ident,"worker",approval_binding=self.binding,approved=approved)

    def execute(self,worker=None,service=None):
        return asyncio.run((service or self.actions).run(worker or self.w,"p",self.ident,approval_binding=self.binding))

    def test_bound_approval_single_effect_and_replay(self):
        self.binding=self.actions.preview(self.r,"p",self.ident,"worker")["approval_binding"]
        with self.assertRaises(AccessDenied):
            self.execute()
        self.approve()
        self.assertEqual(self.execute()["result"],{"receipt":"test"})
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(self.h.calls,1)
        self.assertEqual(self.actions.get(self.a,"p",self.ident)["status"],"completed")
        self.assertEqual(self.submit()["action_id"],self.ident)
        with self.assertRaises(Conflict):
            self.submit("different")

    def test_scope_review_and_rejection(self):
        with self.assertRaises(AccessDenied):
            self.actions.preview(self.a,"p",self.ident,"worker")
        with self.assertRaises(AccessDenied):
            self.actions.preview(self.r,"p",self.ident,"alice")
        self.approve(False)
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertEqual(self.h.calls,0)

    def test_changed_handler_and_worker_rejected(self):
        self.approve()
        changed=PostgresApprovedActions(self.db,{("t","p","fixture"):HandlerBinding("other target","b"*64,self.h)})
        with self.assertRaises(Conflict):
            self.execute(service=changed)
        with self.assertRaises(AccessDenied):
            self.execute(worker=self.w2)
        self.assertEqual(self.h.calls,0)

    def test_expired_approval(self):
        self.approve()
        self.now+=600
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(self.h.calls,0)

    def test_uncertain_effect_quarantine_and_reported_reconciliation(self):
        self.approve()
        def error():
            raise RuntimeError("sensitive remote response")
        self.h.callback=error
        with self.assertRaises(ExternalActionUnavailable):
            self.execute()
        with self.assertRaises(Conflict):
            self.execute()
        with self.assertRaises(Conflict):
            self.actions.recover_expired(self.r,"p",self.ident,consent=True)
        self.now+=60
        self.assertEqual(self.actions.recover_expired(self.r,"p",self.ident,consent=True),"unknown")
        result=self.actions.reconcile(self.r,"p",self.ident,finding="reported_applied",evidence="operator checked receipt",consent=True)
        self.assertFalse(result["provider_verified"])
        self.assertEqual(self.actions.get(self.r,"p",self.ident)["status"],"unknown")
        with self.assertRaises(Conflict):
            self.execute()
        self.assertEqual(self.h.calls,1)

    def test_revocation_during_effect(self):
        self.approve()
        self.h.callback=lambda:self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','reviewer')")
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertEqual(self.h.calls,1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.external_action_outcomes").fetchone()[0],0)

    def test_dlp_tamper_and_claim_rollback(self):
        with self.assertRaises(ContentRejected):
            self.submit("ghp_"+"A"*36,key="secret")
        self.approve()
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.execute()
        self.assertEqual(self.h.calls,0)
        self.f.fail=None
        self.f.db.execute("UPDATE uai_persistence.external_action_requests SET payload=?",('{"message":"changed"}',))
        with self.assertRaises(IntegrityError):
            self.execute()
        self.assertEqual(self.h.calls,0)

    def test_action_label_and_current_dlp(self):
        self.approve()
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','action',?,3)",(self.ident,))
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertEqual(self.h.calls,0)
