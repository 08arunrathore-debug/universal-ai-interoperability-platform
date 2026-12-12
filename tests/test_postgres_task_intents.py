"""SQL-shaped task-intent fixture tests, no executable dispatch or live PG."""
import unittest

from platform_core.context_store import Principal, AccessDenied, Conflict, IntegrityError, NotFound
from platform_core.content_policy import ContentRejected
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from test_postgres_context_store import Fixture


class TaskIntentTests(unittest.TestCase):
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
                status,actor_id,created_at,PRIMARY KEY(tenant_id,project_id,task_id,revision),UNIQUE(event_id));
            INSERT INTO uai_persistence.memberships VALUES ('t','p','reviewer','writer'),('t','p','service','writer');
            INSERT INTO uai_persistence.principal_attributes VALUES
                ('t','alice',2,'human'),('t','reviewer',2,'human'),('t','service',2,'service');
        """)
        db=PostgresDatabase(PostgresTarget("db","runtime"),lambda:None)
        db.transaction=self.f.transaction
        self.context=PostgresContextStore(db)
        self.tasks=PostgresTaskIntentStore(db)
        self.a,self.b,self.r,self.service=(Principal("t",u) for u in ("alice","bob","reviewer","service"))

    def submit(self,objective="summarize",key="request",refs=None,**kw):
        return self.tasks.submit(self.a,"p","agent",objective,key,["text.generate"],refs or [],**kw)

    def approve(self,item,actor=None,approved=True):
        return self.tasks.decide(actor or self.r,"p",item["task_id"],approved,
            expected_revision=item["revision"],binding=item["binding"])

    def test_submission_replay_and_independent_approval(self):
        row=self.submit()
        self.assertEqual(row,self.submit())
        self.assertFalse(row["executable"])
        self.assertEqual(row["status"],"approval")
        self.assertNotIn("request_key",row)
        with self.assertRaises(Conflict):
            self.submit("different")
        for actor in (self.a,self.b,self.service):
            with self.assertRaises(AccessDenied):
                self.approve(row,actor)
        approved=self.approve(row)
        self.assertEqual(approved["status"],"approved")
        self.assertFalse(approved["executable"])
        self.assertEqual(approved["approval_by"],"reviewer")
        self.assertEqual(self.submit(),approved)
        with self.assertRaises(Conflict):
            self.approve(row)
        self.assertEqual([e["status"] for e in self.tasks.events(self.b,"p",row["task_id"])],
                         ["approval","approved"])

    def test_cancel_and_reject_terminal(self):
        row=self.submit()
        approved=self.approve(row)
        cancelled=self.tasks.cancel(self.a,"p",row["task_id"],expected_revision=2)
        self.assertEqual(cancelled["revision"],3)
        self.assertEqual(cancelled["status"],"cancelled")
        with self.assertRaises(Conflict):
            self.tasks.cancel(self.r,"p",row["task_id"],expected_revision=3)
        rejected=self.approve(self.submit(key="two"),approved=False)
        self.assertEqual(rejected["status"],"cancelled")
        with self.assertRaises(Conflict):
            self.approve(rejected)

    def test_pinned_inputs_current_label_and_scope(self):
        ctx=self.context.publish(self.a,"p","context","source body")
        refs=[dict(context_id=ctx["context_id"],version=1)]
        item=self.submit(refs=refs)
        self.context.publish(self.a,"p","later","new body",context_id=ctx["context_id"],expected_version=1)
        self.assertEqual(self.tasks.get(self.r,"p",item["task_id"]),item)
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',?,2)",(ctx["context_id"],))
        with self.assertRaises(AccessDenied):
            self.tasks.get(self.b,"p",item["task_id"])
        self.assertEqual(self.tasks.list(self.b,"p")["items"],[])
        with self.assertRaises(NotFound):
            self.tasks.get(Principal("other","alice"),"p",item["task_id"])
        with self.assertRaises(NotFound):
            self.tasks.get(self.a,"q",item["task_id"])
        self.f.db.execute("UPDATE uai_persistence.context_revisions SET summary='tampered' WHERE version=1")
        with self.assertRaises(IntegrityError):
            self.approve(item)

    def test_stale_approval_and_requester_revocation(self):
        item=self.submit()
        with self.assertRaises(Conflict):
            self.tasks.decide(self.r,"p",item["task_id"],True,expected_revision=1,binding="wrong")
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','alice')")
        with self.assertRaises(AccessDenied):
            self.approve(item)
        self.assertEqual(self.approve(item,approved=False)["status"],"cancelled")

    def test_dlp_and_atomic_audit_rollback(self):
        item=self.submit("4111 1111 1111 1111")
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        with self.assertRaises(ContentRejected):
            self.tasks.get(self.r,"p",item["task_id"])
        with self.assertRaises(ContentRejected):
            self.submit("4111 1111 1111 1111","bad")
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.submit(key="new")
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.task_intents").fetchone()[0],1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.task_intent_events").fetchone()[0],1)

    def test_visible_pages_and_task_label(self):
        rows=sorted([self.submit(key=str(i))["task_id"] for i in range(4)])
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','task',?,2)",(rows[0],))
        page=self.tasks.list(self.b,"p",limit=1)
        self.assertEqual(page["items"][0]["task_id"],rows[1])
        self.assertNotIn("objective",page["items"][0])
        self.assertNotIn("context_refs",page["items"][0])
        rest=self.tasks.list(self.b,"p",after=page["next_cursor"])
        self.assertEqual([r["task_id"] for r in rest["items"]],rows[2:])
        with self.assertRaises(AccessDenied):
            self.tasks.events(self.b,"p",rows[0])

    def test_invalid_input_and_unknown_commit(self):
        for kw in ({"max_tokens":True},{"max_runtime_seconds":91}):
            with self.assertRaises(ValueError):
                self.submit(**kw)
        with self.assertRaises(ValueError):
            self.submit(refs=[dict(context_id="c",version=True)])
        self.f.commit_failure="08006"
        with self.assertRaises(PersistenceError):
            self.submit()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.task_intents").fetchone()[0],0)
