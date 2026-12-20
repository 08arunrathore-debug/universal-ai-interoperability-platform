"""Native workflow catalog and history authorization and metadata regressions."""
import unittest
from datetime import timedelta
from unittest.mock import patch

from platform_core.context_store import AccessDenied, IntegrityError, NotFound
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_history import PostgresWorkflowHistory
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from test_postgres_execution_attempts import AttemptFixture


class HistoryTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        contexts=PostgresDatabase(PostgresTarget("db","context"),lambda:None)
        contexts.transaction=self.f.transaction
        self.registry=PostgresWorkflowRegistry(contexts,self.database)
        graph=self.registry.create(self.a,"p",{self.ident:[]})
        self.wid,self.digest=graph["workflow_id"],graph["content_hash"]
        self.store=PostgresWorkflowHistory(self.database)
        for module in ("postgres_workflow_monitor","postgres_workflow_planner","postgres_workflow_history"):
            p=patch("platform_core."+module+"._clock",side_effect=lambda conn:self.clock)
            p.start()
            self.addCleanup(p.stop)

    def history(self,**kwargs):
        return self.store.history(self.r,"p",self.wid,expected_digest=self.digest,**kwargs)

    def test_catalog_search_and_pagination(self):
        other=self.registry.create(self.a,"p",{self.ident:[]})
        other_id=other["workflow_id"]
        first=self.store.discover(self.r,"p",limit=1)
        second=self.store.discover(self.r,"p",limit=1,after=first["next_cursor"])
        self.assertEqual([x["workflow_id"] for x in first["items"]+second["items"]],sorted([self.wid,other_id]))
        self.assertIsNone(second["next_cursor"])
        self.assertEqual(self.store.discover(self.r,"p",query=self.wid)["items"][0]["content_hash"],self.digest)
        self.assertEqual(self.store.discover(self.r,"p",state="completed")["items"],[])
        self.registry.close(self.a,"p",self.wid,expected_digest=self.digest,consent=True)
        self.assertEqual([x["workflow_id"] for x in self.store.discover(self.r,"p",state="closed")["items"]],[self.wid])
        self.assertNotIn("claim_id",str(first))
        self.assertTrue(self.f.flags[-1])
        with self.assertRaises(ValueError):
            self.store.discover(self.r,"p",limit=True)
        with self.assertRaises(AccessDenied):
            self.store.discover(self.w,"p")

    def test_hidden_workflow_and_task(self):
        task=self.task("other",approved=False)
        hidden=self.registry.create(self.a,"p",{task:[]})["workflow_id"]
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','task',?,3)",(task,))
        catalog=self.store.discover(self.r,"p")
        self.assertEqual([x["workflow_id"] for x in catalog["items"]],[self.wid])
        self.assertNotIn(hidden,str(catalog))
        self.assertIsNone(catalog["next_cursor"])

    def test_history_filter_metadata_and_authorization(self):
        self.finish(self.start(),result="private model result")
        result=self.history()
        kinds=[e["kind"] for e in result["events"]]
        self.assertEqual(kinds,["intent.approval","intent.approved","execution.admitted",
                                "execution.claimed","execution.started","execution.completed"])
        self.assertEqual(self.history(task_id=self.ident,event_kind="execution.completed")["events"],result["events"][-1:])
        self.assertEqual(self.history(event_kind="execution.unknown")["events"],[])
        self.assertEqual(result["history_basis"],"shared_native_task_records")
        for forbidden in ("private model result","actor_id","binding","claim_id","objective","request_key"):
            self.assertNotIn(forbidden,str(result))
        self.assertFalse(result["dispatch_enabled"])
        with self.assertRaises(NotFound):
            self.history(task_id="foreign")
        with self.assertRaises(IntegrityError):
            self.store.history(self.r,"p",self.wid,expected_digest="sha256:"+"0"*64)
        with self.assertRaises(AccessDenied):
            self.store.history(self.w,"p",self.wid,expected_digest=self.digest)
        self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE user_id=?",(self.r.user_id,))
        with self.assertRaises(AccessDenied):
            self.history()

    def test_quarantine_history(self):
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        self.clock+=timedelta(seconds=100)
        self.recover()
        kinds=[e["kind"] for e in self.history()["events"]]
        self.assertIn("intent.cancelled",kinds)
        self.assertIn("execution.unknown",kinds)
        self.assertNotIn("execution.started",kinds)
