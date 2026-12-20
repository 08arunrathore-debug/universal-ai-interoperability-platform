"""Native workflow management regressions using SQL-shaped durable records."""
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, IntegrityError, NotFound
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_persistence import PersistenceError, PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from test_postgres_execution_attempts import AttemptFixture


class WorkflowRegistryTests(AttemptFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.contexts = PostgresDatabase(PostgresTarget("db","context"), lambda: None)
        self.contexts.transaction = self.f.transaction
        self.registry = PostgresWorkflowRegistry(self.contexts,self.database)
        self.patcher = patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def child(self, pin, key="child"):
        item=self.intents.submit(self.a,"p","agent","Dependent work",key,["text.generate"],
            [{"context_id":pin["context_id"],"version":1}],max_tokens=32)
        return item

    def inspect(self, record, actor=None, project="p"):
        # No in-memory registry state, exact durable identity and digest.
        return PostgresWorkflowRegistry(self.contexts,self.database).get(actor or self.a,project,
            record["workflow_id"],expected_digest=record["content_hash"])

    def test_create_identity_readiness_and_immutable_revision(self):
        pin=self.registry.publish_predecessors(self.a,"p",{self.ident:[]})
        child=self.child(pin)
        ident=child["task_id"]
        self.intents.decide(self.r,"p",ident,True,expected_revision=1,binding=child["binding"])
        record=self.registry.create(self.a,"p",{ident:[self.ident],self.ident:[]})
        self.assertEqual(record["workflow_id"],record["context_id"])
        self.assertEqual(self.inspect(record)["ready"],[])
        self.finish(self.start())
        current=self.inspect(record)
        self.assertEqual(current["ready"],[ident])
        self.assertEqual(current["state"],"in_progress")
        self.assertFalse(current["dispatch_enabled"])
        self.assertNotIn("answer",str(current))
        PostgresContextStore(self.contexts).publish(self.a,"p","different","newer body",
            context_id=record["workflow_id"],expected_version=1)
        self.assertEqual(self.inspect(record),current)
        with self.assertRaises(IntegrityError):
            self.inspect(dict(record,content_hash="sha256:"+"0"*64))
        with self.assertRaises(AccessDenied):
            self.inspect(record,actor=self.r)
        with self.assertRaises(NotFound):
            self.inspect(record,project="q")
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        self.assertEqual(self.inspect(record)["state"],"blocked")
        self.assertEqual(self.inspect(record)["ready"],[])

    def test_registration_rejects_advisory_edges_and_missing_ancestors(self):
        ordinary=self.task("ordinary",approved=False)
        pin=self.registry.publish_predecessors(self.a,"p",{self.ident:[]})
        child=self.child(pin)
        before=self.f.db.execute("SELECT count(*) FROM uai_persistence.contexts").fetchone()[0]
        for dependencies in ({self.ident:[],ordinary:[self.ident]},
                {child["task_id"]:[]}, {ordinary:[],child["task_id"]:[ordinary]}):
            with self.assertRaises(Conflict):
                self.registry.create(self.a,"p",dependencies)
        with self.assertRaises(Conflict):
            self.registry.publish_predecessors(self.a,"p",{child["task_id"]:[]})
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.contexts").fetchone()[0],before)
        with self.assertRaises(NotFound):
            self.registry.get(self.a,"p",pin["context_id"],expected_digest=pin["content_hash"])
        with self.assertRaises(ValueError):
            PostgresWorkflowRegistry(self.database,self.database)

    def test_closed_graph_for_third_agent(self):
        root=self.registry.publish_predecessors(self.a,"p",{self.ident:[]})
        child=self.child(root)
        child_id=child["task_id"]
        parent_graph={self.ident:[],child_id:[self.ident]}
        pin=self.registry.publish_predecessors(self.a,"p",parent_graph)
        third=self.child(pin,"third")
        graph={**parent_graph,third["task_id"]:[child_id,self.ident]}
        self.assertEqual(self.registry.create(self.a,"p",graph)["task_count"],3)
        with self.assertRaises(Conflict):
            self.registry.create(self.a,"p",{**parent_graph,third["task_id"]:[child_id]})

    def test_keyed_registration_replay_conflict_and_rollback(self):
        deps={self.ident:[]}
        before=self.f.db.execute("SELECT count(*) FROM uai_persistence.contexts").fetchone()[0]
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.registry.create(self.a,"p",deps,request_key="retry")
        self.f.fail=None
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.contexts").fetchone()[0],before)
        first=self.registry.create(self.a,"p",deps,request_key="retry")
        audit=self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0]
        fresh=PostgresWorkflowRegistry(self.contexts,self.database)
        self.assertEqual(fresh.create(self.a,"p",deps,request_key="retry"),first)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0],audit)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.contexts").fetchone()[0],before+1)
        ordinary=self.task("ordinary",approved=False)
        with self.assertRaises(Conflict):
            fresh.create(self.a,"p",{ordinary:[]},request_key="retry")
        pin=fresh.publish_predecessors(self.a,"p",deps,request_key="retry")
        self.assertNotEqual(pin["context_id"],first["workflow_id"])
        self.assertEqual(fresh.publish_predecessors(self.a,"p",deps,request_key="retry"),pin)
        self.assertNotEqual(fresh.create(self.a,"p",deps)["workflow_id"],first["workflow_id"])

    def test_close_requires_owner_digest_and_consent_and_is_idempotent(self):
        record=self.registry.create(self.a,"p",{self.ident:[]})
        def close(actor=self.a, digest=record["content_hash"], consent=True):
            return PostgresWorkflowRegistry(self.contexts,self.database).close(actor,"p",
                record["workflow_id"],expected_digest=digest,consent=consent)
        self.assertFalse(self.inspect(record)["scheduling_closed"])
        with self.assertRaises(ValueError):
            close(consent=False)
        with self.assertRaises(AccessDenied):
            close(actor=self.r)
        with self.assertRaises(IntegrityError):
            close(digest="sha256:"+"0"*64)
        original=self.inspect(record)["tasks"]
        receipt=close()
        audit=self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0]
        self.assertEqual(close(),receipt)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0],audit)
        closed=self.inspect(record)
        self.assertEqual(closed["state"],"closed")
        self.assertTrue(closed["scheduling_closed"])
        self.assertEqual(closed["ready"],[])
        self.assertEqual(closed["tasks"],original)
        self.f.db.execute("UPDATE uai_persistence.context_revisions SET content=? WHERE context_id=?",
                          ("tampered",receipt["close_receipt"]))
        with self.assertRaises(IntegrityError):
            self.inspect(record)
