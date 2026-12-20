"""Native workflow planning regression with SQL-shaped durable records."""
import unittest
from datetime import timedelta
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, IntegrityError
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_workflow_planner import PostgresWorkflowPlanner, _order
from test_postgres_execution_attempts import AttemptFixture


class WorkflowGraphValidationTests(unittest.TestCase):
    def test_deterministic_order_and_bounds(self):
        self.assertEqual(_order({"b":["a"],"a":[],"c":[]})[1], ["a","c","b"])
        for graph in ({}, {"a":["a"]}, {"a":["b"]}, {"a":["b","b"],"b":[]},
                      {"a":["b"],"b":["a"]}, {str(i):[] for i in range(33)},
                      {str(i):[str(i-1)] if i else [] for i in range(10)}):
            with self.assertRaises(ValueError): _order(graph)


class WorkflowPlannerTests(AttemptFixture, unittest.TestCase):
    def test_persisted_graph_and_current_dependency_outcomes(self):
        self.admin.provision_agent("t","p","review-agent","m",["text.generate"])
        child = self.intents.submit(self.a,"p","review-agent","Review output","child",["text.generate"],[])
        child_id = child["task_id"]
        planner = PostgresWorkflowPlanner(self.database)
        plan = planner.prepare(self.a,"p",{child_id:[self.ident],self.ident:[]})
        context = PostgresContextStore(self.database).publish(self.a,"p","Workflow graph",plan["content"])
        self.assertEqual(context["content_hash"],plan["content_hash"])
        def inspect():
            # Reopen planner, no in-memory scheduling state.
            return PostgresWorkflowPlanner(self.database).evaluate(self.a,"p",context["context_id"],
                version=1,expected_digest=plan["content_hash"])

        with patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock):
            waiting=inspect()
            self.assertEqual([n["status"] for n in waiting["tasks"]],["claimed","blocked"])
            self.assertEqual(waiting["ready"],[])
            attempt=self.start()
            self.finish(attempt)
            self.assertEqual([n["status"] for n in inspect()["tasks"]],["completed","awaiting_approval"])
            self.intents.decide(self.r,"p",child_id,True,expected_revision=1,binding=child["binding"])
            after=inspect()
            self.assertEqual(after["ready"],[child_id])
            self.assertFalse(after["dispatch_enabled"])
            self.assertNotIn("answer",str(after))
            self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
            self.assertEqual([n["status"] for n in inspect()["tasks"]],["cancelled","blocked"])
            with self.assertRaises(IntegrityError):
                planner.evaluate(self.a,"p",context["context_id"],version=1,expected_digest="sha256:"+"0"*64)
            with self.assertRaises(AccessDenied):
                planner.prepare(self.r,"p",{self.ident:[]})

    def test_early_admission_and_unknown_prerequisite_fail_closed(self):
        child_id = self.task("child")
        self.admit(child_id)
        planner = PostgresWorkflowPlanner(self.database)
        plan = planner.prepare(self.a,"p",{self.ident:[],child_id:[self.ident]})
        context = PostgresContextStore(self.database).publish(self.a,"p","Workflow graph",plan["content"])
        def inspect():
            return planner.evaluate(self.a,"p",context["context_id"],
                version=1,expected_digest=plan["content_hash"])
        with patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock):
            self.assertEqual([n["status"] for n in inspect()["tasks"]],["claimed","dependency_violation"])
            self.start()
            self.clock += timedelta(seconds=90)
            self.recover()
            self.assertEqual([n["status"] for n in inspect()["tasks"]],["unknown","dependency_violation"])
            self.assertEqual(inspect()["ready"],[])

    def dependent(self, graph_tasks, key="dependent", *, malformed=False):
        planner=PostgresWorkflowPlanner(self.database)
        plan=planner.prepare(self.a,"p",graph_tasks)
        ref=PostgresContextStore(self.database).publish(self.a,"p",plan["dependency_summary"],
            "{}" if malformed else plan["content"])
        item=self.intents.submit(self.a,"p","agent","Dependent work",key,["text.generate"],
            [{"context_id":ref["context_id"],"version":1}],max_tokens=32)
        self.intents.decide(self.r,"p",item["task_id"],True,expected_revision=1,binding=item["binding"])
        return item["task_id"]

    def test_dependency_gate_rechecks_at_preview_approval_and_claim(self):
        child=self.dependent({self.ident:[]})
        with patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock):
            with self.assertRaises(Conflict):
                self.preview(child)
            with self.assertRaises(Conflict):
                self.service.approve(self.r,"p",child,"worker",binding="sha256:"+"0"*64,consent=True)
            self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_admissions").fetchone()[0],1)
            self.finish(self.start())
            preview=self.preview(child)
            admission=self.service.approve(self.r,"p",child,"worker",binding=preview["binding"],consent=True)
            self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
            with self.assertRaises(Conflict):
                self.service.claim(self.w,"p",child,binding=admission["binding"])
            self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_valid_predecessor_allows_claim_and_attempt(self):
        child=self.dependent({self.ident:[]})
        with patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock):
            self.finish(self.start())
            admission=self.admit(child)
            claim=self.service.claim(self.w,"p",child,binding=admission["binding"])
            attempt=self.attempts.start(self.w,"p",child,claim["claim_id"],"text.generate")
            self.assertFalse(attempt["dispatch_enabled"])
            grandchild=self.dependent({child:[]},"grandchild")
            self.attempts.finish(self.w,"p",child,claim["claim_id"],attempt["attempt_id"],
                action_binding=attempt["action_binding"],result="child answer",reported_tokens=4)
            self.preview(grandchild)
            self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
            with self.assertRaises(Conflict):
                self.preview(grandchild)

    def test_malformed_reserved_context_fails_closed(self):
        child=self.dependent({self.ident:[]},malformed=True)
        with self.assertRaises(IntegrityError):
            self.preview(child)
