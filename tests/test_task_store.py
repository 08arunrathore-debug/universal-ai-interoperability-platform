import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import jsonschema

from platform_core.agent_registry import AgentRegistry
from platform_core.content_policy import ContentRejected
from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.model_gateway import GatewayUnavailable, LocalModelTarget, ModelGateway, ModelRegistry
from platform_core.task_outbox import TaskOutboxPublisher
from platform_core.task_runner import LocalTaskRunner
from platform_core.task_store import TaskStore


class FakeClient:
    def __init__(self): self.messages = []; self.callback = None
    async def complete(self, target, messages, max_tokens):
        self.messages.extend(messages)
        if self.callback: self.callback()
        return {"text":"A local plan", "usage":{"prompt_tokens":10, "completion_tokens":4}}


class TaskTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "tasks.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.store.set_membership("tenant", "project", "reader", "viewer")
        self.writer, self.reader = Principal("tenant", "writer"), Principal("tenant", "reader")
        models = ModelRegistry(self.store)
        models.provision("tenant", "project", "local", LocalModelTarget("llama3.2:latest", "a" * 64, 512))
        self.agents = AgentRegistry(models)
        self.agents.provision("tenant", "project", "planner", "local", ["plan"])
        self.tasks = TaskStore(self.agents)
        self.client = FakeClient()
        self.runner = LocalTaskRunner(self.tasks, ModelGateway(models, client=self.client))
        self.context = self.store.publish(self.writer, "project", "Pinned decision", "Original pinned contents")

    def submit(self, key="request", **changes):
        args = dict(principal=self.writer, project_id="project", agent_id="planner", objective="Create a plan",
            idempotency_key=key, capabilities=["plan"], context_refs=[{"context_id":self.context["context_id"],"version":1}],
            max_tokens=16, max_runtime_seconds=10)
        args.update(changes)
        return self.tasks.submit(**args)

    def approve(self, record):
        return self.tasks.decide(self.writer, "project", record["envelope"]["task_id"], True, expected_revision=record["revision"])

    async def test_approved_execution_preserves_contract_pins_and_durable_result(self):
        task = self.submit(); task_id = task["envelope"]["task_id"]
        schema = json.loads((Path(__file__).resolve().parents[1] / "contracts/task-envelope.schema.json").read_text())
        jsonschema.Draft202012Validator(schema).validate(task["envelope"])
        with self.assertRaises(Conflict): await self.runner.run(self.writer, "project", task_id, expected_revision=1)
        approved = self.approve(task)
        self.store.publish(self.writer, "project", "New decision", "Different latest contents", context_id=self.context["context_id"], expected_version=1)
        result = await self.runner.run(self.writer, "project", task_id, expected_revision=approved["revision"])
        self.assertEqual((result["envelope"]["status"], result["revision"]), ("completed",4))
        self.assertEqual(result["result"]["text"], "A local plan")
        self.assertIn("Original pinned contents", self.client.messages[0]["content"])
        self.assertNotIn("Different latest contents", self.client.messages[0]["content"])
        self.assertNotIn("claim_token", result)
        self.assertEqual([x["status"] for x in self.tasks.events(self.reader, "project")["items"]], ["approval","queued","running","completed"])
        reopened = TaskStore(AgentRegistry(ModelRegistry(ContextStore(self.store.path))))
        self.assertEqual(reopened.get(self.reader, "project", task_id), result)
        with self.assertRaises(Conflict): await self.runner.run(self.writer, "project", task_id, expected_revision=4)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT task_id FROM task_authorizations WHERE authorization_ref=?", (result["envelope"]["authorization_ref"],)).fetchone()[0], task_id)

    def test_idempotency_is_atomic_and_payload_bound(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _:self.submit(), range(8)))
        self.assertEqual(len({item["envelope"]["task_id"] for item in results}), 1)
        self.assertEqual(len(self.tasks.events(self.writer, "project")["items"]), 1)
        with self.assertRaises(Conflict): self.submit(objective="Different request")
        with self.assertRaises(ValueError): self.submit("other", capabilities=["shell.execute"])

    def test_roles_tenants_and_agent_revocation(self):
        with self.assertRaises(AccessDenied): self.submit(principal=self.reader)
        task = self.submit(); task_id = task["envelope"]["task_id"]
        with self.assertRaises(AccessDenied): self.tasks.decide(self.reader, "project", task_id, True, expected_revision=1)
        self.store.provision_project("other", "project")
        self.store.set_membership("other", "project", "writer", "writer")
        with self.assertRaises(NotFound): self.tasks.get(Principal("other","writer"), "project", task_id)
        self.agents.set_enabled("tenant", "project", "planner", False)
        with self.assertRaises(NotFound): self.approve(task)
        self.store.set_membership("tenant", "project", "writer", None)
        with self.assertRaises(AccessDenied): self.tasks.get(self.writer, "project", task_id)

    def test_secret_objectives_and_keys_are_not_persisted(self):
        secret = "ghp_" + "A" * 36
        with self.assertRaises(ContentRejected): self.submit(objective=secret)
        with self.assertRaises(ContentRejected): self.submit(secret)
        self.assertEqual(self.tasks.list(self.writer,"project")["items"],[])

    async def test_cancellation_fences_late_results_and_revocation_hides_output(self):
        task = self.approve(self.submit()); task_id = task["envelope"]["task_id"]
        self.client.callback = lambda:self.tasks.cancel(self.writer,"project",task_id,expected_revision=3)
        result = await self.runner.run(self.writer,"project",task_id,expected_revision=2)
        self.assertEqual(result["envelope"]["status"], "cancelled")
        self.assertIsNone(result["result"])
        self.client.callback = lambda:self.store.set_membership("tenant","project","writer",None)
        second = self.approve(self.submit("second")); second_id=second["envelope"]["task_id"]
        with self.assertRaises(AccessDenied): await self.runner.run(self.writer,"project",second_id,expected_revision=2)
        failed = self.tasks.get(self.reader,"project",second_id)
        self.assertEqual(failed["result"], {"error_code":"authorization_revoked"})

    def test_claim_race_and_expired_recovery_do_not_repeat_execution(self):
        task = self.approve(self.submit()); task_id=task["envelope"]["task_id"]
        def claim(_):
            try: return self.tasks.claim(self.writer,"project",task_id,expected_revision=2)
            except Conflict: return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            claimed = [x for x in pool.map(claim,range(2)) if x is not None]
        self.assertEqual(len(claimed),1)
        with self.assertRaises(Conflict): self.tasks.recover_expired(self.writer,"project",task_id,expected_revision=3)
        with patch("platform_core.task_store.time.time", return_value=10**12):
            recovered=self.tasks.recover_expired(self.writer,"project",task_id,expected_revision=3)
        self.assertEqual(recovered["result"], {"error_code":"unknown_outcome"})
        self.assertFalse(self.tasks.finish(self.writer,"project",task_id,claimed[0]["claim_token"],result={"text":"late"}))

    def test_failed_audit_rolls_back_task_authorization_and_outbox(self):
        with self.store._connect() as db:
            db.execute("CREATE TRIGGER fail_task_audit BEFORE INSERT ON audit_events WHEN NEW.operation LIKE 'task.%' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.submit()
        with self.store._connect() as db:
            for table in ("tasks","task_authorizations","task_context_refs","task_outbox"):
                self.assertEqual(db.execute("SELECT count(*) FROM " + table).fetchone()[0],0)

    async def test_runtime_budget_cancels_the_worker_and_records_failure(self):
        cleaned = asyncio.Event()
        class WaitingClient:
            async def complete(self, *args):
                try: await asyncio.Event().wait()
                finally: cleaned.set()
        runner = LocalTaskRunner(self.tasks, ModelGateway(self.agents.models, client=WaitingClient()))
        record=self.approve(self.submit(max_runtime_seconds=1))
        result=await runner.run(self.writer,"project",record["envelope"]["task_id"],expected_revision=2)
        self.assertEqual(result["result"],{"error_code":"runtime_expired"})
        self.assertTrue(cleaned.is_set())

    async def test_outbox_delivery_retries_failures_and_fences_stale_acknowledgements(self):
        self.submit()
        publisher=TaskOutboxPublisher(self.tasks,"tenant","project")
        seen=[]
        async def fail(event):
            seen.append(event["event_id"])
            self.assertNotIn("objective",event)
            raise RuntimeError("transport unavailable")
        with self.assertRaises(RuntimeError): await publisher.publish(fail)
        async def accept(event): seen.append(event["event_id"])
        self.assertEqual(await publisher.publish(accept),1)
        self.assertEqual(seen[0],seen[1])
        self.assertEqual(await publisher.publish(accept),0)
        self.submit("second")
        old_event,old_token=publisher._claim()
        with patch("platform_core.task_outbox.time.time",return_value=10**12):
            new_event,new_token=publisher._claim()
        self.assertFalse(publisher._finish(old_event["event_id"],old_token,True))
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT delivered FROM task_outbox WHERE event_id=?",(new_event["event_id"],)).fetchone()[0],0)
        self.assertTrue(publisher._finish(new_event["event_id"],new_token,True))

    async def test_delegation_links_trace_requires_completion_and_fresh_approval(self):
        self.agents.provision('tenant','project','reviewer','local',['review'])
        parent = self.submit(); parent_id = parent['envelope']['task_id']
        args = (self.writer,'project',parent_id,'reviewer','Review the proposed plan','review-request',['review'],[])
        with self.assertRaises(Conflict): self.tasks.delegate(*args,max_tokens=16)
        self.approve(parent)
        await self.runner.run(self.writer,'project',parent_id,expected_revision=2)
        child = self.tasks.delegate(*args,max_tokens=16)
        envelope = child['envelope']
        self.assertEqual((envelope['parent_task_id'],envelope['trace_id'],envelope['hop_count']),
                         (parent_id,parent['envelope']['trace_id'],1))
        self.assertEqual(envelope['status'],'approval')
        self.assertEqual(self.tasks.delegate(*args,max_tokens=16),child)
        with self.assertRaises(Conflict):
            await self.runner.run(self.writer,'project',envelope['task_id'],expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.tasks.delegate(self.reader,'project',parent_id,'reviewer','Review','reader-request',['review'],[])

    async def test_delegation_trace_budget_is_enforced_atomically(self):
        parent = self.submit(max_tokens=512); parent_id = parent['envelope']['task_id']
        self.approve(parent); await self.runner.run(self.writer,'project',parent_id,expected_revision=2)
        for index in range(7):
            self.tasks.delegate(self.writer,'project',parent_id,'planner','Follow-up',str(index),['plan'],[],max_tokens=512)
        with self.assertRaises(Conflict):
            self.tasks.delegate(self.writer,'project',parent_id,'planner','Over budget','over',['plan'],[],max_tokens=1)
