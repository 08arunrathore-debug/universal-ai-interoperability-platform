import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal
from platform_core.execution_grant import ExecutionGrants
from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry
from platform_core.task_runner import LocalTaskRunner
from platform_core.task_store import TaskStore
_HAS_FRAMEWORKS = importlib.util.find_spec('temporalio') is not None and importlib.util.find_spec('langgraph') is not None
if _HAS_FRAMEWORKS:
    from platform_core.orchestration import LangGraphTaskCoordinator, TemporalTaskActivities, TemporalTaskDispatcher, local_temporal_address
    from platform_core.temporal_workflow import ApprovedLocalTaskWorkflow
    from temporalio.testing import ActivityEnvironment, WorkflowEnvironment
    from temporalio.worker import Worker
    from temporalio.exceptions import ApplicationError

@unittest.skipUnless(_HAS_FRAMEWORKS, 'optional Temporal/LangGraph dependencies not installed')
class OrchestrationTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / 'tasks.sqlite')
        self.store.provision_project('tenant', 'project')
        self.store.set_membership('tenant', 'project', 'user', 'writer')
        self.principal = Principal('tenant', 'user')
        models = ModelRegistry(self.store)
        models.provision('tenant', 'project', 'local', LocalModelTarget('llama3.2:latest', 'a' * 64))
        agents = AgentRegistry(models)
        agents.provision('tenant', 'project', 'planner', 'local', ['plan'])
        self.tasks = TaskStore(agents)

        class FakeClient:
            calls = 0

            async def complete(self, *args):
                self.calls += 1
                return {'text': 'local plan', 'usage': None}
        self.client = FakeClient()
        self.coordinator = LangGraphTaskCoordinator(LocalTaskRunner(self.tasks, ModelGateway(models, client=self.client)))
        self.grants = ExecutionGrants(b'test-key-is-not-production-12345678')

    def queued(self):
        record = self.tasks.submit(self.principal, 'project', 'planner', 'Plan a task', 'once', ['plan'], [], max_tokens=16, max_runtime_seconds=10)
        task_id = record['envelope']['task_id']
        self.tasks.decide(self.principal, 'project', task_id, True, expected_revision=1)
        return {'tenant_id': 'tenant', 'project_id': 'project', 'user_id': 'user', 'task_id': task_id, 'revision': 2, 'runtime_seconds': 10}

    async def test_real_graph_executes_once_and_retains_no_text_in_summary(self):
        claims = self.queued()
        summary = await self.coordinator.run(claims)
        self.assertEqual(summary, {'task_id': claims['task_id'], 'status': 'completed', 'revision': 4})
        self.assertEqual(self.client.calls, 1)
        self.assertNotIn('text', summary)
        with self.assertRaises(Conflict):
            await self.coordinator.run(claims)
        self.assertEqual(self.client.calls, 1)

    async def test_activity_rejects_unsigned_or_revoked_dispatch(self):
        claims = self.queued()
        handler = TemporalTaskActivities(self.coordinator, self.grants)
        environment = ActivityEnvironment()
        with self.assertRaises(ApplicationError):
            await environment.run(handler.execute, {'claims': claims, 'signature': 'invalid'})
        self.assertEqual(self.client.calls, 0)
        self.store.set_membership('tenant', 'project', 'user', None)
        with self.assertRaises(ApplicationError):
            await environment.run(handler.execute, self.grants.issue(claims))
        self.assertEqual(self.client.calls, 0)

    async def test_signed_dispatch_trace_survives_serialization_and_tracer_restart(self):
        import json
        from copy import deepcopy
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
        from platform_core.telemetry import configure, shutdown, span
        self.addCleanup(shutdown)
        claims = self.queued(); tickets = []
        class WorkflowClient:
            async def start_workflow(self, function, ticket, **kwargs):
                tickets.append(json.loads(json.dumps(ticket)))
        first = InMemorySpanExporter(); configure(first, batch=False)
        with span('http.request'):
            dispatcher = TemporalTaskDispatcher(self.tasks, WorkflowClient(), self.grants)
            await dispatcher.start(self.principal, 'project', claims['task_id'], expected_revision=2)
        dispatch = next(item for item in first.get_finished_spans() if item.name == 'workflow.dispatch')
        self.assertEqual(set(tickets[0]['claims']), set(claims) | {'traceparent', 'issued_at', 'version'})
        serialized = json.dumps(tickets[0])
        for forbidden in ('Plan a task', 'local plan', 'baggage', 'tracestate', 'Bearer'):
            self.assertNotIn(forbidden, serialized)
        shutdown()
        second = InMemorySpanExporter(); configure(second, batch=False)
        handler = TemporalTaskActivities(self.coordinator, self.grants); environment = ActivityEnvironment()
        tampered = deepcopy(tickets[0]); tampered['claims']['traceparent'] = '00-' + '3' * 32 + '-' + '4' * 16 + '-01'
        with self.assertRaises(ApplicationError): await environment.run(handler.execute, tampered)
        self.assertEqual(second.get_finished_spans(), ())
        result = await environment.run(handler.execute, tickets[0])
        self.assertEqual(result['status'], 'completed')
        spans = second.get_finished_spans()
        self.assertTrue({'workflow.execute', 'task.run', 'model.complete'} <= {item.name for item in spans})
        self.assertTrue(all(item.context.trace_id == dispatch.context.trace_id for item in spans))
        worker = next(item for item in spans if item.name == 'workflow.execute')
        self.assertEqual(worker.parent.span_id, dispatch.context.span_id)
        for item in spans:
            self.assertEqual(set(item.attributes), {'uaip.outcome'})
            self.assertEqual(item.events, ())

    def test_temporal_addresses_are_literal_loopback_only(self):
        self.assertEqual(local_temporal_address('127.0.0.1:7233'), '127.0.0.1:7233')
        for address in ('example.com:7233', 'localhost:7233', '127.0.0.1:7233/path', 'user:pass@127.0.0.1:7233'):
            with self.assertRaises(ValueError):
                local_temporal_address(address)

    @unittest.skipUnless(os.environ.get('UAIP_RUN_TEMPORAL_TESTS') == '1', 'real Temporal test server is opt-in')
    async def test_real_temporal_worker_dispatches_signed_graph_activity(self):
        claims = self.queued()
        existing = os.environ.get('UAIP_TEMPORAL_TEST_SERVER')
        environment = await WorkflowEnvironment.start_time_skipping(test_server_existing_path=existing)
        async with environment:
            handler = TemporalTaskActivities(self.coordinator, self.grants)
            async with Worker(environment.client, task_queue='local-test', workflows=[ApprovedLocalTaskWorkflow], activities=[handler.execute]):
                dispatcher = TemporalTaskDispatcher(self.tasks, environment.client, self.grants, task_queue='local-test')
                dispatched = await dispatcher.start(self.principal, 'project', claims['task_id'], expected_revision=2)
                result = await environment.client.get_workflow_handle(dispatched['workflow_id']).result()
                self.assertEqual(result['status'], 'completed')
                self.assertEqual(self.client.calls, 1)
                record = self.tasks.get(self.principal, 'project', claims['task_id'])
                self.assertEqual(record['result']['text'], 'local plan')

    async def test_review_graph_pauses_for_child_approval_and_reentry_does_not_repeat_parent(self):
        from platform_core.orchestration import LangGraphReviewCoordinator
        self.tasks.agents.provision('tenant','project','reviewer','local',['review'])
        claims = self.queued()
        coordinator = LangGraphReviewCoordinator(self.coordinator.runner)
        result = await coordinator.run(self.principal,'project',claims['task_id'],'reviewer',expected_revision=2)
        self.assertEqual(result['status'],'approval')
        self.assertEqual(result['parent_task_id'],claims['task_id'])
        self.assertEqual(self.client.calls,1)
        repeated = await coordinator.run(self.principal,'project',claims['task_id'],'reviewer',expected_revision=2)
        self.assertEqual(repeated,result); self.assertEqual(self.client.calls,1)
        with self.assertRaises(Conflict):
            await self.coordinator.runner.run(self.principal,'project',result['task_id'],expected_revision=1)


from test_native_workflow_execution import NativeExecutionFixture


@unittest.skipUnless(_HAS_FRAMEWORKS, 'optional Temporal/LangGraph dependencies not installed')
class NativeOrchestrationTests(NativeExecutionFixture, unittest.IsolatedAsyncioTestCase):
    async def test_graph_uses_guarded_native_supervisor(self):
        from unittest.mock import patch
        from platform_core.native_orchestration import NativeClaimCoordinator
        with patch.object(self.scheduler, "worker_step", return_value=self.result()) as step:
            coordinator = NativeClaimCoordinator(self.execution)
            summary = await coordinator.run()
            self.assertEqual(summary["state"], "claim_acquired")
            self.assertNotIn("private-", str(summary))
            self.assertEqual(self.journal.snapshot()["runs"][0]["state"], "claim_acquired")
            step.assert_called_once()

    async def test_activity_rejects_wrong_run_or_retry(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from platform_core.native_orchestration import NativeClaimActivities, NativeClaimCoordinator
        nonce = "a" * 64
        handler = NativeClaimActivities(NativeClaimCoordinator(self.execution), nonce)
        with patch.object(self.scheduler, "worker_step") as step:
            for supplied, workflow_id, attempt in (
                    ("b" * 64, "native-claim-" + nonce, 1),
                    (nonce, "unrelated", 1),
                    (nonce, "native-claim-" + nonce, 2)):
                with patch("platform_core.native_orchestration.activity.info",
                           return_value=SimpleNamespace(workflow_id=workflow_id, attempt=attempt)):
                    with self.assertRaises(ApplicationError):
                        await handler.execute(supplied)
            step.assert_not_called()

    @unittest.skipUnless(os.environ.get('UAIP_RUN_TEMPORAL_TESTS') == '1', 'real Temporal test server is opt-in')
    async def test_native_claim_real_temporal_workflow(self):
        from unittest.mock import patch
        from platform_core.native_orchestration import (NativeClaimActivities, NativeClaimCoordinator,
            start_native_claim_workflow)
        from platform_core.native_temporal_workflow import NativeClaimWorkflow
        nonce = "c" * 64
        existing = os.environ.get('UAIP_TEMPORAL_TEST_SERVER')
        environment = await WorkflowEnvironment.start_time_skipping(test_server_existing_path=existing)
        async with environment:
            handler = NativeClaimActivities(NativeClaimCoordinator(self.execution), nonce)
            with patch.object(self.scheduler, "worker_step", return_value=self.result()) as step:
                async with Worker(environment.client, task_queue="native-claim-test",
                                  workflows=[NativeClaimWorkflow], activities=[handler.execute]):
                    handle = await start_native_claim_workflow(environment.client, nonce,
                                                               task_queue="native-claim-test")
                    summary = await handle.result()
                    self.assertEqual(summary["state"], "claim_acquired")
                    self.assertFalse(summary["dispatch_enabled"])
                    self.assertNotIn("private-", str(summary))
                    self.assertEqual(self.journal.snapshot()["runs"][0]["state"], "claim_acquired")
                    step.assert_called_once()
