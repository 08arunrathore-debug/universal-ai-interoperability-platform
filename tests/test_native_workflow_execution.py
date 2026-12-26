"""Guarded native orchestration, independent of optional SDK installation."""
import asyncio
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from platform_core.context_store import Principal
from platform_core.native_deployment import NativeDeployment, NativeEndpoint, DeploymentError
from platform_core.native_workflow_execution import NativeWorkflowExecution
from platform_core.native_workflow_journal import NativeWorkflowJournal
from platform_core.native_workflow_service import NativeWorkflowService
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_worker import WorkflowWorkerPin


class NativeExecutionFixture:
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "runs.sqlite"
        path.touch(mode=0o600)
        self.journal = NativeWorkflowJournal.initialize(path)
        for version in (3, 4):
            self.journal.upgrade(target_version=version)
        dbs = {name: PostgresDatabase(PostgresTarget("db", name), lambda: None)
               for name in ("execution", "outbox")}
        self.deployment = NativeDeployment(NativeEndpoint("db.example"), dbs)
        self.pin = WorkflowWorkerPin(Principal("t", "worker"), "p", "private-workflow", "sha256:" + "a" * 64)
        self.service = NativeWorkflowService(self.deployment, [self.pin], max_rounds=1, journal=self.journal,
            require_operational_preflight=True, require_project_claim_fence=True)
        self.scheduler = self.service._supervisor.scheduler
        self.execution = NativeWorkflowExecution(self.service)
        self.probe = patch.object(self.deployment, "verify_runtime", return_value={"verified": True})
        self.probe.start()
        self.addCleanup(self.probe.stop)
        self.preflight = patch("platform_core.native_workflow_service._native_preflight",
            return_value=({"preflight_digest": "a" * 64, "execution_as_of": "2026-01-01T00:00:00+00:00"}, []))
        self.gate = self.preflight.start()
        self.addCleanup(self.preflight.stop)

    def result(self, state="claim_acquired"):
        claim = dict(task_id="private-task", claim_id="private-claim", task_status="claimed", event_id="private-event")
        return dict(state=state, workflow_id=self.pin.workflow_id, content_hash=self.pin.expected_digest,
                    dispatch_enabled=False, claim=claim if state == "claim_acquired" else None)


class NativeExecutionTests(NativeExecutionFixture, unittest.IsolatedAsyncioTestCase):
    async def test_claim_and_journal_before_aggregate_only_result(self):
        with patch.object(self.scheduler, "worker_step", return_value=self.result()) as step:
            result = await self.execution.run()
            self.assertEqual(result["state"], "claim_acquired")
            self.assertFalse(result["dispatch_enabled"])
            self.assertNotIn("private-", str(result))
            self.assertNotIn("attention", result)
            self.assertEqual(self.journal.snapshot()["runs"][0]["state"], "claim_acquired")
            self.assertTrue(self.journal.snapshot()["runs"][0]["project_claim_fence_required"])
            with self.assertRaises(RuntimeError):
                await self.execution.run()
            step.assert_called_once()

    async def test_preflight_blocker_prevents_claim(self):
        self.gate.return_value = ({}, ["project_worker_claim_pending"])
        with patch.object(self.scheduler, "worker_step") as step:
            with self.assertRaises(DeploymentError):
                await self.execution.run()
            step.assert_not_called()
        self.assertEqual(self.journal.snapshot()["runs"], [])

    async def test_failure_persists_and_never_replays(self):
        with patch.object(self.scheduler, "worker_step", side_effect=RuntimeError("private-error")) as step:
            with self.assertRaisesRegex(RuntimeError, "operator inspection"):
                await self.execution.run()
            self.assertEqual(self.journal.snapshot()["runs"][0]["state"], "failed")
            with self.assertRaises(RuntimeError):
                await self.execution.run()
            step.assert_called_once()

    async def test_repeated_cancellation_drains_committed_claim(self):
        entered, release = Event(), Event()
        def blocked(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture timeout")
            return self.result()
        with patch.object(self.scheduler, "worker_step", side_effect=blocked) as step:
            task = asyncio.create_task(self.execution.run())
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 3))
                task.cancel()
                await asyncio.sleep(0)
                task.cancel()
                await asyncio.sleep(0)
                self.assertFalse(task.done())
                self.assertEqual(self.journal.snapshot()["runs"][0]["state"], "started")
            finally:
                release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(self.journal.snapshot()["runs"][0]["state"], "claim_acquired")
            step.assert_called_once()

    def test_requires_strict_journaled_project_fence(self):
        with self.assertRaises(ValueError):
            NativeWorkflowExecution(NativeWorkflowService(self.deployment, [self.pin]))
