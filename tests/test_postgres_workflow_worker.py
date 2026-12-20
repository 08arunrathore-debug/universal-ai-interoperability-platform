"""Bounded polling/shutdown orchestration; native SQL regressions test fences."""
import unittest
from threading import Event
from unittest.mock import Mock, patch

from platform_core.context_store import Principal
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_workflow_scheduler import PostgresWorkflowScheduler
from platform_core.postgres_workflow_worker import PostgresWorkflowWorker, WorkflowWorkerPin


class WorkerLoopTests(unittest.TestCase):
    def setUp(self):
        self.scheduler=Mock(spec=PostgresWorkflowScheduler)
        self.pin=WorkflowWorkerPin(Principal("t","worker"),"p","workflow","sha256:"+"a"*64)
        self.worker=PostgresWorkflowWorker(self.scheduler,self.pin,max_polls=3,interval_seconds=0.1)
        self.scheduler.worker_step.return_value=dict(state="idle",claim=None,dispatch_enabled=False)

    def test_idle_is_bounded(self):
        result=self.worker.run()
        self.assertEqual(result["state"],"poll_limit")
        self.assertEqual(result["polls"],3)
        self.assertEqual(self.scheduler.worker_step.call_count,3)
        self.scheduler.worker_step.assert_called_with(self.pin.principal,self.pin.project,
            self.pin.workflow_id,expected_digest=self.pin.expected_digest)

    def test_stop_before_poll_and_in_idle_wait(self):
        stop=Event()
        stop.set()
        self.assertEqual(self.worker.run(stop=stop)["polls"],0)
        self.scheduler.worker_step.assert_not_called()
        stop.clear()
        def stop_idle(*args,**kwargs):
            stop.set()
            return dict(state="idle",claim=None,dispatch_enabled=False)
        self.scheduler.worker_step.side_effect=stop_idle
        self.assertEqual(self.worker.run(stop=stop)["state"],"stopped")
        self.assertEqual(self.scheduler.worker_step.call_count,1)

    def test_idle_wait_can_be_interrupted(self):
        stop=Event()
        def interrupt(seconds):
            self.assertEqual(seconds,0.1)
            stop.set()
            return True
        with patch.object(stop,"wait",side_effect=interrupt):
            result=self.worker.run(stop=stop)
        self.assertEqual(result["state"],"stopped")
        self.assertEqual(result["polls"],1)
        self.scheduler.worker_step.assert_called_once()

    def test_shutdown_during_claim_reports_committed_claim(self):
        stop=Event()
        def acquired(*args,**kwargs):
            stop.set()
            return dict(state="claim_acquired",claim={"claim_id":"c"},dispatch_enabled=False)
        self.scheduler.worker_step.side_effect=acquired
        result=self.worker.run(stop=stop)
        self.assertEqual(result["state"],"claim_acquired")
        self.assertEqual(result["claim"]["claim_id"],"c")
        self.assertEqual(self.scheduler.worker_step.call_count,1)

    def test_unknown_commit_is_not_retried(self):
        self.scheduler.worker_step.side_effect=PersistenceError("outcome unknown")
        with self.assertRaises(PersistenceError):
            self.worker.run()
        self.scheduler.worker_step.assert_called_once()

    def test_terminal_or_inspection_stops(self):
        for state in ("completed","inspection_required"):
            self.scheduler.worker_step.reset_mock()
            self.scheduler.worker_step.return_value=dict(state=state,claim=None,dispatch_enabled=False)
            self.assertEqual(self.worker.run()["state"],state)
            self.scheduler.worker_step.assert_called_once()

    def test_invalid_bounds_and_pins(self):
        for kwargs in ({"max_polls":True},{"max_polls":0},{"max_polls":3601},
                       {"interval_seconds":0},{"interval_seconds":float("nan")},{"interval_seconds":61}):
            with self.assertRaises(ValueError):
                PostgresWorkflowWorker(self.scheduler,self.pin,**kwargs)
        with self.assertRaises(ValueError):
            WorkflowWorkerPin(self.pin.principal,"p","workflow","unverified")
        with self.assertRaises(ValueError):
            self.worker.run(stop=True)
