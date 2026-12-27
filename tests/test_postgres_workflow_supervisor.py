"""Multi-workflow polling, health reporting and fail-closed boundaries."""
from contextlib import contextmanager
import unittest
from threading import Event
from unittest.mock import Mock, patch

from platform_core.context_store import Conflict, Principal
from platform_core.postgres_execution_admission import ProjectClaimFenceConflict
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_workflow_scheduler import (PinnedClaimFenceConflict, PostgresWorkflowScheduler,
    ProjectSupervisorContention, ProjectSupervisorGuardLost)
from platform_core.postgres_workflow_supervisor import PostgresWorkflowSupervisor
from platform_core.postgres_workflow_worker import WorkflowWorkerPin


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.scheduler=Mock(spec=PostgresWorkflowScheduler)
        self.principal=Principal("t","service")
        self.pins=[WorkflowWorkerPin(self.principal,"p",name,"sha256:"+"a"*64)
                   for name in ("w1","w2","w3")]
        self.supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins,max_rounds=2,
                                                   interval_seconds=0.1)

    def result(self,pin,state="idle",claim=None):
        return dict(workflow_id=pin.workflow_id,content_hash=pin.expected_digest,
                    state=state,claim=claim,dispatch_enabled=False)

    def test_cross_host_guard_spans_rounds_and_releases_on_stop(self):
        self.scheduler._require_project_claim_fence=True
        supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins,max_rounds=2,
            interval_seconds=0.1,require_cross_host_supervision=True)
        active=[]
        def check():
            self.assertTrue(active)
        @contextmanager
        def guard(*args):
            self.assertEqual(args,(self.principal,"p",tuple((p.workflow_id,p.expected_digest) for p in self.pins)))
            active.append(True)
            try:
                yield check
            finally:
                active.pop()
        stop=Event()
        self.scheduler.supervision_guard.side_effect=guard
        self.scheduler.worker_step.side_effect=lambda *a,**kw: (
            self.assertTrue(active) or self.result(next(p for p in self.pins if p.workflow_id==a[2])))
        with patch.object(stop,"wait",side_effect=lambda seconds: self.assertTrue(active) or False):
            self.assertEqual(supervisor.run(stop=stop)["state"],"poll_limit")
        self.assertEqual(self.scheduler.worker_step.call_count,6)
        self.assertEqual(active,[])
        self.scheduler.supervision_guard.assert_called_once()

    def test_cross_host_contention_and_guard_loss_stop_without_retry(self):
        self.scheduler._require_project_claim_fence=True
        for mode,expected,count in (("contention",ProjectSupervisorContention,0),
                                     ("before",ProjectSupervisorGuardLost,0),
                                     ("after",ProjectSupervisorGuardLost,1)):
            self.scheduler.worker_step.reset_mock()
            self.scheduler.worker_step.return_value=self.result(self.pins[0])
            @contextmanager
            def guard(*args):
                if mode=="contention":
                    raise ProjectSupervisorContention()
                calls=[]
                def check():
                    calls.append(True)
                    if mode=="before" or len(calls)==2:
                        raise ProjectSupervisorGuardLost()
                yield check
            self.scheduler.supervision_guard.side_effect=guard
            supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins,require_cross_host_supervision=True)
            with self.assertRaises(expected):
                supervisor.run()
            self.assertEqual(self.scheduler.worker_step.call_count,count)
            self.assertEqual(supervisor.status()["state"],"failed")
            self.assertEqual(supervisor.status()["steps_finished"],0)
            self.assertIn(supervisor.status()["failure_blocker"],
                ("project_supervisor_contended","project_supervisor_guard_lost"))
            with self.assertRaises(RuntimeError):
                supervisor.run()

    def test_bounded_rounds_skip_completed_and_report_metrics(self):
        self.scheduler.worker_step.side_effect=[self.result(self.pins[0],"completed"),
            self.result(self.pins[1]),self.result(self.pins[2]),
            self.result(self.pins[1],"completed"),self.result(self.pins[2])]
        report=self.supervisor.run()
        self.assertEqual(report["state"],"poll_limit")
        self.assertEqual(report["rounds"],2)
        self.assertEqual(report["steps_started"],5)
        self.assertEqual(report["steps_finished"],5)
        self.assertEqual(report["outcomes"],dict(idle=3,completed=2,claim_acquired=0,inspection_required=0))
        self.assertEqual([c.args[2] for c in self.scheduler.worker_step.call_args_list],["w1","w2","w3","w2","w3"])
        self.assertFalse(report["dispatch_enabled"])
        report["outcomes"]["idle"]=999
        self.assertEqual(self.supervisor.status()["outcomes"]["idle"],3)

    def test_first_claim_and_inspection_end_run(self):
        for state in ("claim_acquired","inspection_required"):
            supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins,max_rounds=2)
            claim=dict(task_id="t1",claim_id="c1",task_status="claimed")
            if state=="claim_acquired":
                claim["event_id"]="e1"
            self.scheduler.worker_step.reset_mock()
            self.scheduler.worker_step.side_effect=[self.result(self.pins[0]),
                self.result(self.pins[1],state,claim)]
            report=supervisor.run()
            self.assertEqual(report["state"],state)
            self.assertEqual(report["attention"]["claim"],claim)
            self.assertEqual(self.scheduler.worker_step.call_count,2)
            self.assertNotIn("claim_id",str(supervisor.status()))
            with self.assertRaises(RuntimeError):
                supervisor.run()

    def test_shutdown_reports_committed_claim_and_live_health(self):
        stop=Event()
        self.assertEqual(self.supervisor.status()["state"],"ready")
        def claim(*args,**kwargs):
            self.assertEqual(self.supervisor.status()["state"],"running")
            self.assertTrue(self.supervisor.status()["in_flight"])
            stop.set()
            with self.assertRaises(RuntimeError):
                self.supervisor.run()
            return self.result(self.pins[0],"claim_acquired",
                dict(task_id="t",claim_id="c",task_status="claimed",event_id="e"))
        self.scheduler.worker_step.side_effect=claim
        self.assertEqual(self.supervisor.run(stop=stop)["state"],"claim_acquired")
        self.assertFalse(self.supervisor.status()["in_flight"])
        self.scheduler.worker_step.assert_called_once()

    def test_stop_before_step_or_between_rounds(self):
        stop=Event()
        stop.set()
        self.assertEqual(self.supervisor.run(stop=stop)["steps_started"],0)
        self.scheduler.worker_step.assert_not_called()
        stop.clear()
        supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins,max_rounds=2)
        self.scheduler.worker_step.side_effect=[self.result(p) for p in self.pins]
        def wait(seconds):
            stop.set()
            return True
        with patch.object(stop,"wait",side_effect=wait):
            self.assertEqual(supervisor.run(stop=stop)["state"],"stopped")
        self.assertEqual(self.scheduler.worker_step.call_count,3)

    def test_failure_and_invalid_response_never_retry(self):
        for failure in (PersistenceError("private connection detail"),self.result(self.pins[1])):
            supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins)
            self.scheduler.worker_step.reset_mock()
            self.scheduler.worker_step.side_effect=[failure]
            with self.assertRaises((PersistenceError,ValueError)):
                supervisor.run()
            self.scheduler.worker_step.assert_called_once()
            status=supervisor.status()
            self.assertEqual(status["state"],"failed")
            self.assertEqual(status["errors"],1)
            self.assertEqual(status["steps_finished"],0)
            self.assertNotIn("private",str(status))
            with self.assertRaises(RuntimeError):
                supervisor.run()

    def test_all_completed_and_invalid_config(self):
        self.scheduler.worker_step.side_effect=[self.result(p,"completed") for p in self.pins]
        self.assertEqual(self.supervisor.run()["state"],"completed")
        for pins in ([],[self.pins[0]]*2,[self.pins[0],WorkflowWorkerPin(self.principal,"other","w2","sha256:"+"a"*64)],
                     [self.pins[0],WorkflowWorkerPin(Principal("other","service"),"p","w2","sha256:"+"a"*64)]):
            with self.assertRaises(ValueError):
                PostgresWorkflowSupervisor(self.scheduler,pins)
        for kwargs in (dict(max_rounds=True),dict(max_rounds=61),dict(interval_seconds=float("inf"))):
            with self.assertRaises(ValueError):
                PostgresWorkflowSupervisor(self.scheduler,self.pins,**kwargs)

    def test_complete_cohort_remains_pinned_after_one_workflow_completes(self):
        claim=dict(task_id="t1",claim_id="c1",task_status="expired")
        self.scheduler.worker_step.side_effect=[self.result(self.pins[0],"completed"),
            self.result(self.pins[0],"inspection_required",claim)]
        report=self.supervisor.run()
        self.assertEqual(report["state"],"inspection_required")
        self.assertEqual(report["attention"]["workflow_id"],"w1")
        self.assertEqual(report["attention"]["claim"],claim)
        self.assertEqual(report["steps_started"],2)
        expected=tuple((p.workflow_id,p.expected_digest) for p in self.pins)
        self.assertEqual([c.kwargs["_cohort"] for c in self.scheduler.worker_step.call_args_list],
                         [expected,expected])
        self.assertNotIn("c1",str(self.supervisor.status()))

    def test_only_inspection_can_reference_another_exact_cohort_pin(self):
        claim=dict(task_id="t1",claim_id="c1",task_status="claimed",event_id="e1")
        wrong=WorkflowWorkerPin(self.principal,"p","w2","sha256:"+"b"*64)
        unpinned=WorkflowWorkerPin(self.principal,"p","outside","sha256:"+"a"*64)
        for response in (self.result(self.pins[1],"claim_acquired",claim),
                         self.result(wrong,"inspection_required",{k:v for k,v in claim.items() if k!="event_id"}),
                         self.result(unpinned,"inspection_required",{k:v for k,v in claim.items() if k!="event_id"})):
            with self.subTest(response=response):
                supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins,max_rounds=1)
                self.scheduler.worker_step.side_effect=[response]
                with self.assertRaises(ValueError):
                    supervisor.run()
                self.assertEqual(supervisor.status()["state"],"failed")

    def test_only_typed_native_blockers_are_reported_and_never_retried(self):
        for failure,code in (
                (ProjectClaimFenceConflict(),"project_worker_claim_pending"),
                (PinnedClaimFenceConflict(),"native_claim_inspection_required"),
                (Conflict(str(ProjectClaimFenceConflict())),None),
                (Conflict(str(PinnedClaimFenceConflict())),None),
                (PersistenceError("private detail"),None)):
            with self.subTest(failure=type(failure).__name__):
                supervisor=PostgresWorkflowSupervisor(self.scheduler,self.pins)
                self.scheduler.worker_step.reset_mock()
                self.scheduler.worker_step.side_effect=[self.result(self.pins[0],"completed"),failure]
                self.assertNotIn("failure_blocker",supervisor.status())
                with self.assertRaises(type(failure)) as raised:
                    supervisor.run()
                self.assertIs(raised.exception,failure)
                status=supervisor.status()
                self.assertEqual(status["state"],"failed")
                self.assertEqual(status["steps_started"],2)
                self.assertEqual(status["steps_finished"],1)
                self.assertEqual(status["errors"],1)
                self.assertEqual(status.get("failure_blocker"),code)
                if code is None:
                    self.assertNotIn("failure_blocker",status)
                self.assertFalse(status["dispatch_enabled"])
                self.assertFalse(status["in_flight"])
                self.assertNotIn("private detail",str(status))
                self.assertEqual(self.scheduler.worker_step.call_count,2)
                with self.assertRaises(RuntimeError):
                    supervisor.run()
