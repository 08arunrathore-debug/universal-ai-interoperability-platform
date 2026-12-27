"""Workflow scheduling tests with the existing SQL-shaped native fence."""
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, IntegrityError, NotFound
from platform_core.postgres_persistence import PersistenceError, PostgresDatabase, PostgresTarget
from platform_core.postgres_execution_admission import ProjectPollLockConflict, _project_poll_lock_key
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from platform_core.postgres_workflow_scheduler import (PostgresWorkflowScheduler, ProjectSupervisorContention,
    ProjectSupervisorGuardLost, _supervision_lock_key)
from test_postgres_execution_attempts import AttemptFixture


class WorkflowSchedulerTests(AttemptFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        contexts=PostgresDatabase(PostgresTarget("db","context"),lambda:None)
        contexts.transaction=self.f.transaction
        self.registry=PostgresWorkflowRegistry(contexts,self.database)
        self.scheduler=PostgresWorkflowScheduler(self.database)
        clock=patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        timestamps=patch("platform_core.postgres_execution_admission._now",side_effect=lambda:self.clock.isoformat())
        timestamps.start()
        self.addCleanup(timestamps.stop)
        pin=self.registry.publish_predecessors(self.a,"p",{self.ident:[]})
        child=self.intents.submit(self.a,"p","agent","Dependent work","child",["text.generate"],
            [{"context_id":pin["context_id"],"version":1}],max_tokens=32)
        self.child=child["task_id"]
        self.intents.decide(self.r,"p",self.child,True,expected_revision=1,binding=child["binding"])
        self.graph=self.registry.create(self.a,"p",{self.ident:[],self.child:[self.ident]})
        self.workflow=self.graph["workflow_id"]
        self.digest=self.graph["content_hash"]

    def candidate(self,actor=None,worker=None,workflow=None,digest=None):
        return self.scheduler.preview(actor or self.r,"p",workflow or self.workflow,worker or self.w.user_id,
                                      expected_digest=digest or self.digest)

    def reserve(self,candidate,**kwargs):
        return self.scheduler.approve(self.r,"p",kwargs.get("workflow",self.workflow),self.w.user_id,
            expected_digest=kwargs.get("digest",self.digest),schedule_binding=candidate["schedule_binding"],
            consent=kwargs.get("consent",True))

    def claim_scheduled(self,admitted,actor=None):
        # New instance simulates a restarted scheduler.
        return PostgresWorkflowScheduler(self.database).claim(actor or self.w,"p",self.workflow,
            self.child,expected_digest=self.digest,binding=admitted["binding"])

    def test_completion_unlocks_one_durable_approval_and_claim(self):
        with self.assertRaises(Conflict):
            self.candidate()
        self.finish(self.start())
        candidate=self.candidate()
        self.assertEqual(candidate["task_id"],self.child)
        self.assertNotIn("answer",str(candidate))
        with self.assertRaises(ValueError):
            self.reserve(candidate,consent=False)
        with self.assertRaises(AccessDenied):
            self.candidate(actor=self.a)
        admitted=self.reserve(candidate)
        with self.assertRaises(Conflict):
            self.reserve(candidate)
        with self.assertRaises(NotFound):
            self.claim_scheduled(admitted,actor=self.w2)
        claimed=self.claim_scheduled(admitted)
        self.assertFalse(claimed["dispatch_enabled"])
        with self.assertRaises(Conflict):
            self.claim_scheduled(admitted)
        with self.assertRaises(Conflict):
            self.service.claim(self.w,"p",self.child,binding=admitted["binding"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_admissions").fetchone()[0],2)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],2)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events WHERE operation LIKE 'workflow.%'").fetchone()[0],2)

    def test_digest_workflow_and_cancelled_predecessor_fail_closed(self):
        self.finish(self.start())
        candidate=self.candidate()
        with self.assertRaises(IntegrityError):
            self.candidate(digest="sha256:"+"0"*64)
        other=self.registry.create(self.a,"p",{self.ident:[],self.child:[self.ident]})
        with self.assertRaises(Conflict):
            self.reserve(candidate,workflow=other["workflow_id"],digest=other["content_hash"])
        admitted=self.reserve(candidate)
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        with self.assertRaises(Conflict):
            self.claim_scheduled(admitted)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_audit_failure_rolls_back_reservation(self):
        self.finish(self.start())
        candidate=self.candidate()
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.reserve(candidate)
        self.f.fail=None
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_admissions").fetchone()[0],1)
        self.reserve(candidate)

    def test_deterministic_selection_and_stale_consent(self):
        self.finish(self.start())
        other=self.intents.submit(self.a,"p","agent","Other work","other",["text.generate"],[],max_tokens=32)
        self.intents.decide(self.r,"p",other["task_id"],True,expected_revision=1,binding=other["binding"])
        graph=self.registry.create(self.a,"p",{self.ident:[],self.child:[self.ident],other["task_id"]:[]})
        candidate=self.candidate(workflow=graph["workflow_id"],digest=graph["content_hash"])
        # Deterministic topological layers: remaining root precedes dependent child.
        self.assertEqual(candidate["task_id"],other["task_id"])
        self.service.approve(self.r,"p",other["task_id"],self.w.user_id,
            binding=candidate["execution_binding"],consent=True)
        with self.assertRaises(Conflict):
            self.reserve(candidate,workflow=graph["workflow_id"],digest=graph["content_hash"])
        self.assertEqual(self.candidate(workflow=graph["workflow_id"],digest=graph["content_hash"])["task_id"],self.child)

    def close_workflow(self):
        return self.registry.close(self.a,"p",self.workflow,expected_digest=self.digest,consent=True)

    def test_close_blocks_preview_and_stale_approval_without_affecting_other_workflows(self):
        self.finish(self.start())
        candidate=self.candidate()
        other=self.registry.create(self.a,"p",{self.ident:[],self.child:[self.ident]})
        self.close_workflow()
        with self.assertRaises(Conflict):
            self.candidate()
        with self.assertRaises(Conflict):
            self.reserve(candidate)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_admissions").fetchone()[0],1)
        self.assertEqual(self.candidate(workflow=other["workflow_id"],digest=other["content_hash"])["task_id"],self.child)

    def test_close_blocks_workflow_claim_but_does_not_cancel_task_admission(self):
        self.finish(self.start())
        admitted=self.reserve(self.candidate())
        self.close_workflow()
        with self.assertRaises(Conflict):
            self.claim_scheduled(admitted)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        self.service.claim(self.w,"p",self.child,binding=admitted["binding"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],2)
    def outbox_scheduler(self,*,project_fence=False):
        outbox=PostgresDatabase(PostgresTarget("db","outbox"),lambda:None)
        outbox.transaction=self.f.transaction
        return PostgresWorkflowScheduler(self.database,outbox_database=outbox,
            require_project_claim_fence=project_fence)

    def prepare_poll(self):
        self.f.db.execute("""CREATE TABLE uai_persistence.execution_outbox
            (tenant_id,project_id,event_id,task_id,kind,created_at)""")
        self.f.db.execute("CREATE TABLE uai_persistence.outbox_receipts(event_id)")
        clock=patch("platform_core.postgres_execution_outbox._now",return_value=self.clock.timestamp())
        clock.start()
        self.addCleanup(clock.stop)
        self.finish(self.start())
        self.reserve(self.candidate())
        return self.outbox_scheduler()

    def notify_admission(self,tenant="t",kind="execution.admitted"):
        self.f.db.execute("INSERT INTO uai_persistence.execution_outbox VALUES (?,?,?,?,?,?)",
            (tenant,"p","event",self.child,kind,self.clock.timestamp()))

    def test_supervision_guard_is_scoped_and_authorized_before_lock(self):
        self.prepare_poll()
        guarded=self.outbox_scheduler(project_fence=True)
        pins=((self.workflow,self.digest),)
        self.f.poll_lock_result=(False,)
        self.f.calls.clear()
        with self.assertRaises(IntegrityError):
            with guarded.supervision_guard(self.w,"p",((self.workflow,"sha256:"+"0"*64),)):
                self.fail("invalid graph")
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,_ in self.f.calls))
        with self.assertRaises(ProjectSupervisorContention):
            with guarded.supervision_guard(self.w,"p",pins):
                self.fail("contended guard")
        self.assertTrue(any("pg_try_advisory_xact_lock" in sql and args==(_supervision_lock_key(self.w,"p"),)
            for sql,args in self.f.calls))
        self.assertNotEqual(_supervision_lock_key(self.w,"p"),_project_poll_lock_key(self.w,"p"))
        for result in (None,(1,)):
            self.f.poll_lock_result=result
            with self.assertRaises(ProjectSupervisorGuardLost):
                with guarded.supervision_guard(self.w,"p",pins):
                    self.fail("invalid lock result")
        self.f.poll_lock_result=(True,)
        with guarded.supervision_guard(self.w,"p",pins) as check:
            check()
            self.f.fail=("SELECT 1","XX000")
            try:
                with self.assertRaises(ProjectSupervisorGuardLost):
                    check()
            finally:
                self.f.fail=None

    def test_poll_requires_durable_event_and_assigned_worker(self):
        scheduler=self.prepare_poll()
        def poll(actor=self.w):
            return scheduler.pending_claim(actor,"p",self.workflow,expected_digest=self.digest)
        with self.assertRaises(NotFound):
            poll()
        self.notify_admission(tenant="other")
        self.notify_admission(kind="execution.completed")
        with self.assertRaises(NotFound):
            poll()
        self.notify_admission()
        self.assertIsNone(poll(self.w2)["event"])
        self.assertEqual(poll()["event"],dict(event_id="event",task_id=self.child,kind="execution.admitted"))
        self.assertNotIn("binding",poll())
        with self.assertRaises(AccessDenied):
            poll(self.r)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        result=self.outbox_scheduler().claim_next(self.w,"p",self.workflow,expected_digest=self.digest)
        self.assertEqual(result["claim"]["task_id"],self.child)
        self.assertFalse(result["dispatch_enabled"])
        self.assertIsNone(self.outbox_scheduler().claim_next(self.w,"p",self.workflow,
            expected_digest=self.digest)["claim"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.outbox_receipts").fetchone()[0],0)

    def test_poll_rechecks_closure_after_event_read(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        original=scheduler._outbox.admission_event
        def close_after_read(*args):
            event=original(*args)
            self.close_workflow()
            return event
        with patch.object(scheduler._outbox,"admission_event",side_effect=close_after_read):
            with self.assertRaises(Conflict):
                scheduler.claim_next(self.w,"p",self.workflow,expected_digest=self.digest)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_poll_claim_audit_failure_has_no_claim_or_ack(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            scheduler.claim_next(self.w,"p",self.workflow,expected_digest=self.digest)
        self.f.fail=None
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.outbox_receipts").fetchone()[0],0)
        self.assertIsNotNone(scheduler.claim_next(self.w,"p",self.workflow,expected_digest=self.digest)["claim"])

    def test_worker_restart_inspects_existing_claim_without_reclaim(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        from platform_core.postgres_workflow_worker import PostgresWorkflowWorker, WorkflowWorkerPin
        pin=WorkflowWorkerPin(self.w,"p",self.workflow,self.digest)
        first=PostgresWorkflowWorker(scheduler,pin,max_polls=1).run()
        self.assertEqual(first["state"],"claim_acquired")
        self.assertEqual(first["claim"]["task_id"],self.child)
        self.assertNotIn("binding",str(first))
        restarted=PostgresWorkflowWorker(self.outbox_scheduler(),pin,max_polls=1).run()
        self.assertEqual(restarted["state"],"inspection_required")
        self.assertEqual(restarted["claim"]["claim_id"],first["claim"]["claim_id"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],2)
        from datetime import timedelta
        self.clock+=timedelta(seconds=91)
        expired=self.outbox_scheduler().worker_step(self.w,"p",self.workflow,expected_digest=self.digest)
        self.assertEqual(expired["state"],"inspection_required")
        self.assertEqual(expired["claim"]["task_status"],"expired")
        self.assertNotIn("binding",str(expired))

    def test_worker_barrier_rechecked_inside_final_claim_transaction(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        # Existing task plus a second independently admitted task in the same graph.
        other=self.intents.submit(self.a,"p","agent","Other task","worker-other",
            ["text.generate"],[],max_tokens=32)
        oid=other["task_id"]
        self.intents.decide(self.r,"p",oid,True,expected_revision=1,binding=other["binding"])
        native=self.service.preview(self.r,"p",oid,self.w.user_id)
        self.service.approve(self.r,"p",oid,self.w.user_id,binding=native["binding"],consent=True)
        graph=self.registry.create(self.a,"p",{self.ident:[],self.child:[self.ident],oid:[]})
        self.f.db.execute("INSERT INTO uai_persistence.execution_outbox VALUES (?,?,?,?,?,?)",
            ("t","p","other-event",oid,"execution.admitted",self.clock.timestamp()))
        original=scheduler._outbox.admission_event
        def race(actor,project,task):
            event=original(actor,project,task)
            competing=self.child if task==oid else oid
            pending=self.f.db.execute("SELECT binding FROM uai_persistence.execution_admissions WHERE task_id=?",
                                     (competing,)).fetchone()[0]
            self.service.claim(self.w,"p",competing,binding=pending)
            return event
        with patch.object(scheduler._outbox,"admission_event",side_effect=race):
            with self.assertRaises(Conflict):
                scheduler.worker_step(self.w,"p",graph["workflow_id"],expected_digest=graph["content_hash"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],2)
        recovered=scheduler.worker_step(self.w,"p",graph["workflow_id"],expected_digest=graph["content_hash"])
        self.assertEqual(recovered["state"],"inspection_required")

    def independent_cohort_member(self):
        other=self.intents.submit(self.a,"p","agent","Independent work","cohort-other",
            ["text.generate"],[],max_tokens=32)
        task=other["task_id"]
        self.intents.decide(self.r,"p",task,True,expected_revision=1,binding=other["binding"])
        native=self.service.preview(self.r,"p",task,self.w.user_id)
        admitted=self.service.approve(self.r,"p",task,self.w.user_id,binding=native["binding"],consent=True)
        graph=self.registry.create(self.a,"p",{task:[]})
        self.f.db.execute("INSERT INTO uai_persistence.execution_outbox VALUES (?,?,?,?,?,?)",
            ("t","p","cohort-event",task,"execution.admitted",self.clock.timestamp()))
        cohort=((self.workflow,self.digest),(graph["workflow_id"],graph["content_hash"]))
        return task,admitted,graph,cohort

    def test_cohort_inspects_other_graph_before_polling_current_graph(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        task,admitted,other,cohort=self.independent_cohort_member()
        claim=self.service.claim(self.w,"p",task,binding=admitted["binding"])
        with patch.object(scheduler._outbox,"admission_event") as event:
            report=scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
            event.assert_not_called()
        self.assertEqual(report["state"],"inspection_required")
        self.assertEqual(report["workflow_id"],other["workflow_id"])
        self.assertEqual(report["content_hash"],other["content_hash"])
        self.assertEqual(report["claim"]["claim_id"],claim["claim_id"])
        self.assertEqual(report["claim"]["task_id"],task)
        self.assertNotIn("binding",str(report))
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],2)

    def test_cohort_rechecks_other_graph_after_admission_event_read(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        task,admitted,other,cohort=self.independent_cohort_member()
        original=scheduler._outbox.admission_event
        def race(actor,project,selected):
            self.assertEqual(selected,self.child)
            event=original(actor,project,selected)
            self.service.claim(self.w,"p",task,binding=admitted["binding"])
            return event
        with patch.object(scheduler._outbox,"admission_event",side_effect=race):
            with self.assertRaises(Conflict):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims WHERE task_id=?",
            (self.child,)).fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.outbox_receipts").fetchone()[0],0)
        recovered=scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
        self.assertEqual(recovered["workflow_id"],other["workflow_id"])
        self.assertEqual(recovered["state"],"inspection_required")

    def test_cohort_closure_and_invalid_pin_fail_closed(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        _,_,other,cohort=self.independent_cohort_member()
        with patch.object(scheduler._outbox,"admission_event") as event:
            with self.assertRaises(IntegrityError):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,
                    _cohort=(cohort[0],(other["workflow_id"],"sha256:"+"0"*64)))
            self.registry.close(self.a,"p",other["workflow_id"],
                expected_digest=other["content_hash"],consent=True)
            with self.assertRaises(Conflict):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
            for invalid in ((),[cohort[0]],(cohort[1],),(cohort[0],cohort[0])):
                with self.assertRaises(ValueError):
                    scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=invalid)
            event.assert_not_called()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_cohort_revalidates_closure_in_final_claim_transaction(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        _,_,other,cohort=self.independent_cohort_member()
        original=scheduler._outbox.admission_event
        def close_other(*args):
            event=original(*args)
            self.registry.close(self.a,"p",other["workflow_id"],expected_digest=other["content_hash"],consent=True)
            return event
        with patch.object(scheduler._outbox,"admission_event",side_effect=close_other):
            with self.assertRaises(Conflict):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_cohort_allows_one_claim_then_blocks_other_pin(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        other_task,_,other,cohort=self.independent_cohort_member()
        result=scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
        self.assertEqual(result["state"],"claim_acquired")
        self.assertEqual(result["claim"]["task_id"],self.child)
        next_result=scheduler.worker_step(self.w,"p",other["workflow_id"],
            expected_digest=other["content_hash"],_cohort=cohort)
        self.assertEqual(next_result["state"],"inspection_required")
        self.assertEqual(next_result["workflow_id"],self.workflow)
        self.assertEqual(next_result["claim"]["claim_id"],result["claim"]["claim_id"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims WHERE task_id=?",
            (other_task,)).fetchone()[0],0)

    def test_project_fence_blocks_disjoint_pin_on_restart_and_does_not_leak_identity(self):
        self.prepare_poll()
        self.notify_admission()
        task,_,other,_=self.independent_cohort_member()
        first=self.outbox_scheduler(project_fence=True).worker_step(self.w,"p",other["workflow_id"],
            expected_digest=other["content_hash"])
        self.assertEqual(first["state"],"claim_acquired")
        scheduler=self.outbox_scheduler(project_fence=True)
        from datetime import timedelta
        for _ in range(2):
            with patch.object(scheduler._outbox,"admission_event") as event:
                with self.assertRaises(Conflict) as blocked:
                    scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest)
                event.assert_not_called()
            for private in (task,first["claim"]["claim_id"],other["workflow_id"]):
                self.assertNotIn(private,str(blocked.exception))
            self.clock+=timedelta(seconds=100)
        # Expiry does not clear the project fence; explicitly authorized native
        # recovery records a terminal unknown outcome without replaying it.
        self.attempts.recover_expired(self.r,"p",task,claim_id=first["claim"]["claim_id"],consent=True)
        claimed=scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest)
        self.assertEqual(claimed["claim"]["task_id"],self.child)
        self.assertFalse(claimed["dispatch_enabled"])
        # The original graph still requires inspection of its unknown outcome.
        self.assertEqual(scheduler.worker_step(self.w,"p",other["workflow_id"],
            expected_digest=other["content_hash"])["state"],"inspection_required")

    def test_guarded_workflow_claim_shares_project_lock_and_legacy_does_not(self):
        self.finish(self.start())
        admitted=self.reserve(self.candidate())
        scheduler=PostgresWorkflowScheduler(self.database,require_project_claim_fence=True)
        self.f.poll_lock_result=(False,)
        self.f.calls.clear()
        with self.assertRaises(Conflict):
            scheduler.claim(self.w,"p",self.workflow,self.child,
                expected_digest=self.digest,binding="stale")
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,_ in self.f.calls))
        with self.assertRaises(ProjectPollLockConflict):
            scheduler.claim(self.w,"p",self.workflow,self.child,
                expected_digest=self.digest,binding=admitted["binding"])
        self.assertTrue(any("pg_try_advisory_xact_lock" in sql and args==(_project_poll_lock_key(self.w,"p"),)
            for sql,args in self.f.calls))
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        # Legacy factories retain their existing explicit opt-out.
        self.f.calls.clear()
        self.assertEqual(self.claim_scheduled(admitted)["task_id"],self.child)
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,_ in self.f.calls))

    def test_guarded_workflow_claim_does_not_reacquire_supervisor_key(self):
        self.finish(self.start())
        admitted=self.reserve(self.candidate())
        scheduler=PostgresWorkflowScheduler(self.database,require_project_claim_fence=True)
        # The separate supervisor connection is already holding this key.
        self.f.poll_lock_results[_supervision_lock_key(self.w,"p")]=(False,)
        self.f.calls.clear()
        self.assertEqual(scheduler.claim(self.w,"p",self.workflow,self.child,
            expected_digest=self.digest,binding=admitted["binding"])["task_id"],self.child)
        self.assertEqual([args for sql,args in self.f.calls if "pg_try_advisory_xact_lock" in sql],
            [(_project_poll_lock_key(self.w,"p"),)])

    def test_project_fence_rechecks_inside_claim_after_outbox_race(self):
        self.prepare_poll()
        self.notify_admission()
        task,_,other,_=self.independent_cohort_member()
        scheduler=self.outbox_scheduler(project_fence=True)
        original=scheduler._outbox.admission_event
        def race(*args):
            event=original(*args)
            other_result=self.outbox_scheduler(project_fence=True).worker_step(self.w,"p",
                other["workflow_id"],expected_digest=other["content_hash"])
            self.assertEqual(other_result["claim"]["task_id"],task)
            return event
        with patch.object(scheduler._outbox,"admission_event",side_effect=race):
            with self.assertRaises(Conflict):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims WHERE task_id=?",
            (self.child,)).fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.outbox_receipts").fetchone()[0],0)

    def test_project_fence_is_scoped_to_tenant_project_and_worker(self):
        self.prepare_poll()
        self.notify_admission()
        # SQL-shaped scope fixture: unrelated claims may exist, but none may
        # influence this worker's result (including claims from another tenant).
        for tenant,project,worker in (("other","p",self.w.user_id),("t","other",self.w.user_id),
                                      ("t","p",self.w2.user_id)):
            self.f.db.execute("""INSERT INTO uai_persistence.execution_claims
                (tenant_id,project_id,task_id,worker,binding,claim_id,claimed_at)
                VALUES (?,?,?,?,?,?,?)""",(tenant,project,"unrelated",worker,"binding",
                tenant+project+worker,self.clock.isoformat()))
        self.assertEqual(self.outbox_scheduler(project_fence=True).worker_step(self.w,"p",self.workflow,
            expected_digest=self.digest)["state"],"claim_acquired")

    def test_project_fence_never_observes_unauthorized_graph_or_polls_on_read_failure(self):
        self.prepare_poll()
        self.notify_admission()
        scheduler=self.outbox_scheduler(project_fence=True)
        with patch.object(scheduler,"_project_claim_pending") as scope, \
                patch.object(scheduler._outbox,"admission_event") as poll:
            with self.assertRaises(IntegrityError):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest="sha256:"+"0"*64)
            scope.assert_not_called()
            poll.assert_not_called()
        self.f.fail=("SELECT 1 FROM uai_persistence.execution_claims c","XX000")
        with patch.object(scheduler._outbox,"admission_event") as poll:
            with self.assertRaises(PersistenceError):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest)
            poll.assert_not_called()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)


    def test_guarded_claim_next_blocks_before_outbox_even_when_idle(self):
        self.prepare_poll()
        self.notify_admission()
        task,_,other,_=self.independent_cohort_member()
        guarded=self.outbox_scheduler(project_fence=True)
        first=guarded.worker_step(self.w,"p",other["workflow_id"],expected_digest=other["content_hash"])
        idle=self.intents.submit(self.a,"p","agent","Not yet admitted","guarded-idle",
            ["text.generate"],[],max_tokens=32)
        idle_graph=self.registry.create(self.a,"p",{idle["task_id"]:[]})
        # Observation remains non-mutating and does not claim or acknowledge.
        self.assertEqual(guarded.pending_claim(self.w,"p",self.workflow,
            expected_digest=self.digest)["event"]["task_id"],self.child)
        self.assertIsNone(self.outbox_scheduler().claim_next(self.w,"p",idle_graph["workflow_id"],
            expected_digest=idle_graph["content_hash"])["claim"])
        from datetime import timedelta
        for _ in range(2):
            with patch.object(guarded._outbox,"admission_event") as event:
                for workflow,digest in ((self.workflow,self.digest),
                    (idle_graph["workflow_id"],idle_graph["content_hash"])):
                    with self.assertRaisesRegex(Conflict,"project worker has an unresolved claim") as blocked:
                        guarded.claim_next(self.w,"p",workflow,expected_digest=digest)
                    for private in (task,first["claim"]["claim_id"],other["workflow_id"]):
                        self.assertNotIn(private,str(blocked.exception))
                event.assert_not_called()
            self.clock+=timedelta(seconds=100)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims WHERE task_id=?",
            (self.child,)).fetchone()[0],0)
        self.attempts.recover_expired(self.r,"p",task,claim_id=first["claim"]["claim_id"],consent=True)
        self.assertIsNone(guarded.claim_next(self.w,"p",idle_graph["workflow_id"],
            expected_digest=idle_graph["content_hash"])["claim"])
        result=guarded.claim_next(self.w,"p",self.workflow,expected_digest=self.digest)
        self.assertEqual(result["claim"]["task_id"],self.child)
        self.assertFalse(result["dispatch_enabled"])

    def test_guarded_claim_next_authorizes_before_scope_and_fails_closed_on_read_error(self):
        self.prepare_poll()
        self.notify_admission()
        guarded=self.outbox_scheduler(project_fence=True)
        with patch.object(guarded,"_project_claim_pending") as scope, \
                patch.object(guarded._outbox,"admission_event") as event:
            with self.assertRaises(IntegrityError):
                guarded.claim_next(self.w,"p",self.workflow,expected_digest="sha256:"+"0"*64)
            with self.assertRaises(AccessDenied):
                guarded.claim_next(self.r,"p",self.workflow,expected_digest=self.digest)
            scope.assert_not_called()
            event.assert_not_called()
        self.f.fail=("SELECT 1 FROM uai_persistence.execution_claims c","XX000")
        with patch.object(guarded._outbox,"admission_event") as event:
            with self.assertRaises(PersistenceError):
                guarded.claim_next(self.w,"p",self.workflow,expected_digest=self.digest)
            event.assert_not_called()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_guarded_claim_next_revalidates_cohort_before_outbox(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        task,admitted,other,cohort=self.independent_cohort_member()
        with patch.object(scheduler._outbox,"admission_event") as event:
            with self.assertRaises(IntegrityError):
                scheduler.claim_next(self.w,"p",self.workflow,expected_digest=self.digest,
                    _single_inflight=True,_cohort=(cohort[0],(other["workflow_id"],"sha256:"+"0"*64)))
            self.service.claim(self.w,"p",task,binding=admitted["binding"])
            with self.assertRaisesRegex(Conflict,"unresolved claim in pinned scope"):
                scheduler.claim_next(self.w,"p",self.workflow,expected_digest=self.digest,
                    _single_inflight=True,_cohort=cohort)
            event.assert_not_called()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims WHERE task_id=?",
            (self.child,)).fetchone()[0],0)

    def test_worker_step_revalidates_other_pin_changed_between_inspection_and_idle_poll(self):
        scheduler=self.prepare_poll()
        _,_,other,_=self.independent_cohort_member()
        idle=self.intents.submit(self.a,"p","agent","Idle task","cohort-idle",
            ["text.generate"],[],max_tokens=32)
        idle_graph=self.registry.create(self.a,"p",{idle["task_id"]:[]})
        pin=(idle_graph["workflow_id"],idle_graph["content_hash"])
        cohort=(pin,(other["workflow_id"],other["content_hash"]))
        original=scheduler.claim_next
        def close_before_poll(*args,**kwargs):
            self.registry.close(self.a,"p",other["workflow_id"],
                expected_digest=other["content_hash"],consent=True)
            return original(*args,**kwargs)
        with patch.object(scheduler,"claim_next",side_effect=close_before_poll), \
                patch.object(scheduler._outbox,"admission_event") as event:
            with self.assertRaisesRegex(Conflict,"workflow scheduling is closed"):
                scheduler.worker_step(self.w,"p",pin[0],expected_digest=pin[1],_cohort=cohort)
            event.assert_not_called()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_worker_step_revalidates_appearing_claim_between_inspection_and_poll(self):
        scheduler=self.prepare_poll()
        self.notify_admission()
        task,admitted,other,cohort=self.independent_cohort_member()
        original=scheduler.claim_next
        def claim_before_poll(*args,**kwargs):
            self.service.claim(self.w,"p",task,binding=admitted["binding"])
            return original(*args,**kwargs)
        with patch.object(scheduler,"claim_next",side_effect=claim_before_poll), \
                patch.object(scheduler._outbox,"admission_event") as event:
            with self.assertRaisesRegex(Conflict,"unresolved claim in pinned scope"):
                scheduler.worker_step(self.w,"p",self.workflow,expected_digest=self.digest,_cohort=cohort)
            event.assert_not_called()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims WHERE task_id=?",
            (self.child,)).fetchone()[0],0)

