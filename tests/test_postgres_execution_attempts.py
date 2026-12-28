"""SQL-shaped attempt tests; dedicated real PG smoke exercises native grants."""
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import Mock, patch
from threading import Event
from platform_core.context_store import AccessDenied, Conflict, NotFound, IntegrityError, Principal
from platform_core.content_policy import ContentRejected
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
from platform_core.postgres_execution_admission import (PostgresExecutionAdmission,
    ProjectPollLockConflict, ProjectSupervisorContention, ProjectSupervisorGuardLost,
    _project_poll_lock_key, _supervision_lock_key)
from test_postgres_execution_admission import AdmissionFixture


class AttemptFixture(AdmissionFixture):
    def setUp(self):
        super().setUp()
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.execution_attempts(tenant_id,project_id,task_id,claim_id,attempt_id,
                action_id,capability,action_binding,started_at,deadline,PRIMARY KEY(tenant_id,project_id,task_id));
            CREATE TABLE uai_persistence.execution_outcomes(tenant_id,project_id,task_id,claim_id,attempt_id,
                status,actor_id,result,reported_tokens,outcome_binding,recorded_at,PRIMARY KEY(tenant_id,project_id,task_id));
        """)
        self.attempts=PostgresExecutionAttempts(self.database)
        self.ident=self.task()
        self.admitted=self.admit(self.ident)
        self.claim=self.service.claim(self.w,"p",self.ident,binding=self.admitted["binding"])
        self.clock=datetime.now(timezone.utc)+timedelta(seconds=1)
        # The SQL-shaped fixture has no real database clock. Keep later
        # claim/admission timestamps on the same manually advanced clock
        # used by attempt validation, independent of CI wall-clock speed.
        for p in (patch("platform_core.postgres_execution_attempts._clock",side_effect=lambda conn:self.clock),
                  patch("platform_core.postgres_execution_admission._now",side_effect=lambda:self.clock.isoformat())):
            p.start()
            self.addCleanup(p.stop)

    def start(self,actor=None,cap="text.generate"):
        return self.attempts.start(actor or self.w,"p",self.ident,self.claim["claim_id"],cap)

    def finish(self,attempt,**kw):
        return self.attempts.finish(self.w,"p",self.ident,self.claim["claim_id"],attempt["attempt_id"],
            action_binding=attempt["action_binding"],result=kw.get("result","answer"),
            reported_tokens=kw.get("tokens",4))

    def recover(self):
        return self.attempts.recover_expired(self.r,"p",self.ident,claim_id=self.claim["claim_id"],consent=True)

class AttemptTests(AttemptFixture,unittest.TestCase):
    def test_new_claim_uses_same_fixture_clock_even_if_wall_time_advances(self):
        # Simulate a slow CI runner without sleeping. A later real wall clock
        # must not leak into the frozen SQL-shaped execution fixture.
        other=self.task("clock-regression")
        admitted=self.admit(other)
        with patch("platform_core.postgres_document_store.datetime",wraps=datetime) as wall:
            wall.now.return_value=self.clock+timedelta(seconds=10)
            claim=self.service.claim(self.w,"p",other,binding=admitted["binding"])
        self.assertEqual(self.attempts.get(self.r,"p",other)["status"],"claimed")
        claimed_at=self.f.db.execute(
            "SELECT claimed_at FROM uai_persistence.execution_claims WHERE task_id=?",(other,)).fetchone()[0]
        self.assertEqual(datetime.fromisoformat(claimed_at),self.clock)
        # Real future timestamps still fail closed; never relax the guard.
        self.f.db.execute("UPDATE uai_persistence.execution_claims SET claimed_at=? WHERE task_id=?",
                          ((self.clock+timedelta(seconds=1)).isoformat(),other))
        with self.assertRaisesRegex(IntegrityError,"ahead of database clock"):
            self.attempts.get(self.r,"p",other)

    def test_opt_in_direct_claim_fence(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        other=self.task("direct-other")
        admitted=self.admit(other)
        with self.assertRaisesRegex(Conflict,"execution admission changed"):
            guarded.claim(self.w,"p",other,binding="stale")
        with self.assertRaises(NotFound):
            guarded.claim(self.w2,"p",other,binding=admitted["binding"])
        with self.assertRaisesRegex(Conflict,"project worker has an unresolved claim"):
            guarded.claim(self.w,"p",other,binding=admitted["binding"])
        self.clock+=timedelta(seconds=90)
        with self.assertRaisesRegex(Conflict,"project worker has an unresolved claim"):
            guarded.claim(self.w,"p",other,binding=admitted["binding"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        self.assertEqual(self.recover()["status"],"unknown")
        result=guarded.claim(self.w,"p",other,binding=admitted["binding"])
        self.assertEqual(result["task_id"],other)
        self.assertFalse(result["dispatch_enabled"])
        with self.assertRaisesRegex(Conflict,"task already claimed"):
            guarded.claim(self.w,"p",other,binding=admitted["binding"])
        with self.assertRaises(ValueError):
            PostgresExecutionAdmission(self.database,require_project_claim_fence=1)

    def test_direct_fence_accepts_completed_claim(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        other=self.task("after-completion")
        # Obtain the terminal result before previewing the next admission.
        self.assertEqual(self.finish(self.start())["status"],"completed")
        admitted=self.admit(other)
        self.assertFalse(guarded.claim(self.w,"p",other,binding=admitted["binding"])["dispatch_enabled"])

    def test_claim_next_requires_explicit_bounded_cohort_and_fence(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        for invalid in ([],[self.ident,self.ident],["x"+str(i) for i in range(33)],
                        [True],[" x"],[self.ident+"\n"],(self.ident,)):
            with self.assertRaises(ValueError):
                guarded.claim_next(self.w,"p",invalid)
        with self.assertRaises(ValueError):
            self.service.claim_next(self.w,"p",[self.ident])
        with self.assertRaises(AccessDenied):
            guarded.claim_next(self.r,"p",[self.ident])
        self.assertEqual(guarded.claim_next(self.w2,"p",[self.ident]),
                         dict(state="idle",claim=None,dispatch_enabled=False))
        with self.assertRaisesRegex(Conflict,"unresolved claim"):
            guarded.claim_next(self.w,"p",["missing"])
        self.clock+=timedelta(seconds=90)
        with self.assertRaisesRegex(Conflict,"unresolved claim"):
            guarded.claim_next(self.w,"p",["missing"])
        self.assertEqual(self.recover()["status"],"unknown")
        next_id=self.task("next")
        self.admit(next_id)
        with self.assertRaisesRegex(Conflict,"operator inspection"):
            guarded.claim_next(self.w,"p",[next_id,self.ident])
        pending=self.task("pending",approved=False)
        result=guarded.claim_next(self.w,"p",[pending,"missing",next_id])
        self.assertEqual(result["state"],"claim_acquired")
        self.assertEqual(result["claim"]["task_id"],next_id)
        self.assertFalse(result["dispatch_enabled"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_attempts").fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT SUM(tokens) FROM uai_persistence.execution_admissions").fetchone()[0],512)

    def test_claim_next_poll_lock_scope_and_fail_closed(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        key=_project_poll_lock_key(self.w,"p")
        self.assertEqual(key,_project_poll_lock_key(Principal(self.w.tenant_id,self.w.user_id),"p"))
        self.assertTrue(-(2**63)<=key<2**63)
        self.assertEqual(len({key,_project_poll_lock_key(self.w,"q"),
            _project_poll_lock_key(self.w2,"p"),_project_poll_lock_key(Principal("other",self.w.user_id),"p")}),4)
        self.finish(self.start())
        other=self.task("contended")
        self.admit(other)
        self.f.poll_lock_result=(False,)
        self.f.calls.clear()
        with self.assertRaises(ProjectPollLockConflict):
            guarded.claim_next(self.w,"p",[other])
        self.assertTrue(any("pg_try_advisory_xact_lock" in sql and args==(key,)
            for sql,args in self.f.calls))
        self.assertFalse(any("execution_admissions WHERE" in sql or "INSERT INTO" in sql
            for sql,args in self.f.calls))
        for malformed in (None,(),(1,),(True,True)):
            self.f.poll_lock_result=malformed
            with self.assertRaises(IntegrityError):
                guarded.claim_next(self.w,"p",[other])
        self.f.calls.clear()
        with self.assertRaises(AccessDenied):
            guarded.claim_next(self.r,"p",[other])
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,args in self.f.calls))
        self.f.poll_lock_result=(True,)
        self.assertEqual(guarded.claim_next(self.w,"p",[other])["claim"]["task_id"],other)

    def test_guarded_direct_claim_uses_shared_lock_after_admission_checks(self):
        self.finish(self.start())
        ident=self.task("direct-contention")
        admitted=self.admit(ident)
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        self.f.poll_lock_result=(False,)
        self.f.calls.clear()
        self.assertEqual(guarded.handoff(self.w,"p",ident)["binding"],admitted["binding"])
        with self.assertRaises(Conflict):
            guarded.claim(self.w,"p",ident,binding="stale")
        with self.assertRaises(NotFound):
            guarded.claim(self.w2,"p",ident,binding=admitted["binding"])
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,_ in self.f.calls))
        with self.assertRaises(ProjectPollLockConflict):
            guarded.claim(self.w,"p",ident,binding=admitted["binding"])
        self.assertTrue(any("pg_try_advisory_xact_lock" in sql and args==(_project_poll_lock_key(self.w,"p"),)
            for sql,args in self.f.calls))
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        self.f.poll_lock_result=(True,)
        self.assertEqual(guarded.claim(self.w,"p",ident,binding=admitted["binding"])["task_id"],ident)

    def test_task_claims_share_supervision_guard_and_stop_before_writes(self):
        self.finish(self.start())
        ident=self.task("supervisor-contention")
        admitted=self.admit(ident)
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        key=_supervision_lock_key(self.w,"p")
        self.assertNotEqual(key,_project_poll_lock_key(self.w,"p"))
        self.assertEqual(len({key,_supervision_lock_key(self.w,"q"),
            _supervision_lock_key(self.w2,"p"),_supervision_lock_key(Principal("other",self.w.user_id),"p")}),4)
        self.f.poll_lock_results[key]=(False,)
        self.f.calls.clear()
        with self.assertRaises(ProjectSupervisorContention):
            guarded.claim_next(self.w,"p",["missing"])
        self.assertFalse(any("execution_admissions WHERE" in sql or "INSERT INTO" in sql
            for sql,_ in self.f.calls))
        self.assertEqual([args for sql,args in self.f.calls if "pg_try_advisory_xact_lock" in sql],
            [(_project_poll_lock_key(self.w,"p"),),(key,)])
        self.f.calls.clear()
        self.assertEqual(guarded.handoff(self.w,"p",ident)["binding"],admitted["binding"])
        with self.assertRaises(Conflict):
            guarded.claim(self.w,"p",ident,binding="stale")
        with self.assertRaises(NotFound):
            guarded.claim(self.w2,"p",ident,binding=admitted["binding"])
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,_ in self.f.calls))
        with self.assertRaises(ProjectSupervisorContention):
            guarded.claim(self.w,"p",ident,binding=admitted["binding"])
        for malformed in (None,(),(1,),(True,True)):
            self.f.poll_lock_results[key]=malformed
            with self.assertRaises(ProjectSupervisorGuardLost):
                guarded.claim_next(self.w,"p",[ident])
            with self.assertRaises(ProjectSupervisorGuardLost):
                guarded.claim(self.w,"p",ident,binding=admitted["binding"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        self.f.poll_lock_results[key]=(False,)
        self.assertEqual(guarded.claim_next(self.w2,"p",[ident])["state"],"idle")
        self.f.poll_lock_results.clear()
        self.assertEqual(guarded.claim_next(self.w,"p",[ident])["claim"]["task_id"],ident)

    def test_batch_bounds_authorization_and_contention(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        for rounds,interval in ((True,100),(0,100),(4,100),(1,99),(1,1001),(1,100.0)):
            with self.assertRaises(ValueError):
                guarded.claim_batch(self.w,"p",["missing"],max_rounds=rounds,interval_ms=interval)
        with self.assertRaises(ValueError):
            self.service.claim_batch(self.w,"p",["missing"],max_rounds=1,interval_ms=100)
        with patch.object(guarded,"_claim_next") as step:
            with self.assertRaises(AccessDenied):
                guarded.claim_batch(self.r,"p",["missing"],max_rounds=1,interval_ms=100)
            self.f.poll_lock_results[_supervision_lock_key(self.w,"p")]=(False,)
            with self.assertRaises(ProjectSupervisorContention):
                guarded.claim_batch(self.w,"p",["missing"],max_rounds=1,interval_ms=100)
            step.assert_not_called()

    def test_batch_idle_only_rounds_and_stop(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        idle=dict(state="idle",claim=None,dispatch_enabled=False)
        claim=dict(state="claim_acquired",claim={"task_id":"one"},dispatch_enabled=False)
        stop=Event()
        with patch.object(stop,"wait",return_value=False) as pause, \
                patch.object(guarded,"_claim_next",return_value=idle) as step:
            result=guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100,stop=stop)
            self.assertEqual(result,dict(state="poll_limit",claim=None,dispatch_enabled=False,rounds=3))
            self.assertEqual(step.call_count,3)
            self.assertEqual(pause.call_count,2)
        with patch.object(stop,"wait",return_value=False) as pause, \
                patch.object(guarded,"_claim_next",side_effect=[idle,claim]) as step:
            self.assertEqual(guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100,stop=stop),
                dict(claim,rounds=2))
            self.assertEqual(step.call_count,2)
            self.assertEqual(pause.call_count,1)
        with patch.object(stop,"wait",side_effect=lambda _:stop.set()), \
                patch.object(guarded,"_claim_next",return_value=idle) as step:
            with self.assertRaises(Conflict):
                guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100,stop=stop)
            step.assert_called_once()
        with patch.object(guarded,"_claim_next") as step:
            with self.assertRaises(Conflict):
                guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100,stop=stop)
            step.assert_not_called()

    def test_batch_deadline_stops_before_new_round(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        stop=Event()
        clock=Mock(return_value=0)
        with patch("platform_core.postgres_execution_admission.monotonic",clock), \
                patch.object(stop,"wait",side_effect=lambda _:setattr(clock,"return_value",13)), \
                patch.object(guarded,"_claim_next",return_value=dict(state="idle",claim=None,dispatch_enabled=False)) as step:
            with self.assertRaises(Conflict):
                guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100,stop=stop)
            step.assert_called_once()

    def test_batch_never_retries_guard_loss_or_write_failure(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        def lost(*args,**kwargs):
            self.f.fail=("SELECT 1","08006")
            return dict(state="idle",claim=None,dispatch_enabled=False)
        with patch.object(guarded,"_claim_next",side_effect=lost) as step:
            with self.assertRaises(ProjectSupervisorGuardLost):
                guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100)
            step.assert_called_once()
        self.f.fail=None
        with patch.object(guarded,"_claim_next",side_effect=Conflict("uncertain")) as step:
            with self.assertRaises(Conflict):
                guarded.claim_batch(self.w,"p",["one"],max_rounds=3,interval_ms=100)
            step.assert_called_once()

    def test_supervised_run_bounds_and_single_guard(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        for batches,cooldown in ((True,100),(0,100),(4,100),(1,99),(1,1001),(1,100.0)):
            with self.assertRaises(ValueError):
                guarded.claim_supervised(self.w,"p",["missing"],max_rounds=1,interval_ms=100,
                    max_batches=batches,cooldown_ms=cooldown)
        idle=dict(state="idle",claim=None,dispatch_enabled=False)
        stop=Event()
        with patch.object(stop,"wait",return_value=False) as pause, \
                patch.object(guarded,"_claim_next",return_value=idle) as step:
            self.f.calls.clear()
            result=guarded.claim_supervised(self.w,"p",["one"],max_rounds=2,interval_ms=100,
                max_batches=3,cooldown_ms=400,stop=stop)
            self.assertEqual(result,dict(state="batch_limit",batches=3,rounds=6,claim=None,dispatch_enabled=False))
            self.assertEqual(step.call_count,6)
            self.assertEqual([c.args for c in pause.call_args_list],[(0.1,),(0.4,),(0.1,),(0.4,),(0.1,)])
            self.assertEqual([args for sql,args in self.f.calls if "pg_try_advisory_xact_lock" in sql],
                [(_supervision_lock_key(self.w,"p"),)])
            # Each round receives the exact same server-owned guard check.
            self.assertEqual(len({c.kwargs["supervision_check"] for c in step.call_args_list}),1)

    def test_supervised_run_stops_at_claim_after_cooldown(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        idle=dict(state="idle",claim=None,dispatch_enabled=False)
        claim=dict(state="claim_acquired",claim={"task_id":"one"},dispatch_enabled=False)
        stop=Event()
        with patch.object(stop,"wait",return_value=False) as pause, \
                patch.object(guarded,"_claim_next",side_effect=[idle,idle,claim]) as step:
            result=guarded.claim_supervised(self.w,"p",["one"],max_rounds=2,interval_ms=100,
                max_batches=3,cooldown_ms=400,stop=stop)
            self.assertEqual(result,dict(claim,rounds=3,batches=2))
            self.assertEqual(step.call_count,3)
            self.assertEqual([c.args for c in pause.call_args_list],[(0.1,),(0.4,)])

    def test_supervised_run_stop_loss_and_deadline_during_cooldown(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        idle=dict(state="idle",claim=None,dispatch_enabled=False)
        for mode in ("stop","lost","deadline"):
            with self.subTest(mode=mode):
                stop=Event()
                clock=Mock(return_value=0)
                def wait(_):
                    if mode=="stop":
                        stop.set()
                    elif mode=="lost":
                        self.f.fail=("SELECT 1","08006")
                    else:
                        clock.return_value=13
                with patch("platform_core.postgres_execution_admission.monotonic",clock), \
                        patch.object(stop,"wait",side_effect=wait), \
                        patch.object(guarded,"_claim_next",return_value=idle) as step:
                    with self.assertRaises(ProjectSupervisorGuardLost if mode=="lost" else Conflict):
                        guarded.claim_supervised(self.w,"p",["one"],max_rounds=1,interval_ms=100,
                            max_batches=3,cooldown_ms=400,stop=stop)
                    step.assert_called_once()
                self.f.fail=None

    def test_supervised_run_does_not_retry_failed_later_round(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        idle=dict(state="idle",claim=None,dispatch_enabled=False)
        stop=Event()
        with patch.object(stop,"wait",return_value=False), \
                patch.object(guarded,"_claim_next",side_effect=[idle,Conflict("unknown")]) as step:
            with self.assertRaises(Conflict):
                guarded.claim_supervised(self.w,"p",["one"],max_rounds=1,interval_ms=100,
                    max_batches=3,cooldown_ms=100,stop=stop)
            self.assertEqual(step.call_count,2)

    def test_batch_inner_write_keeps_per_claim_lock_and_checks_outer_guard(self):
        self.finish(self.start())
        ident=self.task("batch-write")
        self.admit(ident)
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        self.f.poll_lock_results[_supervision_lock_key(self.w,"p")]=(False,)
        probe=Mock(side_effect=[None,ProjectSupervisorGuardLost()])
        with self.assertRaises(ProjectSupervisorGuardLost):
            guarded._claim_next(self.w,"p",(ident,),supervision_check=probe)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        probe=Mock()
        self.f.calls.clear()
        self.assertEqual(guarded._claim_next(self.w,"p",(ident,),supervision_check=probe)["claim"]["task_id"],ident)
        self.assertEqual(probe.call_count,2)
        self.assertEqual([args for sql,args in self.f.calls if "pg_try_advisory_xact_lock" in sql],
            [(_project_poll_lock_key(self.w,"p"),)]*2)

    def test_legacy_direct_claim_does_not_take_project_lock(self):
        self.finish(self.start())
        ident=self.task("legacy-claim")
        admitted=self.admit(ident)
        self.f.poll_lock_result=(False,)
        self.f.calls.clear()
        self.assertEqual(self.service.claim(self.w,"p",ident,binding=admitted["binding"])["task_id"],ident)
        self.assertFalse(any("pg_try_advisory_xact_lock" in sql for sql,_ in self.f.calls))

    def test_claim_next_completed_skip_and_atomic_failure(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        self.finish(self.start())
        self.assertEqual(guarded.claim_next(self.w,"p",[self.ident]),
                         dict(state="idle",claim=None,dispatch_enabled=False))
        other=self.task("next")
        self.admit(other)
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            guarded.claim_next(self.w,"p",[self.ident,other])
        self.f.fail=None
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)
        self.assertEqual(guarded.claim_next(self.w,"p",[self.ident,other])["claim"]["task_id"],other)

    def test_claim_next_stale_candidate_fails_closed(self):
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        self.finish(self.start())
        other=self.task("stale")
        self.admit(other)
        self.intents.cancel(self.a,"p",other,expected_revision=2)
        with self.assertRaisesRegex(Conflict,"current intent approval"):
            guarded.claim_next(self.w,"p",[other])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_bound_action_and_single_terminal_result(self):
        with self.assertRaises(NotFound):
            self.start(self.w2)
        with self.assertRaises(AccessDenied):
            self.start(cap="plan")
        attempt=self.start()
        self.assertFalse(attempt["dispatch_enabled"])
        with self.assertRaises(Conflict):
            self.start()
        with self.assertRaises(ValueError):
            self.finish(attempt,tokens=257)
        result=self.finish(attempt)
        self.assertEqual(result["status"],"completed")
        self.assertEqual(self.attempts.get(self.a,"p",self.ident)["outcome"]["result"],"answer")
        with self.assertRaises(Conflict):
            self.finish(attempt)

    def test_expired_started_claim_quarantines_and_blocks_late_completion(self):
        attempt=self.start()
        with self.assertRaises(Conflict):
            self.recover()
        self.clock+=timedelta(seconds=90)
        with self.assertRaises(Conflict):
            self.finish(attempt)
        self.assertEqual(self.recover()["status"],"unknown")
        self.assertIsNone(self.attempts.get(self.r,"p",self.ident)["outcome"]["result"])
        with self.assertRaises(Conflict):
            self.recover()
        with self.assertRaises(Conflict):
            self.finish(attempt)
        self.assertEqual(self.f.db.execute("SELECT SUM(tokens) FROM uai_persistence.execution_admissions").fetchone()[0],256)

    def test_expired_unstarted_cancelled_claim_is_terminal(self):
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        self.clock+=timedelta(seconds=90)
        result=self.recover()
        self.assertIsNone(result["attempt_id"])
        self.assertEqual(result["status"],"unknown")

    def test_revocation_before_finish_and_recovery(self):
        attempt=self.start()
        self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.finish(attempt)
        self.clock+=timedelta(seconds=90)
        self.assertEqual(self.recover()["status"],"unknown")

    def test_current_dlp_and_result_integrity(self):
        attempt=self.start()
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        with self.assertRaises(ContentRejected):
            self.finish(attempt,result="4111 1111 1111 1111")
        self.finish(attempt)
        self.f.db.execute("UPDATE uai_persistence.execution_outcomes SET result='tampered'")
        with self.assertRaises(IntegrityError):
            self.attempts.get(self.r,"p",self.ident)

    def test_audit_rollback_and_attempt_tamper(self):
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.start()
        self.f.fail=None
        attempt=self.start()
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.finish(attempt)
        self.f.fail=None
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0],0)
        self.f.db.execute("UPDATE uai_persistence.execution_attempts SET action_binding='bad'")
        with self.assertRaises(IntegrityError):
            self.finish(attempt)

    def test_inventory_is_human_read_only_and_fails_on_corrupt_outcome(self):
        with self.assertRaises(AccessDenied):
            self.attempts.inventory(self.w,"p")
        self.assertEqual(self.attempts.inventory(self.r,"p")["items"][0]["execution_status"],"claimed")
        self.assertTrue(self.f.flags[-1])
        before=self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0]
        self.attempts.inventory(self.r,"p")
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0],before)
        self.finish(self.start())
        self.f.db.execute("UPDATE uai_persistence.execution_outcomes SET result='corrupt'")
        with self.assertRaises(IntegrityError):
            self.attempts.inventory(self.r,"p")

    def test_handoff_revalidates_admission_and_project_claim_fence(self):
        second=self.task("handoff-fenced")
        self.admit(second)
        guarded=PostgresExecutionAdmission(self.database,require_project_claim_fence=True)
        with self.assertRaises(Conflict):
            guarded.handoff(self.w,"p",second)
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','task',?,3)",(second,))
        with self.assertRaises(AccessDenied):
            self.service.handoff(self.w,"p",second)
        self.f.db.execute("DELETE FROM uai_persistence.document_labels")
        self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.service.handoff(self.w,"p",second)
