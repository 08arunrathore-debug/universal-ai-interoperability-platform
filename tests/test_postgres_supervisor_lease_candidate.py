"""SQL-shaped candidate tests; real PostgreSQL acceptance uses independent connections."""
from datetime import timedelta
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, IntegrityError, Principal
from platform_core.postgres_execution_admission import ProjectSupervisorContention, _supervision_lock_key
from platform_core.postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS
from platform_core.postgres_supervisor_lease_candidate import (
    CANDIDATE, PostgresSupervisorLeaseCandidate, SupervisorLeaseFence,
)
from test_postgres_execution_attempts import AttemptFixture


class SupervisorLeaseTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.f.db.execute("""CREATE TABLE uai_persistence.supervisor_lease_events(
            tenant_id,project_id,worker,generation,token,state,actor,recorded_at,expires_at,claim_id,
            PRIMARY KEY(tenant_id,project_id,worker,generation))""")
        self.leases=PostgresSupervisorLeaseCandidate(self.database,isolated_candidate=True)
        p=patch("platform_core.postgres_supervisor_lease_candidate._clock",side_effect=lambda conn:self.clock)
        p.start()
        self.addCleanup(p.stop)

    def clear(self):
        self.finish(self.start())

    def rows(self):
        return self.f.db.execute("SELECT worker,generation,state FROM uai_persistence.supervisor_lease_events ORDER BY worker,generation").fetchall()

    def test_isolated_opt_in_and_no_pending_claim(self):
        self.assertEqual(CANDIDATE.version,20)
        self.assertNotIn(CANDIDATE,MIGRATIONS)
        self.assertNotIn(CANDIDATE,SUPPORTED_MIGRATIONS)
        with self.assertRaises(ValueError):
            PostgresSupervisorLeaseCandidate(self.database)
        with self.assertRaises(Conflict):
            self.leases.acquire(self.w,"p")
        self.assertEqual(self.rows(),[])

    def test_acquire_renew_fence_release_and_reacquire(self):
        self.clear()
        first=self.leases.acquire(self.w,"p")
        self.assertNotIn(first.token,repr(first))
        with self.assertRaises(Conflict):
            self.leases.acquire(self.w,"p")
        self.clock+=timedelta(seconds=10)
        second=self.leases.renew(self.w,"p",first)
        self.assertNotEqual(first.token,second.token)
        self.assertEqual(second.generation,2)
        with self.assertRaises(Conflict):
            self.leases.release(self.w,"p",first)
        with self.assertRaises(Conflict):
            self.leases.renew(self.w,"p",first)
        self.assertEqual(self.leases.release(self.w,"p",second)["generation"],3)
        third=self.leases.acquire(self.w,"p")
        self.assertEqual(third.generation,4)
        self.assertEqual(self.rows(),[("worker",1,"acquired"),("worker",2,"renewed"),
            ("worker",3,"released"),("worker",4,"acquired")])

    def test_expiry_never_automatically_replaces_and_requires_exact_review(self):
        self.clear()
        fence=self.leases.acquire(self.w,"p")
        self.clock+=timedelta(seconds=29)
        with self.assertRaises(Conflict):
            self.leases.recover_expired(self.r,"p",self.w.user_id,expected_generation=1,consent=True)
        self.clock+=timedelta(seconds=1)
        report=self.leases.inspect(self.r,"p",self.w.user_id)
        self.assertEqual(report["state"],"expired")
        self.assertNotIn(fence.token,str(report))
        for operation in (self.leases.renew,self.leases.release):
            with self.assertRaises(Conflict):
                operation(self.w,"p",fence)
        with self.assertRaises(Conflict):
            self.leases.acquire(self.w,"p")
        with self.assertRaises(ValueError):
            self.leases.recover_expired(self.r,"p",self.w.user_id,expected_generation=1)
        with self.assertRaises(Conflict):
            self.leases.recover_expired(self.r,"p",self.w.user_id,expected_generation=2,consent=True)
        recovered=self.leases.recover_expired(self.r,"p",self.w.user_id,expected_generation=1,consent=True)
        self.assertEqual(recovered,dict(state="recovered",generation=2,dispatch_enabled=False))
        new=self.leases.acquire(self.w,"p")
        self.assertEqual(new.generation,3)
        with self.assertRaises(Conflict):
            self.leases.renew(self.w,"p",fence)

    def test_pending_claim_blocks_recovery_and_release(self):
        self.clear()
        fence=self.leases.acquire(self.w,"p")
        ident=self.task("new-claim")
        admitted=self.admit(ident)
        self.service.claim(self.w,"p",ident,binding=admitted["binding"])
        with self.assertRaises(Conflict):
            self.leases.release(self.w,"p",fence)
        self.clock+=timedelta(seconds=30)
        self.assertTrue(self.leases.inspect(self.r,"p",self.w.user_id)["project_claim_pending"])
        with self.assertRaises(Conflict):
            self.leases.recover_expired(self.r,"p",self.w.user_id,expected_generation=1,consent=True)
        self.assertEqual(self.rows(),[("worker",1,"acquired")])

    def test_authorization_scope_lock_and_bad_clock(self):
        self.clear()
        with self.assertRaises(AccessDenied):
            self.leases.acquire(self.r,"p")
        with self.assertRaises(AccessDenied):
            self.leases.inspect(self.w,"p",self.w.user_id)
        with self.assertRaises(AccessDenied):
            self.leases.inspect(Principal("other","reviewer"),"p",self.w.user_id)
        self.f.poll_lock_results[_supervision_lock_key(self.w,"p")]=(False,)
        with self.assertRaises(ProjectSupervisorContention):
            self.leases.acquire(self.w,"p")
        other=self.leases.acquire(self.w2,"p")
        self.f.poll_lock_results.clear()
        first=self.leases.acquire(self.w,"p")
        with self.assertRaises(Conflict):
            self.leases.release(self.w,"p",other)
        self.clock-=timedelta(seconds=1)
        with self.assertRaises(IntegrityError):
            self.leases.renew(self.w,"p",first)
        self.assertEqual(len(self.rows()),2)
        for generation,token in ((True,"a"*32),(1,"bad"),(0,"a"*32)):
            with self.assertRaises(ValueError):
                SupervisorLeaseFence(generation,token)

    def test_revocation_and_failed_insert_do_not_advance(self):
        self.clear()
        fence=self.leases.acquire(self.w,"p")
        self.f.fail=("INSERT INTO uai_persistence.supervisor_lease_events","08006")
        from platform_core.postgres_persistence import PersistenceError
        with self.assertRaises(PersistenceError):
            self.leases.renew(self.w,"p",fence)
        self.f.fail=None
        self.assertEqual(self.rows(),[("worker",1,"acquired")])
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','worker')")
        with self.assertRaises(AccessDenied):
            self.leases.renew(self.w,"p",fence)

    def test_claim_rotates_atomically_and_stale_fence_cannot_write(self):
        from platform_core.postgres_execution_admission import PostgresExecutionAdmission
        from platform_core.postgres_persistence import PersistenceError
        self.clear()
        fence=self.leases.acquire(self.w,"p")
        def service(f):
            return PostgresExecutionAdmission(self.database,require_project_claim_fence=True,
                                               isolated_lease_fence=f)
        target=self.task("bound-claim")
        admission=self.admit(target)
        first=service(fence)
        self.f.fail=("INSERT INTO uai_persistence.execution_claims","XX000")
        with self.assertRaises(PersistenceError):
            first.claim(self.w,"p",target,binding=admission["binding"])
        self.f.fail=None
        self.assertEqual(self.rows(),[("worker",1,"acquired")])
        rotated=self.leases.renew(self.w,"p",fence)
        with self.assertRaises(Conflict):
            first.claim(self.w,"p",target,binding=admission["binding"])
        result=service(rotated).claim(self.w,"p",target,binding=admission["binding"])
        successor=result["private_lease_fence"]
        self.assertEqual(successor.generation,3)
        self.assertNotIn(successor.token,repr(result))
        self.assertFalse(result["dispatch_enabled"])
        self.assertEqual(self.f.db.execute("SELECT claim_id FROM uai_persistence.supervisor_lease_events WHERE generation=3").fetchone(),(result["claim_id"],))
        self.assertEqual(self.rows(),[("worker",1,"acquired"),("worker",2,"renewed"),
                                      ("worker",3,"renewed")])

    def test_cohort_and_bounded_run_expired_fence_fails_closed(self):
        from platform_core.postgres_execution_admission import PostgresExecutionAdmission
        self.clear()
        fence=self.leases.acquire(self.w,"p")
        with self.assertRaises(ValueError):
            PostgresExecutionAdmission(self.database,isolated_lease_fence=fence)
        service=PostgresExecutionAdmission(self.database,require_project_claim_fence=True,
                                           isolated_lease_fence=fence)
        self.assertEqual(service.claim_next(self.w,"p",["missing"])["state"],"idle")
        self.assertEqual(self.rows(),[("worker",1,"acquired")])
        self.clock+=timedelta(seconds=30)
        for call in (lambda:service.claim_next(self.w,"p",["missing"]),
                     lambda:service.claim_supervised(self.w,"p",["missing"],max_rounds=1,
                       interval_ms=100,max_batches=1,cooldown_ms=100)):
            with self.assertRaises(Conflict):
                call()
        self.assertEqual(self.rows(),[("worker",1,"acquired")])

    def test_workflow_claim_uses_same_native_fence(self):
        from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
        from platform_core.postgres_workflow_scheduler import PostgresWorkflowScheduler
        from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
        clock=patch("platform_core.postgres_workflow_planner._clock",side_effect=lambda conn:self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.clear()
        ident=self.task("lease-workflow")
        ctx=PostgresDatabase(PostgresTarget("db","context"),lambda:None)
        ctx.transaction=self.f.transaction
        pin=PostgresWorkflowRegistry(ctx,self.database).create(self.a,"p",{ident:[]})
        scheduler=PostgresWorkflowScheduler(self.database)
        preview=scheduler.preview(self.r,"p",pin["workflow_id"],self.w.user_id,
                                  expected_digest=pin["content_hash"])
        admitted=scheduler.approve(self.r,"p",pin["workflow_id"],self.w.user_id,
                    expected_digest=pin["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
        fence=self.leases.acquire(self.w,"p")
        guarded=PostgresWorkflowScheduler(self.database,require_project_claim_fence=True,
                                           isolated_lease_fence=fence)
        current=self.leases.renew(self.w,"p",fence)
        with self.assertRaises(Conflict):
            guarded.claim(self.w,"p",pin["workflow_id"],ident,expected_digest=pin["content_hash"],
                          binding=admitted["binding"])
        guarded=PostgresWorkflowScheduler(self.database,require_project_claim_fence=True,
                                           isolated_lease_fence=current)
        result=guarded.claim(self.w,"p",pin["workflow_id"],ident,expected_digest=pin["content_hash"],
                             binding=admitted["binding"])
        self.assertEqual(result["private_lease_fence"].generation,3)
        self.assertFalse(result["dispatch_enabled"])
        self.assertEqual(self.f.db.execute("SELECT claim_id FROM uai_persistence.supervisor_lease_events WHERE generation=3").fetchone(),(result["claim_id"],))

    def test_idle_renewal_requires_live_exact_fence_and_clear_project(self):
        self.clear()
        first=self.leases.acquire(self.w,"p")
        self.clock+=timedelta(seconds=10)
        second=self.leases.renew_idle(self.w,"p",first)
        self.assertEqual(second.generation,2)
        self.assertNotEqual(second.token,first.token)
        self.assertEqual(self.leases.inspect(self.r,"p",self.w.user_id)["expires_at"],self.clock.timestamp()+30)
        with self.assertRaises(Conflict):
            self.leases.renew_idle(self.w,"p",first)
        ident=self.task("idle-renewal-barrier")
        admitted=self.admit(ident)
        self.service.claim(self.w,"p",ident,binding=admitted["binding"])
        with self.assertRaises(Conflict):
            self.leases.renew_idle(self.w,"p",second)
        self.clock+=timedelta(seconds=30)
        with self.assertRaises(Conflict):
            self.leases.renew_idle(self.w,"p",second)
        self.assertEqual(self.rows(),[("worker",1,"acquired"),("worker",2,"renewed")])

    def test_idle_renewal_expiry_and_failed_write_no_takeover(self):
        from platform_core.postgres_persistence import PersistenceError
        self.clear()
        fence=self.leases.acquire(self.w,"p")
        self.f.fail=("INSERT INTO uai_persistence.supervisor_lease_events","08006")
        with self.assertRaises(PersistenceError):
            self.leases.renew_idle(self.w,"p",fence)
        self.f.fail=None
        self.clock+=timedelta(seconds=30)
        with self.assertRaises(Conflict):
            self.leases.renew_idle(self.w,"p",fence)
        self.assertEqual(self.rows(),[("worker",1,"acquired")])
