"""Required live PostgreSQL acceptance for the opt-in project claim fence.

Only called from the existing disposable native runtime-role integration gate.
The synchronization point observes the real predicate read; it does not replace
the scheduler's database query, validation, claim, or transaction handling.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event, local
import time
from unittest.mock import patch

from platform_core.context_store import Conflict, Principal
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import (
    ExecutionBudgetAdmin, PostgresExecutionAdmission, ProjectClaimFenceConflict,
    ProjectPollLockConflict, _acquire_project_poll_lock, _acquire_project_supervision_lock, project_claim_pending)
from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
from platform_core.postgres_worker_recovery import PostgresWorkerRecovery
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from platform_core.postgres_workflow_scheduler import (PinnedClaimFenceConflict, PostgresWorkflowScheduler, ProjectSupervisorContention)
from platform_core.postgres_workflow_supervisor import PostgresWorkflowSupervisor
from platform_core.postgres_workflow_worker import WorkflowWorkerPin


def verify_project_claim_race(test,database,roles,*,schema_version=18,recovery_activation=None):
    """Race workflow and direct acquisitions in disposable CI databases."""
    test.assertIn(schema_version,(18,19))
    expected_db="uai_ci_test" if schema_version==18 else (
        "uai_ci_v19_fenced" if recovery_activation is not None else "uai_ci_v19_reference")
    if recovery_activation is not None:
        test.assertEqual(schema_version,19)
        test.assertRegex(recovery_activation,r"^[a-f0-9]{64}$")
    test.assertEqual((database.target.database,database.target.role),(expected_db,"uai_ci_owner"))
    project="native-workflow-fence-race"
    tenant="workflow-fence-ci"
    writer,reviewer,worker=(Principal(tenant,actor) for actor in ("requester","reviewer","worker"))
    key=(tenant,project)
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",key)
        for actor in (writer,reviewer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                         (*key,actor.user_id))
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,2,%s)",
                         (tenant,actor.user_id,"service" if actor==worker else "human"))
    if recovery_activation is not None:
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_recovery_fence.historical_projects
                WHERE tenant_id=%s AND project_id=%s""",key).fetchone(),(0,))
    admin=DeploymentAdmin(database,schema_version=19 if schema_version==19 else None,
        recovery_activation=recovery_activation)
    admin.provision_model(*key,"model",LocalModelTarget("fixture:tag","a"*64,64))
    admin.provision_agent(*key,"agent","model",["text.generate"])
    ExecutionBudgetAdmin(database,schema_version=19 if schema_version==19 else None,
        recovery_activation=recovery_activation).provision(*key,128)
    intents=PostgresTaskIntentStore(roles["intent"])
    registry=PostgresWorkflowRegistry(roles["context"],roles["attempt"])

    def scheduler():
        return PostgresWorkflowScheduler(roles["execution"],outbox_database=roles["outbox"],
            require_project_claim_fence=True)

    pins={}
    for name in ("first","second"):
        task=intents.submit(writer,project,"agent","Synthetic race task","race-"+name,
            ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
        ident=task["task_id"]
        intents.decide(reviewer,project,ident,True,expected_revision=1,binding=task["binding"])
        pin=registry.create(writer,project,{ident:[]},request_key="race-graph-"+name)
        pins[ident]=pin
        preview=scheduler().preview(reviewer,project,pin["workflow_id"],worker.user_id,
            expected_digest=pin["content_hash"])
        test.assertEqual(preview["task_id"],ident)
        admitted=scheduler().approve(reviewer,project,pin["workflow_id"],worker.user_id,
            expected_digest=pin["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
        test.assertFalse(admitted["dispatch_enabled"])
    test.assertEqual(len({pin["workflow_id"] for pin in pins.values()}),2)

    def snapshot(scope=key):
        # The owner only reads fixture evidence. All claims, approvals and
        # recovery writes use their normal restricted runtime roles.
        with database.transaction(read_only=True) as conn:
            def rows(table,columns,order):
                return conn.execute("SELECT "+columns+" FROM uai_persistence."+table+
                    " WHERE tenant_id=%s AND project_id=%s ORDER BY "+order,scope).fetchall()
            return {
                "admissions":rows("execution_admissions","task_id,worker,binding,tokens","task_id"),
                "claims":rows("execution_claims","task_id,worker,claim_id","task_id"),
                "events":rows("execution_outbox","task_id,kind","task_id,kind"),
                "audit":rows("audit_events","operation,resource_id,actor_id","operation,resource_id,actor_id"),
                "attempts":rows("execution_attempts","task_id","task_id"),
                "outcomes":rows("execution_outcomes","task_id,status","task_id"),
                "consents":rows("local_dispatch_consents","task_id","task_id"),
                "leases":rows("outbox_leases","event_id","event_id"),
                "receipts":rows("outbox_receipts","event_id","event_id"),
            }

    before=snapshot()
    test.assertEqual(len(before["admissions"]),2)
    test.assertEqual(sum(row[3] for row in before["admissions"]),32)
    for name in ("claims","attempts","outcomes","consents","leases","receipts"):
        test.assertEqual(before[name],[])
    # Two actual claim-next transactions on independent restricted-role
    # connections contend even with disjoint cohorts. Hold the first just
    # after the real PostgreSQL lock, without replacing any database query.
    acquired,released=Event(),Event()
    def hold_first(conn,principal,scope):
        _acquire_project_poll_lock(conn,principal,scope)
        acquired.set()
        if not released.wait(20):
            raise RuntimeError("poll lock test release timeout")
    def poll(ident):
        return PostgresExecutionAdmission(roles["execution"],
            require_project_claim_fence=True).claim_next(worker,project,[ident])
    with patch("platform_core.postgres_execution_admission._acquire_project_poll_lock",side_effect=hold_first):
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(poll,"missing-one")
            try:
                test.assertTrue(acquired.wait(10))
                second=pool.submit(poll,"missing-two")
                with test.assertRaises(ProjectPollLockConflict):
                    second.result(timeout=10)
            finally:
                released.set()
            test.assertEqual(first.result(timeout=20),
                {"state":"idle","claim":None,"dispatch_enabled":False})
    test.assertEqual(poll("missing-two"),{"state":"idle","claim":None,"dispatch_enabled":False})
    test.assertEqual(snapshot(),before)
    # A held lock from a different restricted-role session blocks both
    # valid known-ID and workflow claim writes while read-only handoff works.
    ident=next(iter(pins))
    pin=pins[ident]
    binding=next(row[2] for row in before["admissions"] if row[0]==ident)
    guarded=PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True)
    with roles["execution"].transaction(read_only=False) as conn:
        _acquire_project_poll_lock(conn,worker,project)
        test.assertEqual(guarded.handoff(worker,project,ident)["binding"],binding)
        with test.assertRaises(ProjectPollLockConflict):
            guarded.claim(worker,project,ident,binding=binding)
        with test.assertRaises(ProjectPollLockConflict):
            scheduler().claim(worker,project,pin["workflow_id"],ident,
                expected_digest=pin["content_hash"],binding=binding)
        with test.assertRaises(ProjectPollLockConflict):
            scheduler().claim_next(worker,project,pin["workflow_id"],
                expected_digest=pin["content_hash"])
    test.assertEqual(snapshot(),before)
    # Subsequent native races demonstrate release and retain the real two
    # serializable predicate observations. The loser may encounter either
    # the nonblocking lock or SSI if the winner already released its lock.
    allowed_race_conflicts=("context transaction conflicted; re-read before retrying",
        str(ProjectPollLockConflict()))
    # Supervisor-wide guard is a different key from claim contention and
    # uses a dedicated real read-only transaction: disjoint pins still contend.
    first_pin,second_pin=tuple(pins.values())
    scope=((first_pin["workflow_id"],first_pin["content_hash"]),)
    contender=PostgresWorkflowSupervisor(scheduler(),[
        WorkflowWorkerPin(worker,project,second_pin["workflow_id"],second_pin["content_hash"])],
        max_rounds=1,require_cross_host_supervision=True)
    with scheduler().supervision_guard(worker,project,scope) as check:
        check()
        with test.assertRaises(ProjectSupervisorContention):
            contender.run()
        test.assertEqual(contender.status()["steps_started"],0)
        test.assertEqual(contender.status()["failure_blocker"],"project_supervisor_contended")
        with test.assertRaises(ProjectSupervisorContention):
            guarded.claim_batch(worker,project,["missing-one"],max_rounds=2,interval_ms=100)
        with test.assertRaises(ProjectSupervisorContention):
            poll("missing-one")
        with test.assertRaises(ProjectSupervisorContention):
            poll(ident)
        with test.assertRaises(ProjectSupervisorContention):
            guarded.claim(worker,project,ident,binding=binding)
        test.assertEqual(guarded.handoff(worker,project,ident)["binding"],binding)
        check()
    test.assertEqual(poll("missing-one")["state"],"idle")
    with scheduler().supervision_guard(worker,project,((second_pin["workflow_id"],second_pin["content_hash"]),)) as check:
        check()
    # A batch keeps the shared key between fresh write transactions.
    waiting,released=Event(),Event()
    class ControlledStop(Event):
        def wait(self,timeout=None):
            waiting.set()
            if not released.wait(10):
                raise RuntimeError("batch wait test release timeout")
            return self.is_set()
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(guarded.claim_batch,worker,project,["missing-one"],
            max_rounds=2,interval_ms=100,stop=ControlledStop())
        try:
            test.assertTrue(waiting.wait(10))
            with test.assertRaises(ProjectSupervisorContention):
                poll("missing-two")
            with test.assertRaises(ProjectSupervisorContention):
                guarded.claim(worker,project,ident,binding=binding)
            with test.assertRaises(ProjectSupervisorContention):
                with scheduler().supervision_guard(worker,project,scope):
                    test.fail("batch holds the shared key during idle wait")
        finally:
            released.set()
        test.assertEqual(pending.result(timeout=10),
            dict(state="poll_limit",claim=None,dispatch_enabled=False,rounds=2))
    test.assertEqual(snapshot(),before)
    test.assertEqual(poll("missing-two")["state"],"idle")
    # Independently connected writers must also contend during *inter-batch*
    # cooldown, not merely while a claim transaction or one batch is active.
    waiting,released=Event(),Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(guarded.claim_supervised,worker,project,["missing-one"],
            max_rounds=1,interval_ms=100,max_batches=2,cooldown_ms=400,stop=ControlledStop())
        try:
            test.assertTrue(waiting.wait(10))
            with test.assertRaises(ProjectSupervisorContention):
                poll("missing-two")
            with test.assertRaises(ProjectSupervisorContention):
                guarded.claim(worker,project,ident,binding=binding)
            with test.assertRaises(ProjectSupervisorContention):
                guarded.claim_batch(worker,project,["missing-three"],max_rounds=1,interval_ms=100)
            with test.assertRaises(ProjectSupervisorContention):
                guarded.claim_supervised(worker,project,["missing-three"],max_rounds=1,interval_ms=100,
                    max_batches=2,cooldown_ms=100)
            with test.assertRaises(ProjectSupervisorContention):
                with scheduler().supervision_guard(worker,project,scope):
                    test.fail("multi-batch run holds the common key during cooldown")
        finally:
            released.set()
        test.assertEqual(pending.result(timeout=10),
            dict(state="batch_limit",claim=None,dispatch_enabled=False,rounds=2,batches=2))
    test.assertEqual(snapshot(),before)
    test.assertEqual(poll("missing-two")["state"],"idle")
    # Conversely a real task claim-next transaction holding the shared
    # key prevents even an independently pinned workflow run from starting.
    acquired,released=Event(),Event()
    def hold_task_guard(conn,principal,scope):
        _acquire_project_supervision_lock(conn,principal,scope)
        acquired.set()
        if not released.wait(20):
            raise RuntimeError("task supervision contention test release timeout")
    with patch("platform_core.postgres_execution_admission._acquire_project_supervision_lock",
               side_effect=hold_task_guard):
        with ThreadPoolExecutor(max_workers=1) as pool:
            first=pool.submit(poll,"missing-three")
            try:
                test.assertTrue(acquired.wait(10))
                with test.assertRaises(ProjectSupervisorContention):
                    with scheduler().supervision_guard(worker,project,scope):
                        test.fail("task transaction already holds the shared key")
            finally:
                released.set()
            test.assertEqual(first.result(timeout=20)["state"],"idle")
    class AbortGuard(Conflict):
        pass
    with test.assertRaises(AbortGuard):
        with scheduler().supervision_guard(worker,project,scope) as check:
            check()
            raise AbortGuard("fixture rollback")
    with scheduler().supervision_guard(worker,project,scope) as check:
        check()
    test.assertEqual(snapshot(),before)
    gate=Barrier(2,timeout=20)

    def observe_empty_predicate(conn,pending,observations):
        # Observe the real write transaction after the actual predicate read.
        # Both transactions must reach the barrier before either can insert.
        identity=conn.execute("""SELECT pg_catalog.pg_backend_pid(),current_user,
            pg_catalog.current_setting('transaction_isolation'),
            pg_catalog.current_setting('transaction_read_only'),
            (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid())""").fetchone()
        observations.append((pending,identity))
        test.assertIs(pending,False)
        gate.wait()
        return pending

    def assert_distinct_serializable_observations(*observations):
        pids=[]
        for records in observations:
            test.assertEqual(len(records),1)
            pending,identity=records[0]
            test.assertIs(pending,False)
            test.assertEqual(identity[1:4],(roles["execution"].target.role,"serializable","off"))
            if schema_version==19:
                test.assertIs(identity[4],True)
            pids.append(identity[0])
        test.assertEqual(len(set(pids)),len(observations))

    class RacingScheduler(PostgresWorkflowScheduler):
        def __init__(self):
            super().__init__(roles["execution"],outbox_database=roles["outbox"],
                             require_project_claim_fence=True)
            self.observations=[]

        def _project_claim_pending(self,conn,actor,scope):
            pending=super()._project_claim_pending(conn,actor,scope)
            # The guarded poll now also checks before outbox observation.
            # Synchronize only the final real serializable write transaction.
            if conn.execute("SELECT pg_catalog.current_setting('transaction_read_only')").fetchone() == ("on",):
                return pending
            return observe_empty_predicate(conn,pending,self.observations)

    racers=[RacingScheduler(),RacingScheduler()]

    def run_once(racer,pin):
        try:
            # claim_next reads the genuine immutable admission notification
            # and performs exactly one serializable final claim transaction.
            result=racer.claim_next(worker,project,pin["workflow_id"],
                expected_digest=pin["content_hash"],_single_inflight=True)
        except Conflict as exc:
            return "conflict",str(exc)
        return "committed",result

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(run_once,racer,pin)
                 for racer,pin in zip(racers,pins.values(),strict=True)]
        results=[future.result(timeout=60) for future in futures]
    test.assertCountEqual([status for status,_ in results],["committed","conflict"])
    assert_distinct_serializable_observations(*(racer.observations for racer in racers))
    conflict=next(value for status,value in results if status=="conflict")
    test.assertIn(conflict,allowed_race_conflicts)
    result=next(value for status,value in results if status=="committed")
    claim=result["claim"]
    winner=claim["task_id"]
    test.assertIn(winner,pins)
    loser=next(task for task in pins if task!=winner)
    test.assertEqual(result["workflow_id"],pins[winner]["workflow_id"])
    test.assertEqual(result["event"]["task_id"],winner)
    test.assertFalse(result["dispatch_enabled"])
    test.assertFalse(claim["dispatch_enabled"])

    def assert_no_dispatch(state):
        for name in ("attempts","consents","leases","receipts"):
            test.assertEqual(state[name],[])
        test.assertEqual(state["admissions"],before["admissions"])

    after=snapshot()
    test.assertEqual(after["claims"],[(winner,worker.user_id,claim["claim_id"])])
    test.assertCountEqual(after["events"],before["events"]+[(winner,"execution.claimed")])
    test.assertCountEqual(after["audit"],before["audit"]+[
        ("execution.claim",winner,worker.user_id),
        ("workflow.claim",pins[winner]["workflow_id"],worker.user_id)])
    test.assertEqual(after["outcomes"],[])
    assert_no_dispatch(after)
    pin=pins[loser]
    with test.assertRaises(Conflict) as blocked:
        scheduler().worker_step(worker,project,pin["workflow_id"],expected_digest=pin["content_hash"])
    test.assertEqual(str(blocked.exception),"project worker has an unresolved claim; inspect current state")
    test.assertEqual(snapshot(),after)
    # The real restricted-role supervisor reports only a fixed blocker code
    # for the disjoint pin, never the winning task, claim or exception text.
    guarded_supervisor=PostgresWorkflowSupervisor(scheduler(),[
        WorkflowWorkerPin(worker,project,pin["workflow_id"],pin["content_hash"])],max_rounds=1)
    with test.assertRaises(ProjectClaimFenceConflict):
        guarded_supervisor.run()
    status=guarded_supervisor.status()
    test.assertEqual(status["state"],"failed")
    test.assertEqual(status["failure_blocker"],"project_worker_claim_pending")
    test.assertEqual((status["steps_started"],status["steps_finished"],status["errors"]),(1,0,1))
    test.assertFalse(status["dispatch_enabled"])
    for private in (winner,claim["claim_id"],pin["workflow_id"],pin["content_hash"]):
        test.assertNotIn(private,str(status))
    test.assertEqual(snapshot(),after)
    # Guarded claim-next also rejects before any outbox poll, even for an
    # empty candidate set in the already-claimed winning graph.
    for graph in (pins[loser],pins[winner]):
        guarded=scheduler()
        with patch.object(guarded._outbox,"admission_event",wraps=guarded._outbox.admission_event) as event:
            with test.assertRaises(ProjectClaimFenceConflict) as early_block:
                guarded.claim_next(worker,project,graph["workflow_id"],expected_digest=graph["content_hash"])
            test.assertEqual(str(early_block.exception),
                "project worker has an unresolved claim; inspect current state")
            event.assert_not_called()
        test.assertEqual(snapshot(),after)

    # A guarded poll must also inspect every exact cohort member, even if
    # the wider project fence is disabled. The winning pin's unresolved
    # claim prevents the disjoint losing pin from reading its notification.
    cohort=tuple((pins[ident]["workflow_id"],pins[ident]["content_hash"]) for ident in (loser,winner))
    cohort_scheduler=PostgresWorkflowScheduler(roles["execution"],outbox_database=roles["outbox"])
    with patch.object(cohort_scheduler._outbox,"admission_event",
                      wraps=cohort_scheduler._outbox.admission_event) as event:
        with test.assertRaises(PinnedClaimFenceConflict) as cohort_blocked:
            cohort_scheduler.claim_next(worker,project,cohort[0][0],expected_digest=cohort[0][1],
                _single_inflight=True,_cohort=cohort)
        test.assertEqual(str(cohort_blocked.exception),
            "workflow worker has an unresolved claim in pinned scope; inspect current state")
        event.assert_not_called()
    test.assertEqual(snapshot(),after)

    attempts=PostgresExecutionAttempts(roles["attempt"])

    def quarantine(task,claim_id,*,scope=project,review_actor=reviewer,before_recovery=None):
        # Wait for the real one-second deadline, bounded by a monotonic
        # fixture timeout. Expiry itself never permits another claim.
        deadline=time.monotonic()+15
        while True:
            state=attempts.get(review_actor,scope,task)["status"]
            if state=="expired":
                break
            test.assertEqual(state,"claimed")
            test.assertLess(time.monotonic(),deadline,"fixture claim did not expire")
            time.sleep(0.05)
        if scope==project and review_actor==reviewer and task==winner:
            with test.assertRaises(Conflict) as expired_block:
                scheduler().worker_step(worker,project,pins[loser]["workflow_id"],
                    expected_digest=pins[loser]["content_hash"])
            test.assertEqual(str(expired_block.exception),
                "project worker has an unresolved claim; inspect current state")
        if before_recovery is not None:
            before_recovery()
        with test.assertRaises(ValueError):
            attempts.recover_expired(review_actor,scope,task,claim_id=claim_id,consent=False)
        outcome=attempts.recover_expired(review_actor,scope,task,claim_id=claim_id,consent=True)
        test.assertEqual(outcome["status"],"unknown")
        test.assertFalse(outcome["dispatch_enabled"])

    # Verify that the same project's unresolved claim does not fence a
    # different worker. Use the real restricted execution-role transaction.
    other=Principal(tenant,"other-worker")
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                     (*key,other.user_id))
        conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,2,'service')",
                     (tenant,other.user_id))
    with scheduler()._tx(read_only=True) as conn:
        test.assertTrue(PostgresWorkflowScheduler._project_claim_pending(conn,worker,project))
        test.assertFalse(PostgresWorkflowScheduler._project_claim_pending(conn,other,project))
    test.assertEqual(snapshot(),after)

    # Independently review and admit a third graph to the other service
    # principal while the original worker's claim remains unresolved.
    third=intents.submit(writer,project,"agent","Independent worker task","race-third",
        ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
    third_id=third["task_id"]
    intents.decide(reviewer,project,third_id,True,expected_revision=1,binding=third["binding"])
    third_pin=registry.create(writer,project,{third_id:[]},request_key="race-graph-third")
    preview=scheduler().preview(reviewer,project,third_pin["workflow_id"],other.user_id,
        expected_digest=third_pin["content_hash"])
    test.assertEqual(preview["task_id"],third_id)
    admitted=scheduler().approve(reviewer,project,third_pin["workflow_id"],other.user_id,
        expected_digest=third_pin["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
    test.assertFalse(admitted["dispatch_enabled"])
    prior=snapshot()
    test.assertEqual(len(prior["admissions"]),3)
    test.assertEqual(sum(row[3] for row in prior["admissions"]),48)
    test.assertEqual(prior["claims"],after["claims"])
    independent=scheduler().worker_step(other,project,third_pin["workflow_id"],
        expected_digest=third_pin["content_hash"])
    test.assertEqual(independent["state"],"claim_acquired")
    test.assertEqual(independent["claim"]["task_id"],third_id)
    test.assertFalse(independent["dispatch_enabled"])
    concurrent=snapshot()
    test.assertCountEqual(concurrent["claims"],after["claims"]+[
        (third_id,other.user_id,independent["claim"]["claim_id"])])
    test.assertCountEqual(concurrent["events"],prior["events"]+[(third_id,"execution.claimed")])
    test.assertCountEqual(concurrent["audit"],prior["audit"]+[
        ("execution.claim",third_id,other.user_id),
        ("workflow.claim",third_pin["workflow_id"],other.user_id)])
    test.assertEqual(concurrent["outcomes"],[])
    before=prior
    assert_no_dispatch(concurrent)
    with test.assertRaises(Conflict) as still_blocked:
        scheduler().worker_step(worker,project,pin["workflow_id"],expected_digest=pin["content_hash"])
    test.assertEqual(str(still_blocked.exception),"project worker has an unresolved claim; inspect current state")
    test.assertEqual(snapshot(),concurrent)

    def verify_independent_scope(scope_key):
        # Keep the actor IDs identical. Only the project or tenant differs.
        scope_tenant,scope=scope_key
        scope_writer,scope_reviewer,scope_worker=(
            Principal(scope_tenant,actor.user_id) for actor in (writer,reviewer,worker))
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",scope_key)
            for actor in (scope_writer,scope_reviewer,scope_worker):
                conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                             (*scope_key,actor.user_id))
                if scope_tenant!=tenant:
                    conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,2,%s)",
                                 (scope_tenant,actor.user_id,"service" if actor==scope_worker else "human"))
        if recovery_activation is not None:
            with database.transaction(read_only=True) as conn:
                test.assertEqual(conn.execute("""SELECT count(*) FROM uai_recovery_fence.historical_projects
                    WHERE tenant_id=%s AND project_id=%s""",scope_key).fetchone(),(0,))
        admin.provision_model(*scope_key,"model",LocalModelTarget("fixture:tag","a"*64,64))
        admin.provision_agent(*scope_key,"agent","model",["text.generate"])
        ExecutionBudgetAdmin(database,schema_version=19 if schema_version==19 else None,
            recovery_activation=recovery_activation).provision(*scope_key,16)
        cross=intents.submit(scope_writer,scope,"agent","Independent scope task","race-cross-scope",
            ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
        cross_id=cross["task_id"]
        intents.decide(scope_reviewer,scope,cross_id,True,expected_revision=1,binding=cross["binding"])
        cross_pin=registry.create(scope_writer,scope,{cross_id:[]},request_key="race-graph-cross-scope")
        preview=scheduler().preview(scope_reviewer,scope,cross_pin["workflow_id"],scope_worker.user_id,
            expected_digest=cross_pin["content_hash"])
        test.assertEqual(preview["task_id"],cross_id)
        admitted=scheduler().approve(scope_reviewer,scope,cross_pin["workflow_id"],scope_worker.user_id,
            expected_digest=cross_pin["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
        test.assertFalse(admitted["dispatch_enabled"])
        cross_before=snapshot(scope_key)
        test.assertEqual(len(cross_before["admissions"]),1)
        test.assertEqual(cross_before["admissions"][0][3],16)
        for name in ("claims","attempts","outcomes","consents","leases","receipts"):
            test.assertEqual(cross_before[name],[])
        with scheduler()._tx(read_only=True) as conn:
            test.assertTrue(PostgresWorkflowScheduler._project_claim_pending(conn,worker,project))
            test.assertFalse(PostgresWorkflowScheduler._project_claim_pending(conn,scope_worker,scope))
        test.assertEqual(snapshot(),concurrent)
        cross_result=scheduler().worker_step(scope_worker,scope,cross_pin["workflow_id"],
            expected_digest=cross_pin["content_hash"])
        test.assertEqual(cross_result["state"],"claim_acquired")
        test.assertEqual(cross_result["claim"]["task_id"],cross_id)
        test.assertFalse(cross_result["dispatch_enabled"])
        cross_claim=cross_result["claim"]["claim_id"]
        cross_after=snapshot(scope_key)
        test.assertEqual(cross_after["claims"],[(cross_id,scope_worker.user_id,cross_claim)])
        test.assertCountEqual(cross_after["events"],cross_before["events"]+[(cross_id,"execution.claimed")])
        test.assertCountEqual(cross_after["audit"],cross_before["audit"]+[
            ("execution.claim",cross_id,scope_worker.user_id),
            ("workflow.claim",cross_pin["workflow_id"],scope_worker.user_id)])
        test.assertEqual(cross_after["admissions"],cross_before["admissions"])
        for name in ("attempts","outcomes","consents","leases","receipts"):
            test.assertEqual(cross_after[name],[])
        with scheduler()._tx(read_only=True) as conn:
            test.assertTrue(PostgresWorkflowScheduler._project_claim_pending(conn,scope_worker,scope))
            test.assertTrue(PostgresWorkflowScheduler._project_claim_pending(conn,worker,project))
        test.assertEqual(snapshot(),concurrent)
        with test.assertRaises(Conflict) as cross_blocked:
            scheduler().worker_step(worker,project,pin["workflow_id"],expected_digest=pin["content_hash"])
        test.assertEqual(str(cross_blocked.exception),"project worker has an unresolved claim; inspect current state")
        test.assertEqual(snapshot(),concurrent)
        test.assertEqual(snapshot(scope_key),cross_after)
        quarantine(cross_id,cross_claim,scope=scope,review_actor=scope_reviewer)
        cross_final=snapshot(scope_key)
        test.assertEqual(cross_final["claims"],cross_after["claims"])
        test.assertEqual(cross_final["outcomes"],[(cross_id,"unknown")])
        test.assertEqual(cross_final["admissions"],cross_before["admissions"])
        for name in ("attempts","consents","leases","receipts"):
            test.assertEqual(cross_final[name],[])
        with scheduler()._tx(read_only=True) as conn:
            test.assertFalse(PostgresWorkflowScheduler._project_claim_pending(conn,scope_worker,scope))
            test.assertTrue(PostgresWorkflowScheduler._project_claim_pending(conn,worker,project))
        test.assertEqual(snapshot(),concurrent)

    separate_key=(tenant,"native-workflow-fence-other-project")
    verify_independent_scope(separate_key)
    separate_final=snapshot(separate_key)

    # An identical project and worker ID in a separately provisioned tenant
    # must not see or be blocked by the original tenant's unresolved claim.
    tenant_key=("workflow-fence-other-ci",project)
    verify_independent_scope(tenant_key)
    test.assertEqual(snapshot(separate_key),separate_final)

    # A direct native admission does not require a workflow graph. It must
    # nevertheless cooperate with the same project predicate when opted in.
    direct=PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True)
    direct_task=intents.submit(writer,project,"agent","Direct claim task","race-direct",
        ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
    direct_id=direct_task["task_id"]
    intents.decide(reviewer,project,direct_id,True,expected_revision=1,binding=direct_task["binding"])
    direct_preview=direct.preview(reviewer,project,direct_id,worker.user_id)
    direct_admission=direct.approve(reviewer,project,direct_id,worker.user_id,
        binding=direct_preview["binding"],consent=True)
    direct_before=snapshot()
    test.assertEqual(len(direct_before["admissions"]),4)
    test.assertEqual(sum(row[3] for row in direct_before["admissions"]),64)
    test.assertEqual(direct_before["claims"],concurrent["claims"])
    with test.assertRaises(Conflict) as direct_block:
        direct.claim(worker,project,direct_id,binding=direct_admission["binding"])
    test.assertEqual(str(direct_block.exception),"project worker has an unresolved claim; inspect current state")
    test.assertEqual(snapshot(),direct_before)
    before=direct_before

    # Recover claims across both independently assigned workers in one
    # reviewed native transaction. Race two cooperating operator processes
    # after their genuine serializable inventory reads; only one may commit.
    recovery=PostgresWorkerRecovery(roles["attempt"])
    workers=[worker.user_id,other.user_id]
    deadline=time.monotonic()+15
    while True:
        recovery_preview=recovery.preview(reviewer,project,workers)
        if recovery_preview["expired_count"]==2:
            break
        test.assertLess(time.monotonic(),deadline,"fixture claims did not expire")
        time.sleep(0.05)
    test.assertCountEqual([(row["task_id"],row["claim_id"]) for row in recovery_preview["claims"]],
        [(winner,claim["claim_id"]),(third_id,independent["claim"]["claim_id"])])
    with test.assertRaises(ProjectClaimFenceConflict):
        scheduler().worker_step(worker,project,pins[loser]["workflow_id"],
            expected_digest=pins[loser]["content_hash"])
    recovery_gate=Barrier(2,timeout=20)

    class RacingRecovery(PostgresWorkerRecovery):
        def _observe(self,conn,*args):
            result=super()._observe(conn,*args)
            test.assertEqual(conn.execute("SELECT pg_catalog.current_setting('transaction_isolation')").fetchone(),
                             ("serializable",))
            recovery_gate.wait()
            return result

    def recover_batch():
        try:
            result=RacingRecovery(roles["attempt"]).quarantine(reviewer,project,workers,
                expected_review_digest=recovery_preview["review_digest"],consent=True)
        except Conflict:
            return "conflict",None
        return "committed",result

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(recover_batch) for _ in range(2)]
        recovered=[future.result(timeout=60) for future in futures]
    test.assertCountEqual([state for state,_ in recovered],["committed","conflict"])
    report=next(result for state,result in recovered if state=="committed")
    test.assertEqual((report["quarantined_count"],report["remaining_count"]),(2,0))
    test.assertFalse(report["dispatch_enabled"])
    recovered_state=snapshot()
    test.assertCountEqual(recovered_state["outcomes"],[(winner,"unknown"),(third_id,"unknown")])
    test.assertEqual(recovered_state["claims"],direct_before["claims"])
    test.assertEqual(recovered_state["admissions"],direct_before["admissions"])
    test.assertCountEqual(recovered_state["audit"],direct_before["audit"]+[
        ("execution.attempt.unknown",winner,reviewer.user_id),
        ("execution.attempt.unknown",third_id,reviewer.user_id)])
    assert_no_dispatch(recovered_state)
    with test.assertRaises(Conflict):
        recovery.quarantine(reviewer,project,workers,
            expected_review_digest=recovery_preview["review_digest"],consent=True)
    test.assertEqual(snapshot(),recovered_state)
    inspected=scheduler().worker_step(worker,project,pins[winner]["workflow_id"],
        expected_digest=pins[winner]["content_hash"])
    test.assertEqual(inspected["state"],"inspection_required")
    test.assertEqual(inspected["claim"]["claim_id"],claim["claim_id"])
    # The reciprocal check must block a workflow on a direct claim, even
    # when that task is not present in any of the worker's configured graphs.
    direct_prior=snapshot()
    direct_claim=direct.claim(worker,project,direct_id,binding=direct_admission["binding"])
    test.assertFalse(direct_claim["dispatch_enabled"])
    direct_after=snapshot()
    test.assertCountEqual(direct_after["claims"],direct_prior["claims"]+[
        (direct_id,worker.user_id,direct_claim["claim_id"])])
    test.assertCountEqual(direct_after["events"],direct_prior["events"]+[(direct_id,"execution.claimed")])
    test.assertCountEqual(direct_after["audit"],direct_prior["audit"]+[
        ("execution.claim",direct_id,worker.user_id)])
    test.assertEqual(direct_after["outcomes"],direct_prior["outcomes"])
    assert_no_dispatch(direct_after)
    with test.assertRaises(Conflict) as workflow_block:
        scheduler().worker_step(worker,project,pin["workflow_id"],expected_digest=pin["content_hash"])
    test.assertEqual(str(workflow_block.exception),"project worker has an unresolved claim; inspect current state")
    test.assertEqual(snapshot(),direct_after)
    quarantine(direct_id,direct_claim["claim_id"])

    report=PostgresWorkflowSupervisor(scheduler(),[
        WorkflowWorkerPin(worker,project,pin["workflow_id"],pin["content_hash"])],
        max_rounds=1,require_cross_host_supervision=True).run()
    test.assertEqual(report["state"],"claim_acquired")
    second=report["attention"]
    test.assertEqual(second["state"],"claim_acquired")
    test.assertEqual(second["claim"]["task_id"],loser)
    test.assertFalse(second["dispatch_enabled"])
    quarantine(loser,second["claim"]["claim_id"])
    final=snapshot()
    test.assertCountEqual(final["claims"],[
        (winner,worker.user_id,claim["claim_id"]),(loser,worker.user_id,second["claim"]["claim_id"]),
        (third_id,other.user_id,independent["claim"]["claim_id"]),
        (direct_id,worker.user_id,direct_claim["claim_id"])])
    test.assertCountEqual(final["outcomes"],[(winner,"unknown"),(loser,"unknown"),(third_id,"unknown"),
        (direct_id,"unknown")])
    assert_no_dispatch(final)
    # A separate mixed race begins only after every preceding claim reaches
    # a terminal unknown outcome. No previous task can be replayed.
    mixed={}
    for mode in ("direct","workflow"):
        task=intents.submit(writer,project,"agent","Mixed claim race task","race-mixed-"+mode,
            ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
        ident=task["task_id"]
        intents.decide(reviewer,project,ident,True,expected_revision=1,binding=task["binding"])
        if mode=="direct":
            preview=direct.preview(reviewer,project,ident,worker.user_id)
            admission=direct.approve(reviewer,project,ident,worker.user_id,
                binding=preview["binding"],consent=True)
            mixed[mode]=(ident,admission["binding"])
        else:
            graph=registry.create(writer,project,{ident:[]},request_key="race-mixed-workflow")
            preview=scheduler().preview(reviewer,project,graph["workflow_id"],worker.user_id,
                expected_digest=graph["content_hash"])
            test.assertEqual(preview["task_id"],ident)
            admission=scheduler().approve(reviewer,project,graph["workflow_id"],worker.user_id,
                expected_digest=graph["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
            mixed[mode]=(ident,graph)
        test.assertFalse(admission["dispatch_enabled"])
    direct_mixed,binding_mixed=mixed["direct"]
    workflow_mixed,graph_mixed=mixed["workflow"]
    before=snapshot()
    test.assertEqual(len(before["admissions"]),6)
    test.assertEqual(sum(row[3] for row in before["admissions"]),96)
    test.assertEqual(before["claims"],final["claims"])
    test.assertEqual(before["outcomes"],final["outcomes"])
    assert_no_dispatch(before)

    direct_observations=[]
    mixed_scheduler=RacingScheduler()

    def observe_direct(conn,actor,scope):
        # Call the production predicate; never substitute a fake result. The
        # scheduler imported its own reference, so only direct admission uses
        # this wrapper. Both wrappers synchronize at the same reusable barrier.
        pending=project_claim_pending(conn,actor,scope)
        return observe_empty_predicate(conn,pending,direct_observations)

    def run_direct():
        try:
            acquired=direct.claim(worker,project,direct_mixed,binding=binding_mixed)
        except Conflict as exc:
            return "conflict",str(exc)
        return "committed",{"claim":acquired,"dispatch_enabled":acquired["dispatch_enabled"]}

    with patch("platform_core.postgres_execution_admission.project_claim_pending",side_effect=observe_direct):
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=(pool.submit(run_direct),pool.submit(run_once,mixed_scheduler,graph_mixed))
            mixed_results=[future.result(timeout=60) for future in futures]
    assert_distinct_serializable_observations(direct_observations,mixed_scheduler.observations)
    test.assertCountEqual([status for status,_ in mixed_results],["committed","conflict"])
    test.assertIn(next(value for status,value in mixed_results if status=="conflict"),
        allowed_race_conflicts)
    mixed_result=next(value for status,value in mixed_results if status=="committed")
    mixed_claim=mixed_result["claim"]
    mixed_winner=mixed_claim["task_id"]
    test.assertIn(mixed_winner,(direct_mixed,workflow_mixed))
    test.assertFalse(mixed_result["dispatch_enabled"])
    test.assertFalse(mixed_claim["dispatch_enabled"])

    def assert_claim_delta(prior,current,acquired):
        ident=acquired["task_id"]
        test.assertCountEqual(current["claims"],prior["claims"]+[
            (ident,worker.user_id,acquired["claim_id"])])
        test.assertCountEqual(current["events"],prior["events"]+[(ident,"execution.claimed")])
        audit=[("execution.claim",ident,worker.user_id)]
        if ident==workflow_mixed:
            audit.append(("workflow.claim",graph_mixed["workflow_id"],worker.user_id))
        test.assertCountEqual(current["audit"],prior["audit"]+audit)
        test.assertEqual(current["outcomes"],prior["outcomes"])
        assert_no_dispatch(current)

    mixed_after=snapshot()
    assert_claim_delta(before,mixed_after,mixed_claim)

    def claim_remaining():
        if mixed_winner==workflow_mixed:
            # Fresh direct admission service, not the patched racing instance.
            return PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True).claim(
                worker,project,direct_mixed,binding=binding_mixed)
        return scheduler().claim_next(worker,project,graph_mixed["workflow_id"],
            expected_digest=graph_mixed["content_hash"],_single_inflight=True)["claim"]

    def assert_mixed_blocked():
        with test.assertRaises(Conflict) as blocked:
            claim_remaining()
        test.assertEqual(str(blocked.exception),
            "project worker has an unresolved claim; inspect current state")
        test.assertEqual(snapshot(),mixed_after)

    assert_mixed_blocked()
    # Verify the real expiry boundary is still blocked before human recovery.
    quarantine(mixed_winner,mixed_claim["claim_id"],before_recovery=assert_mixed_blocked)
    prior_remaining=snapshot()
    remaining=claim_remaining()
    test.assertEqual(remaining["task_id"],workflow_mixed if mixed_winner==direct_mixed else direct_mixed)
    test.assertFalse(remaining["dispatch_enabled"])
    assert_claim_delta(prior_remaining,snapshot(),remaining)
    quarantine(remaining["task_id"],remaining["claim_id"])
    mixed_final=snapshot()
    test.assertCountEqual(mixed_final["outcomes"],final["outcomes"]+[
        (direct_mixed,"unknown"),(workflow_mixed,"unknown")])
    test.assertEqual(len(mixed_final["claims"]),6)
    assert_no_dispatch(mixed_final)
    with scheduler()._tx(read_only=True) as conn:
        test.assertFalse(PostgresWorkflowScheduler._project_claim_pending(conn,worker,project))

    # The direct/direct case must provide the same exclusion without any
    # workflow scheduler, graph or outbox notification in either claim path.
    direct_race={}
    for name in ("first","second"):
        task=intents.submit(writer,project,"agent","Direct claim race task","race-direct-"+name,
            ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
        ident=task["task_id"]
        intents.decide(reviewer,project,ident,True,expected_revision=1,binding=task["binding"])
        preview=direct.preview(reviewer,project,ident,worker.user_id)
        admitted=direct.approve(reviewer,project,ident,worker.user_id,
            binding=preview["binding"],consent=True)
        test.assertFalse(admitted["dispatch_enabled"])
        direct_race[ident]=admitted["binding"]
    before=snapshot()
    test.assertEqual(len(before["admissions"]),8)
    test.assertEqual(sum(row[3] for row in before["admissions"]),128)
    test.assertEqual(before["claims"],mixed_final["claims"])
    test.assertEqual(before["outcomes"],mixed_final["outcomes"])
    assert_no_dispatch(before)

    # Each thread has a fresh restricted service and its own observation
    # list. The wrapper calls the real shared predicate and synchronizes
    # only after it returns; no production DB operation is mocked away.
    observations=local()
    direct_records={ident:[] for ident in direct_race}

    def observe_direct_pair(conn,actor,scope):
        test.assertEqual((actor,scope),(worker,project))
        return observe_empty_predicate(conn,project_claim_pending(conn,actor,scope),
            observations.records)

    def claim_direct(ident):
        service=PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True)
        return service.claim(worker,project,ident,binding=direct_race[ident])

    def run_direct_pair(ident):
        observations.records=direct_records[ident]
        try:
            return "committed",claim_direct(ident)
        except Conflict as exc:
            return "conflict",str(exc)

    with patch("platform_core.postgres_execution_admission.project_claim_pending",
               side_effect=observe_direct_pair):
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(run_direct_pair,ident) for ident in direct_race]
            direct_results=[future.result(timeout=60) for future in futures]
    assert_distinct_serializable_observations(*direct_records.values())
    test.assertCountEqual([status for status,_ in direct_results],["committed","conflict"])
    test.assertIn(next(value for status,value in direct_results if status=="conflict"),
        allowed_race_conflicts)
    pair_claim=next(value for status,value in direct_results if status=="committed")
    pair_winner=pair_claim["task_id"]
    test.assertIn(pair_winner,direct_race)
    test.assertFalse(pair_claim["dispatch_enabled"])
    pair_loser=next(ident for ident in direct_race if ident!=pair_winner)
    pair_after=snapshot()
    assert_claim_delta(before,pair_after,pair_claim)

    def assert_direct_pair_blocked():
        with test.assertRaises(Conflict) as blocked:
            claim_direct(pair_loser)
        test.assertEqual(str(blocked.exception),
            "project worker has an unresolved claim; inspect current state")
        test.assertEqual(snapshot(),pair_after)

    assert_direct_pair_blocked()
    quarantine(pair_winner,pair_claim["claim_id"],before_recovery=assert_direct_pair_blocked)
    before_remaining=snapshot()
    batch=PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True).claim_supervised(
        worker,project,[pair_loser],max_rounds=2,interval_ms=100,max_batches=2,cooldown_ms=100)
    test.assertEqual(batch["state"],"claim_acquired")
    test.assertEqual(batch["rounds"],1)
    test.assertEqual(batch["batches"],1)
    pair_remaining=batch["claim"]
    test.assertEqual(pair_remaining["task_id"],pair_loser)
    test.assertFalse(pair_remaining["dispatch_enabled"])
    assert_claim_delta(before_remaining,snapshot(),pair_remaining)
    quarantine(pair_loser,pair_remaining["claim_id"])
    pair_final=snapshot()
    test.assertCountEqual(pair_final["outcomes"],mixed_final["outcomes"]+[
        (pair_winner,"unknown"),(pair_loser,"unknown")])
    test.assertEqual(len(pair_final["claims"]),8)
    assert_no_dispatch(pair_final)
    for ident in direct_race:
        with test.assertRaises(Conflict) as replay:
            claim_direct(ident)
        test.assertEqual(str(replay.exception),"task already claimed; no automatic replay")
        test.assertEqual(snapshot(),pair_final)
    with scheduler()._tx(read_only=True) as conn:
        test.assertFalse(project_claim_pending(conn,worker,project))

    if schema_version==18:
        # Temporary candidate DDL/grants in the disposable fixture only.
        # Neither the supported migration chain nor live role inventory changes.
        from platform_core.postgres_supervisor_lease_candidate import (
            CANDIDATE, PostgresSupervisorLeaseCandidate, SupervisorLeaseFence)
        from platform_core.postgres_supervisor_lease_profile import (
            install_lease_rehearsal, verify_lease_role, capture_lease_manifest, verify_lease_manifest)
        from platform_core.postgres_recovery_verification import (
            RecoveryVerificationError, capture_manifest)
        from platform_core.postgres_runtime_role import RuntimeRoleError
        candidate_table="uai_persistence.supervisor_lease_events"
        expired_worker=Principal(tenant,"lease-expired-worker")
        role=roles["execution"].target.role
        test.assertRegex(role,r"^[a-zA-Z_][a-zA-Z_0-9]*$")
        installed=install_lease_rehearsal(database,role,expected_digest=CANDIDATE.digest,
            isolated=True,writers_fenced=True)
        test.assertFalse(installed["activation_enabled"])
        test.assertTrue(verify_lease_role(roles["execution"])["verified"])
        with database.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.execution_claims DISABLE TRIGGER require_supervisor_claim_lease")
        try:
            with test.assertRaises(RuntimeRoleError):
                verify_lease_role(roles["execution"])
        finally:
            with database.transaction() as conn:
                conn.execute("ALTER TABLE uai_persistence.execution_claims ENABLE ALWAYS TRIGGER require_supervisor_claim_lease")
        with test.assertRaises(RecoveryVerificationError):
            install_lease_rehearsal(database,role,expected_digest=CANDIDATE.digest,
                isolated=True,writers_fenced=True)
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                (*key,expired_worker.user_id))
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,2,'service')",
                (tenant,expired_worker.user_id))
            # A separate scope starts with an already-expired lease, avoiding
            # a wall-clock sleep or modification of committed lease history.
            conn.execute(f"""WITH stamp AS (
                    SELECT EXTRACT(EPOCH FROM clock_timestamp())::double precision-31 AS t)
                INSERT INTO {candidate_table}
                    (tenant_id,project_id,worker,generation,token,state,actor,recorded_at,expires_at)
                SELECT %s,%s,%s,1,%s,'acquired',%s,t,t+30 FROM stamp""",
                (*key,expired_worker.user_id,"a"*32,expired_worker.user_id))
        try:
            def candidate():
                return PostgresSupervisorLeaseCandidate(roles["execution"],isolated_candidate=True)
            manifest_key=b"l"*32
            with test.assertRaises(RecoveryVerificationError):
                capture_manifest(database,expected_version=18,key=manifest_key)
            with test.assertRaises(RecoveryVerificationError):
                capture_lease_manifest(database,key=manifest_key,writers_fenced=True)
            # Column-level excess privilege is rejected by the candidate role.
            with database.transaction() as conn:
                conn.execute(f'GRANT UPDATE (token) ON {candidate_table} TO "{role}"')
            try:
                with test.assertRaises(RuntimeRoleError):
                    verify_lease_role(roles["execution"])
            finally:
                with database.transaction() as conn:
                    conn.execute(f'REVOKE UPDATE (token) ON {candidate_table} FROM "{role}"')
            test.assertTrue(verify_lease_role(roles["execution"])["verified"])
            with roles["execution"].transaction(read_only=True) as conn:
                test.assertEqual(conn.execute(
                    "SELECT has_table_privilege(current_user,%s,'UPDATE'), "
                    "has_table_privilege(current_user,%s,'DELETE')",
                    (candidate_table,candidate_table)).fetchone(),(False,False))
            barrier=Barrier(2)
            def acquire_lease():
                barrier.wait(timeout=10)
                try:
                    return "acquired",candidate().acquire(worker,project)
                except Conflict as error:
                    return "conflict",str(error)
            with ThreadPoolExecutor(max_workers=2) as pool:
                fir=pool.submit(acquire_lease)
                sec=pool.submit(acquire_lease)
                results=[fir.result(timeout=30),sec.result(timeout=30)]
            test.assertCountEqual([state for state,_ in results],["acquired","conflict"])
            fence=next(value for state,value in results if state=="acquired")
            test.assertEqual(fence.generation,1)
            renewed=candidate().renew(worker,project,fence)
            test.assertEqual(renewed.generation,2)
            with test.assertRaises(Conflict):
                candidate().release(worker,project,fence)
            test.assertEqual(candidate().release(worker,project,renewed)["generation"],3)
            report=candidate().inspect(reviewer,project,expired_worker.user_id)
            test.assertEqual(report["state"],"expired")
            test.assertEqual(report["generation"],1)
            test.assertNotIn("token",report)
            with test.assertRaises(Conflict):
                candidate().acquire(expired_worker,project)
            with test.assertRaises(Conflict):
                candidate().renew(expired_worker,project,SupervisorLeaseFence(1,"a"*32))
            with test.assertRaises(Conflict):
                candidate().renew_idle(expired_worker,project,SupervisorLeaseFence(1,"a"*32))
            # Independent operator review through the real isolated runtime
            # wrapper, not the worker listener. Wrong/replayed reviews are inert.
            from platform_core.native_deployment import NativeDeployment, NativeEndpoint
            from platform_core.native_isolated_lease_recovery import NativeIsolatedLeaseReviewer
            with database.transaction(read_only=True) as conn:
                recovery_endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
            recovery_deployment=NativeDeployment(recovery_endpoint,{"execution":roles["execution"]},
                isolated_lease=True,isolated_lease_digest=CANDIDATE.digest)
            test.assertTrue(recovery_deployment.verify_runtime()["verified"])
            recovery=NativeIsolatedLeaseReviewer(recovery_deployment,reviewer,project,expired_worker.user_id)
            review=recovery.preview()
            test.assertTrue(review["recovery_eligible"])
            test.assertFalse(review["project_claim_pending"])
            test.assertEqual(review["generation"],1)
            test.assertNotIn("token",review)
            with test.assertRaises(Conflict):
                recovery.recover(expected_generation=1,expected_review_digest="sha256:"+"0"*64,consent=True)
            test.assertEqual(recovery.preview(),review)
            result=recovery.recover(expected_generation=1,expected_review_digest=review["review_digest"],consent=True)
            test.assertEqual(result["generation"],2)
            test.assertFalse(result["dispatch_enabled"])
            with test.assertRaises(Conflict):
                recovery.recover(expected_generation=1,expected_review_digest=review["review_digest"],consent=True)
            next_fence=candidate().acquire(expired_worker,project)
            test.assertEqual(next_fence.generation,3)
            candidate().release(expired_worker,project,next_fence)
            with database.transaction(read_only=True) as conn:
                test.assertEqual(conn.execute(f"SELECT count(*) FROM {candidate_table}").fetchone(),(7,))
            test.assertEqual(snapshot(),pair_final)
            manifest=capture_lease_manifest(database,key=manifest_key,writers_fenced=True)
            test.assertEqual(verify_lease_manifest(database,manifest,key=manifest_key,
                writers_fenced=True),manifest)
            # A different complete history cannot pass the original manifest.
            later=candidate().acquire(worker,project)
            candidate().release(worker,project,later)
            with test.assertRaises(RecoveryVerificationError):
                verify_lease_manifest(database,manifest,key=manifest_key,writers_fenced=True)
            test.assertEqual(snapshot(),pair_final)

            # Real stale serializable snapshot: pause a direct claim after
            # normal authorization/binding reads, before its supervision lock.
            # Renew on an independent connection. The old transaction may
            # still see generation 1; the append must collide with generation 2.
            lease_project="lease-claim-write-race"
            lease_key=(tenant,lease_project)
            with database.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",lease_key)
                for actor in (writer,reviewer,worker):
                    conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                        (*lease_key,actor.user_id))
            admin.provision_model(*lease_key,"model",LocalModelTarget("fixture:tag","a"*64,64))
            admin.provision_agent(*lease_key,"agent","model",["text.generate"])
            ExecutionBudgetAdmin(database).provision(*lease_key,64)
            direct_task=intents.submit(writer,lease_project,"agent","Lease claim fixture","lease-direct",
                ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
            direct_id=direct_task["task_id"]
            intents.decide(reviewer,lease_project,direct_id,True,expected_revision=1,binding=direct_task["binding"])
            direct_service=PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True)
            preview=direct_service.preview(reviewer,lease_project,direct_id,worker.user_id)
            admitted=direct_service.approve(reviewer,lease_project,direct_id,worker.user_id,
                binding=preview["binding"],consent=True)
            before_claim=snapshot(lease_key)
            # No lease at all, then an ordinary separately committed lease:
            # neither can authorize a legacy native claim.
            from platform_core.postgres_persistence import PersistenceError
            with test.assertRaises(PersistenceError):
                direct_service.claim(worker,lease_project,direct_id,binding=admitted["binding"])
            test.assertEqual(snapshot(lease_key),before_claim)
            initial=candidate().acquire(worker,lease_project)
            with test.assertRaises(PersistenceError):
                direct_service.claim_next(worker,lease_project,[direct_id])
            test.assertEqual(snapshot(lease_key),before_claim)
            test.assertEqual(candidate().inspect(reviewer,lease_project,worker.user_id)["generation"],1)
            def lease_service(f):
                return PostgresExecutionAdmission(roles["execution"],require_project_claim_fence=True,
                    isolated_lease_fence=f)
            stale=lease_service(initial)
            read,proceed=Event(),Event()
            actual_ready=stale._claim_ready
            def pause_ready(*args,**kwargs):
                result=actual_ready(*args,**kwargs)
                read.set()
                if not proceed.wait(15):
                    raise RuntimeError("lease fixture snapshot wait expired")
                return result
            before_claim=snapshot(lease_key)
            with patch.object(stale,"_claim_ready",side_effect=pause_ready):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(stale.claim,worker,lease_project,direct_id,binding=admitted["binding"])
                    try:
                        test.assertTrue(read.wait(10))
                        latest=candidate().renew(worker,lease_project,initial)
                    finally:
                        proceed.set()
                    with test.assertRaises(Conflict):
                        future.result(timeout=20)
            test.assertEqual(snapshot(lease_key),before_claim)
            test.assertEqual(candidate().inspect(reviewer,lease_project,worker.user_id)["generation"],2)
            claimed=lease_service(latest).claim_next(worker,lease_project,[direct_id])["claim"]
            rotated=claimed["private_lease_fence"]
            test.assertEqual(rotated.generation,3)
            test.assertFalse(claimed["dispatch_enabled"])
            pending_snapshot=snapshot(lease_key)
            with test.assertRaises(Conflict):
                candidate().renew_idle(worker,lease_project,rotated)
            test.assertEqual(snapshot(lease_key),pending_snapshot)
            test.assertEqual(candidate().inspect(reviewer,lease_project,worker.user_id)["generation"],3)
            quarantine(direct_id,claimed["claim_id"],scope=lease_project)
            workflow_task=intents.submit(writer,lease_project,"agent","Lease workflow fixture","lease-workflow",
                ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
            workflow_id=workflow_task["task_id"]
            intents.decide(reviewer,lease_project,workflow_id,True,expected_revision=1,binding=workflow_task["binding"])
            graph=registry.create(writer,lease_project,{workflow_id:[]},request_key="lease-workflow-graph")
            plain=scheduler()
            preview=plain.preview(reviewer,lease_project,graph["workflow_id"],worker.user_id,
                expected_digest=graph["content_hash"])
            admitted=plain.approve(reviewer,lease_project,graph["workflow_id"],worker.user_id,
                expected_digest=graph["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
            before_workflow=snapshot(lease_key)
            with test.assertRaises(PersistenceError):
                plain.worker_step(worker,lease_project,graph["workflow_id"],expected_digest=graph["content_hash"])
            test.assertEqual(snapshot(lease_key),before_workflow)
            guarded=PostgresWorkflowScheduler(roles["execution"],outbox_database=roles["outbox"],
                require_project_claim_fence=True,isolated_lease_fence=rotated)
            result=guarded.worker_step(worker,lease_project,graph["workflow_id"],expected_digest=graph["content_hash"])
            test.assertEqual(result["state"],"claim_acquired")
            test.assertEqual(result["private_lease_fence"].generation,4)
            test.assertFalse(result["dispatch_enabled"])
            quarantine(workflow_id,result["claim"]["claim_id"],scope=lease_project)
            candidate().release(worker,lease_project,result["private_lease_fence"])
            lease_final=snapshot(lease_key)
            for name in ("attempts","consents","leases","receipts"):
                test.assertEqual(lease_final[name],[])
            test.assertEqual(len(lease_final["admissions"]),2)
            test.assertEqual(len(lease_final["claims"]),2)
            from platform_core.postgres_supervisor_lease_host import IsolatedSupervisorLeaseHost
            host=IsolatedSupervisorLeaseHost(roles["execution"],worker,lease_project,
                outbox_database=roles["outbox"],isolated=True,expected_digest=CANDIDATE.digest)
            test.assertEqual(host.acquire()["generation"],6)
            test.assertEqual(host.claim_next(["absent"])["state"],"idle")
            test.assertEqual(host.renew()["generation"],7)
            test.assertEqual(host.release()["generation"],8)

            # Required isolated listener acceptance: real restricted role and
            # verify-full PostgreSQL TLS with the actual ASGI lifespan gate.
            import asyncio
            import httpx
            from platform_core.native_deployment import NativeDeployment, NativeEndpoint
            from platform_core.native_isolated_lease_service import NativeIsolatedLeaseService
            with database.transaction(read_only=True) as conn:
                endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
            deployment=NativeDeployment(endpoint,{"execution":roles["execution"]},
                isolated_lease=True,isolated_lease_digest=CANDIDATE.digest)
            test.assertEqual(deployment.verify_owner(database)["candidate_digest"],CANDIDATE.digest)
            test.assertTrue(deployment.verify_runtime()["verified"])
            with database.transaction() as conn:
                conn.execute("ALTER TABLE uai_persistence.execution_claims DISABLE TRIGGER require_supervisor_claim_lease")
            try:
                with test.assertRaises(RuntimeRoleError):
                    with deployment.runtime_database("execution").transaction(read_only=True):
                        test.fail("guard drift must deny even ordinary transactions")
            finally:
                with database.transaction() as conn:
                    conn.execute("ALTER TABLE uai_persistence.execution_claims ENABLE ALWAYS TRIGGER require_supervisor_claim_lease")

            async def run_listener(ids,expected,*,selected_deployment=deployment,selected_project=lease_project,workflow_pin=None,workflow_pins=None,
                                   max_rounds=1,renew_between_rounds=False):
                service=NativeIsolatedLeaseService(selected_deployment,worker,selected_project,ids,
                    workflow_pin=workflow_pin,workflow_pins=workflow_pins,max_rounds=max_rounds,
                    interval_seconds=0.1,renew_between_rounds=renew_between_rounds)
                app=service.create_app()
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                              base_url="https://private.example") as client:
                    test.assertEqual((await client.get("/readyz")).status_code,503)
                    async with app.router.lifespan_context(app):
                        async def until_terminal():
                            while service.report() is None:
                                await asyncio.sleep(0.01)
                        await asyncio.wait_for(until_terminal(),timeout=30)
                        reply=await client.get("/ops/lease-status")
                        test.assertEqual(reply.status_code,200)
                        test.assertEqual(reply.json()["state"],expected)
                        test.assertFalse(reply.json()["dispatch_enabled"])
                        test.assertNotIn("claim_id",reply.text)
                        test.assertNotIn("private_lease_fence",reply.text)
                        test.assertNotIn("generation",reply.json())
                        if renew_between_rounds:
                            test.assertEqual(reply.json()["idle_renewals"],service.report()["idle_renewals"])
                        else:
                            test.assertNotIn("idle_renewals",reply.json())
                        test.assertEqual((await client.get("/readyz")).status_code,503)
                        test.assertEqual((await client.post("/ops/lease-status")).status_code,503)
                return service.report()

            idle_before=snapshot(lease_key)
            idle_report=asyncio.run(run_listener(["absent"],"poll_limit",max_rounds=3,renew_between_rounds=True))
            test.assertEqual(idle_report["lease_state"],"released")
            test.assertEqual(idle_report["idle_renewals"],2)
            test.assertEqual(snapshot(lease_key),idle_before)
            test.assertEqual(candidate().inspect(reviewer,lease_project,worker.user_id)["generation"],12)
            capture_lease_manifest(database,key=manifest_key,writers_fenced=True)

            task=intents.submit(writer,lease_project,"agent","Lease listener fixture","lease-listener",
                ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
            listener_id=task["task_id"]
            intents.decide(reviewer,lease_project,listener_id,True,expected_revision=1,binding=task["binding"])
            preview=direct_service.preview(reviewer,lease_project,listener_id,worker.user_id)
            direct_service.approve(reviewer,lease_project,listener_id,worker.user_id,
                binding=preview["binding"],consent=True)
            report=asyncio.run(run_listener([listener_id],"claim_acquired"))
            test.assertEqual(report["claim"]["task_id"],listener_id)
            test.assertEqual(report["lease_state"],"retained")
            test.assertNotIn("private_lease_fence",report["claim"])
            test.assertEqual(candidate().inspect(reviewer,lease_project,worker.user_id)["generation"],14)
            quarantine(listener_id,report["claim"]["claim_id"],scope=lease_project)
            # Even terminal native reconciliation does not release the lease.
            test.assertEqual(asyncio.run(run_listener(["absent"],"inspection_required"))["lease_state"],"unknown")
            test.assertEqual(candidate().inspect(reviewer,lease_project,worker.user_id)["generation"],14)
            with test.assertRaises(RecoveryVerificationError):
                capture_lease_manifest(database,key=manifest_key,writers_fenced=True)

            workflow_project="lease-workflow-listener"
            workflow_key=(tenant,workflow_project)
            with database.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",workflow_key)
                for actor in (writer,reviewer,worker):
                    conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                        (*workflow_key,actor.user_id))
            admin.provision_model(*workflow_key,"model",LocalModelTarget("fixture:tag","a"*64,64))
            admin.provision_agent(*workflow_key,"agent","model",["text.generate"])
            ExecutionBudgetAdmin(database).provision(*workflow_key,64)
            workflow_task=intents.submit(writer,workflow_project,"agent","Pinned listener workflow","lease-listener-workflow",
                ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
            workflow_task_id=workflow_task["task_id"]
            intents.decide(reviewer,workflow_project,workflow_task_id,True,expected_revision=1,
                           binding=workflow_task["binding"])
            graph=registry.create(writer,workflow_project,{workflow_task_id:[]},request_key="lease-listener-workflow")
            workflow_pin=WorkflowWorkerPin(worker,workflow_project,graph["workflow_id"],graph["content_hash"])
            # A second, approved but unadmitted graph is first in the cohort.
            # The listener must pass its full ordered cohort through every
            # native worker step and claim only the admitted later graph.
            idle_task=intents.submit(writer,workflow_project,"agent","Idle cohort workflow","lease-listener-idle",
                ["text.generate"],[],max_tokens=16,max_runtime_seconds=1)
            intents.decide(reviewer,workflow_project,idle_task["task_id"],True,expected_revision=1,
                           binding=idle_task["binding"])
            idle_graph=registry.create(writer,workflow_project,{idle_task["task_id"]:[]},request_key="lease-listener-idle")
            idle_pin=WorkflowWorkerPin(worker,workflow_project,idle_graph["workflow_id"],idle_graph["content_hash"])
            workflow_deployment=NativeDeployment(endpoint,{"execution":roles["execution"],"outbox":roles["outbox"]},
                isolated_lease=True,isolated_lease_digest=CANDIDATE.digest)
            test.assertEqual(workflow_deployment.verify_owner(database)["profiles"],["execution","outbox"])
            test.assertEqual(workflow_deployment.verify_runtime()["profiles"],["execution","outbox"])
            with test.assertRaises(PersistenceError):
                with workflow_deployment.runtime_database("outbox").transaction():
                    test.fail("isolated outbox write must be denied")
            outbox_role=roles["outbox"].target.role
            with database.transaction() as conn:
                conn.execute(f'GRANT SELECT ON TABLE {candidate_table} TO "{outbox_role}"')
            try:
                with test.assertRaises(RuntimeRoleError):
                    workflow_deployment.verify_runtime()
            finally:
                with database.transaction() as conn:
                    conn.execute(f'REVOKE SELECT ON TABLE {candidate_table} FROM "{outbox_role}"')
            test.assertEqual(asyncio.run(run_listener(None,"poll_limit",selected_deployment=workflow_deployment,
                selected_project=workflow_project,workflow_pin=workflow_pin))["lease_state"],"released")
            options=dict(selected_deployment=workflow_deployment,selected_project=workflow_project,
                         workflow_pins=(idle_pin,workflow_pin))
            idle_before=snapshot(workflow_key)
            idle_report=asyncio.run(run_listener(None,"poll_limit",max_rounds=2,renew_between_rounds=True,**options))
            test.assertEqual(idle_report["lease_state"],"released")
            test.assertEqual(idle_report["idle_renewals"],1)
            test.assertEqual(snapshot(workflow_key),idle_before)
            plain=scheduler()
            preview=plain.preview(reviewer,workflow_project,graph["workflow_id"],worker.user_id,
                expected_digest=graph["content_hash"])
            plain.approve(reviewer,workflow_project,graph["workflow_id"],worker.user_id,
                expected_digest=graph["content_hash"],schedule_binding=preview["schedule_binding"],consent=True)
            report=asyncio.run(run_listener(None,"claim_acquired",**options))
            test.assertEqual(report["claim"]["task_id"],workflow_task_id)
            test.assertEqual(report["workflow_id"],workflow_pin.workflow_id)
            test.assertEqual(report["content_hash"],workflow_pin.expected_digest)
            test.assertEqual(report["lease_state"],"retained")
            test.assertEqual(candidate().inspect(reviewer,workflow_project,worker.user_id)["generation"],7)
            quarantine(workflow_task_id,report["claim"]["claim_id"],scope=workflow_project)
            test.assertEqual(asyncio.run(run_listener(None,"inspection_required",**options))["lease_state"],"unknown")
            final=snapshot(workflow_key)
            test.assertEqual(len(final["claims"]),1)
            test.assertEqual(len(final["admissions"]),1)
            for name in ("attempts","consents","leases","receipts"):
                test.assertEqual(final[name],[])
        finally:
            with database.transaction() as conn:
                conn.execute("DROP TRIGGER require_supervisor_claim_lease ON uai_persistence.execution_claims")
                conn.execute("DROP FUNCTION uai_persistence.require_supervisor_claim_lease()")
                conn.execute(f"DROP TABLE {candidate_table}")
        print("Isolated supervisor lease candidate: PostgreSQL race, expiry, recovery, stale fence and restricted role verified")

    print("Native workflow project fence: simultaneous PostgreSQL claims, one commit, rollback, "
          "restart barrier, independent scope isolation, mixed direct/workflow and direct/direct races, explicit quarantine verified")
