"""Required live PostgreSQL acceptance for the opt-in project claim fence.

Only called from the existing disposable native runtime-role integration gate.
The synchronization point observes the real predicate read; it does not replace
the scheduler's database query, validation, claim, or transaction handling.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import time

from platform_core.context_store import Conflict, Principal
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin, PostgresExecutionAdmission
from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from platform_core.postgres_workflow_scheduler import PostgresWorkflowScheduler


def verify_project_claim_race(test,database,roles,*,schema_version=18,recovery_activation=None):
    """Race two independently admitted disjoint graphs in disposable CI databases."""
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
        recovery_activation=recovery_activation).provision(*key,64)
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
    gate=Barrier(2,timeout=20)

    class RacingScheduler(PostgresWorkflowScheduler):
        def __init__(self):
            super().__init__(roles["execution"],outbox_database=roles["outbox"],
                             require_project_claim_fence=True)
            self.observations=[]

        def _project_claim_pending(self,conn,actor,scope):
            pending=super()._project_claim_pending(conn,actor,scope)
            # These values come from the actual write transaction, not a fake
            # connection. Distinct PIDs and a barrier prove both snapshots read
            # the empty predicate before either can insert or commit.
            identity=conn.execute("""SELECT pg_catalog.pg_backend_pid(),current_user,
                pg_catalog.current_setting('transaction_isolation'),
                pg_catalog.current_setting('transaction_read_only'),
                (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid())""").fetchone()
            self.observations.append((pending,identity))
            test.assertIs(pending,False)
            gate.wait()
            return pending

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
    observed=[]
    for racer in racers:
        test.assertEqual(len(racer.observations),1)
        pending,identity=racer.observations[0]
        test.assertFalse(pending)
        test.assertEqual(identity[1:4],(roles["execution"].target.role,"serializable","off"))
        if schema_version==19:
            test.assertIs(identity[4],True)
        observed.append(identity[0])
    test.assertEqual(len(set(observed)),2)
    conflict=next(value for status,value in results if status=="conflict")
    test.assertEqual(conflict,"context transaction conflicted; re-read before retrying")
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

    attempts=PostgresExecutionAttempts(roles["attempt"])

    def quarantine(task,claim_id,*,scope=project,review_actor=reviewer):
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

    quarantine(third_id,independent["claim"]["claim_id"])

    quarantine(winner,claim["claim_id"])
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

    second=scheduler().worker_step(worker,project,pin["workflow_id"],expected_digest=pin["content_hash"])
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
    print("Native workflow project fence: simultaneous PostgreSQL claims, one commit, rollback, "
          "restart barrier, independent scope isolation, direct claim cooperation and explicit quarantine verified")
