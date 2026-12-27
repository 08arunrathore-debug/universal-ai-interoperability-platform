"""Controlled supervisor lifecycle through the existing native readiness gate."""
import asyncio
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import Principal
from platform_core.native_deployment import NativeDeployment, NativeEndpoint, DeploymentError
from platform_core.native_workflow_service import NativeWorkflowService
from platform_core.native_workflow_journal import NativeWorkflowJournal
from platform_core.postgres_execution_admission import ProjectClaimFenceConflict, ProjectPollLockConflict
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_scheduler import PinnedClaimFenceConflict, ProjectSupervisorContention
from platform_core.postgres_workflow_worker import WorkflowWorkerPin


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.endpoint=NativeEndpoint("db.example")
        self.databases={name:PostgresDatabase(PostgresTarget("db",name),lambda:None)
                        for name in ("execution","outbox")}
        self.deployment=NativeDeployment(self.endpoint,self.databases)
        self.pin=WorkflowWorkerPin(Principal("t","worker"),"p","workflow","sha256:"+"a"*64)
        self.service=NativeWorkflowService(self.deployment,[self.pin],max_rounds=3,interval_seconds=0.1)
        self.scheduler=self.service._supervisor.scheduler

    def client(self,app):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example")

    def result(self,state,claim=None):
        return dict(workflow_id=self.pin.workflow_id,content_hash=self.pin.expected_digest,
                    state=state,claim=claim,dispatch_enabled=False)

    async def until(self,predicate):
        async def wait():
            while not predicate():
                await asyncio.sleep(0.01)
        await asyncio.wait_for(wait(),timeout=5)

    def test_explicit_profiles_and_monitor_required(self):
        for deployment in (NativeDeployment(self.endpoint,{"execution":self.databases["execution"]}),
                           NativeDeployment(self.endpoint,{"execution":self.databases["execution"]},
                                            schema_version=19,recovery_activation="a"*64)):
            with self.assertRaises(ValueError):
                NativeWorkflowService(deployment,[self.pin])
        with self.assertRaises(ValueError):
            self.service.create_app(monitor_interval=None)
        with self.assertRaises(ValueError):
            NativeWorkflowService(self.deployment,[])
        self.service.create_app()
        with self.assertRaises(RuntimeError):
            self.service.create_app()

    async def test_failed_startup_never_polls(self):
        app=self.service.create_app()
        with patch.object(self.deployment,"verify_runtime",side_effect=DeploymentError("private")), \
                patch.object(self.scheduler,"worker_step") as step:
            async with self.client(app) as client:
                self.assertEqual((await client.get("/readyz")).status_code,503)
                with self.assertRaises(DeploymentError):
                    async with app.router.lifespan_context(app):
                        self.fail("startup must fail")
                step.assert_not_called()
                self.assertEqual((await client.get("/ops/workflow-status")).json()["state"],"ready")
                self.assertIsNone(self.service.report())

    async def test_completed_run_closes_readiness_without_restart(self):
        app=self.service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(self.scheduler,"worker_step",return_value=self.result("completed")) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:self.service.report() is not None)
                async with self.client(app) as client:
                    self.assertEqual((await client.get("/readyz")).status_code,503)
                    self.assertEqual((await client.get("/livez")).status_code,200)
                    status=await client.get("/ops/workflow-status")
                    self.assertEqual(status.json()["state"],"completed")
                    self.assertEqual(status.headers["cache-control"],"no-store")
                    self.assertNotIn(self.pin.expected_digest,status.text)
                    self.assertEqual((await client.post("/ops/workflow-status")).status_code,503)
            with self.assertRaises(RuntimeError):
                async with app.router.lifespan_context(app):
                    self.fail("repeat lifespan must not restart")
            step.assert_called_once()

    async def test_readiness_loss_cooperatively_drains_committed_claim(self):
        app=self.service.create_app(monitor_interval=1,probe_deadline=2)
        entered,release=Event(),Event()
        claim=dict(task_id="private-task",claim_id="private-claim",task_status="claimed",event_id="private-event")
        def blocked(*args,**kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture timeout")
            return self.result("claim_acquired",claim)
        with patch.object(self.deployment,"verify_runtime",side_effect=[
                {"verified":True},DeploymentError("private connection")]), \
                patch.object(self.scheduler,"worker_step",side_effect=blocked) as step:
            async with app.router.lifespan_context(app):
                try:
                    await self.until(entered.is_set)
                    await self.until(self.service._stop.is_set)
                    async with self.client(app) as client:
                        self.assertEqual((await client.get("/readyz")).status_code,503)
                        self.assertTrue((await client.get("/ops/workflow-status")).json()["in_flight"])
                    self.assertIsNone(self.service.report())
                finally:
                    release.set()
                await self.until(lambda:self.service.report() is not None)
                self.assertEqual(self.service.report()["attention"]["claim"],claim)
                async with self.client(app) as client:
                    status=await client.get("/ops/workflow-status")
                    self.assertEqual(status.json()["state"],"claim_acquired")
                    self.assertNotIn("private-claim",status.text)
            step.assert_called_once()

    async def test_shutdown_waits_for_step_and_preserves_result(self):
        app=self.service.create_app()
        entered,release=Event(),Event()
        def blocked(*args,**kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture timeout")
            return self.result("idle")
        async def release_when_stopping():
            await self.until(self.service._stop.is_set)
            release.set()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(self.scheduler,"worker_step",side_effect=blocked) as step:
            async with app.router.lifespan_context(app):
                await self.until(entered.is_set)
                release_task=asyncio.create_task(release_when_stopping())
            await release_task
            self.assertEqual(self.service.report()["state"],"stopped")
            step.assert_called_once()

    async def test_failed_step_latches_and_hides_exception(self):
        app=self.service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(self.scheduler,"worker_step",side_effect=RuntimeError("private error")) as step:
            async with app.router.lifespan_context(app):
                await self.until(self.service._stop.is_set)
                async with self.client(app) as client:
                    self.assertEqual((await client.get("/readyz")).status_code,503)
                    status=await client.get("/ops/workflow-status")
                    self.assertEqual(status.json()["state"],"failed")
                    self.assertNotIn("private error",status.text)
                self.assertIsNone(self.service.report())
            step.assert_called_once()

    async def test_fresh_v19_uses_verified_roles_and_same_lifecycle(self):
        deployment=NativeDeployment(self.endpoint,self.databases,schema_version=19)
        service=NativeWorkflowService(deployment,[self.pin],max_rounds=1)
        scheduler=service._supervisor.scheduler
        app=service.create_app()
        with patch.object(deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(scheduler,"worker_step",return_value=self.result("completed")) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
                async with self.client(app) as client:
                    self.assertEqual((await client.get("/readyz")).status_code,503)
                    self.assertEqual((await client.get("/ops/workflow-status")).json()["state"],"completed")
            step.assert_called_once()

    async def test_recovered_v19_fails_closed_on_activation_preflight_error(self):
        deployment=NativeDeployment(self.endpoint,self.databases,schema_version=19,
                                    recovery_activation="a"*64)
        service=NativeWorkflowService(deployment,[self.pin],max_rounds=1)
        app=service.create_app()
        with patch.object(deployment,"verify_runtime",side_effect=DeploymentError("activation denied")), \
                patch.object(service._supervisor.scheduler,"worker_step") as step:
            with self.assertRaises(DeploymentError):
                async with app.router.lifespan_context(app):
                    self.fail("recovered startup must fail")
            step.assert_not_called()
            self.assertIsNone(service.report())
            async with self.client(app) as client:
                self.assertEqual((await client.get("/readyz")).status_code,503)


    def journal_service(self,*,strict=False):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path=Path(directory.name)/"history.sqlite"
        path.touch(mode=0o600)
        journal=NativeWorkflowJournal.initialize(path)
        service=NativeWorkflowService(self.deployment,[self.pin],max_rounds=1,journal=journal,
                                      require_operational_preflight=strict)
        return journal,service

    async def test_strict_startup_blocks_before_poll_or_journal_write(self):
        for outcome in (({},["native_claim_inspection_required"]),RuntimeError("private evidence")):
            with self.subTest(outcome=type(outcome).__name__):
                journal,service=self.journal_service(strict=True)
                app=service.create_app()
                before=journal.path.read_bytes()
                options={"side_effect":outcome} if isinstance(outcome,Exception) else {"return_value":outcome}
                with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                        patch("platform_core.native_workflow_service._native_preflight",**options) as inspect, \
                        patch.object(service._supervisor.scheduler,"worker_step") as step:
                    with self.assertRaises(DeploymentError) as failure:
                        async with app.router.lifespan_context(app):
                            self.fail("blocked startup must not run")
                    self.assertNotIn("private evidence",str(failure.exception))
                    inspect.assert_called_once()
                    step.assert_not_called()
                self.assertEqual(journal.path.read_bytes(),before)
                async with self.client(app) as client:
                    self.assertEqual((await client.get("/readyz")).status_code,503)

    async def test_strict_startup_inspects_before_record_and_polls_after_record(self):
        journal,service=self.journal_service(strict=True)
        app=service.create_app()
        def inspect(*args):
            self.assertEqual(journal.snapshot()["runs"],[])
            with self.assertRaises(BlockingIOError):
                NativeWorkflowJournal(journal.path).start("a"*64)
            return {},[]
        def step(*args,**kwargs):
            self.assertEqual(journal.snapshot()["runs"][0]["state"],"started")
            return self.result("completed")
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch("platform_core.native_workflow_service._native_preflight",side_effect=inspect) as gate, \
                patch.object(service._supervisor.scheduler,"worker_step",side_effect=step) as worker:
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
            gate.assert_called_once()
            worker.assert_called_once()
        self.assertEqual(journal.snapshot()["runs"][0]["state"],"completed")

    async def test_project_fence_startup_blocker_prevents_journal_and_poll(self):
        journal,_=self.journal_service(strict=True)
        journal.upgrade(target_version=3)
        journal.upgrade(target_version=4)
        service=NativeWorkflowService(self.deployment,[self.pin],journal=journal,
            require_operational_preflight=True,require_project_claim_fence=True)
        app=service.create_app()
        before=journal.path.read_bytes()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch("platform_core.native_workflow_service._native_preflight",
                    return_value=({"project_claim_pending":True},["project_worker_claim_pending"])) as gate, \
                patch.object(service._supervisor.scheduler,"worker_step") as worker:
            with self.assertRaises(DeploymentError):
                async with app.router.lifespan_context(app):
                    self.fail("blocked project scope must not start")
            gate.assert_called_once_with(self.deployment,(self.pin,),require_project_claim_fence=True)
            worker.assert_not_called()
        self.assertEqual(journal.path.read_bytes(),before)

    async def test_journal_records_terminal_and_hides_private_metadata(self):
        journal,service=self.journal_service()
        app=service.create_app()
        claim=dict(task_id="private-task",claim_id="private-claim",task_status="claimed",event_id="private-event")
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(service._supervisor.scheduler,"worker_step",return_value=self.result("claim_acquired",claim)):
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
                self.assertEqual(service.report()["attention"]["claim"],claim)
                async with self.client(app) as client:
                    result=await client.get("/ops/workflow-status")
                    self.assertEqual(result.json()["journal_status"],"recorded")
                    self.assertNotIn("private-claim",result.text)
                    self.assertNotIn("run_id",result.text)
        reopened=NativeWorkflowJournal(journal.path).snapshot()
        self.assertEqual(reopened["pending_review"],1)
        self.assertEqual(reopened["runs"][0]["state"],"claim_acquired")
        self.assertNotIn("private-claim",str(reopened))

    async def test_journal_start_failure_blocks_polling(self):
        journal,service=self.journal_service()
        run=journal.start("a"*64)
        try:
            app=service.create_app()
            with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                    patch.object(service._supervisor.scheduler,"worker_step") as step:
                with self.assertRaises(ValueError):
                    async with app.router.lifespan_context(app):
                        self.fail("occupied journal must not start")
                step.assert_not_called()
        finally:
            journal.finish(run,dict(state="stopped",workflow_count=1,rounds=0,steps_started=0,
                steps_finished=0,errors=0,in_flight=False,dispatch_enabled=False,
                outcomes=dict(idle=0,completed=0,claim_acquired=0,inspection_required=0)))

    async def test_terminal_write_failure_preserves_in_memory_claim_and_leaves_pending(self):
        journal,service=self.journal_service()
        app=service.create_app()
        claim=dict(task_id="private-task",claim_id="private-claim",task_status="claimed",event_id="private-event")
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(service._supervisor.scheduler,"worker_step",return_value=self.result("claim_acquired",claim)), \
                patch.object(journal,"_counters",side_effect=RuntimeError("fixture persistence error")):
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
                self.assertEqual(service.report()["attention"]["claim"],claim)
                async with self.client(app) as client:
                    result=await client.get("/ops/workflow-status")
                    self.assertEqual(result.json()["journal_status"],"unconfirmed")
                    self.assertEqual((await client.get("/readyz")).status_code,503)
        self.assertEqual(NativeWorkflowJournal(journal.path).snapshot()["pending_review"],1)

    async def test_expected_preflight_digest_mismatch_blocks_even_clear_gates(self):
        for evidence in ({},{"preflight_digest":"b"*64}):
            with self.subTest(evidence=evidence):
                journal,_=self.journal_service(strict=True)
                service=NativeWorkflowService(self.deployment,[self.pin],journal=journal,
                    require_operational_preflight=True,expected_preflight_digest="a"*64)
                app=service.create_app()
                before=journal.path.read_bytes()
                with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                        patch("platform_core.native_workflow_service._native_preflight",return_value=(evidence,[])), \
                        patch.object(service._supervisor.scheduler,"worker_step") as step:
                    with self.assertRaises(DeploymentError):
                        async with app.router.lifespan_context(app):
                            self.fail("stale evidence must not start")
                    step.assert_not_called()
                self.assertEqual(journal.path.read_bytes(),before)
                with journal.preflight() as state:
                    self.assertEqual(state["pending_review"],0)

    async def test_expected_preflight_digest_matches_before_poll(self):
        journal,_=self.journal_service(strict=True)
        service=NativeWorkflowService(self.deployment,[self.pin],journal=journal,
            require_operational_preflight=True,expected_preflight_digest="a"*64)
        app=service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch("platform_core.native_workflow_service._native_preflight",
                      return_value=({"preflight_digest":"a"*64},[])), \
                patch.object(service._supervisor.scheduler,"worker_step",return_value=self.result("completed")) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
            step.assert_called_once()
        self.assertEqual(journal.snapshot()["runs"][0]["state"],"completed")

    async def test_v3_strict_startup_receipt_is_durable_before_poll_and_private(self):
        journal,_=self.journal_service(strict=True)
        journal.upgrade(target_version=3)
        service=NativeWorkflowService(self.deployment,[self.pin],journal=journal,
            require_operational_preflight=True,expected_preflight_digest="a"*64)
        app=service.create_app()
        def step(*args,**kwargs):
            record=journal.snapshot()["runs"][0]
            self.assertEqual(record["state"],"started")
            self.assertEqual(record["startup_receipt"]["preflight_digest"],"a"*64)
            self.assertEqual(record["startup_receipt"]["expected_preflight_digest"],"a"*64)
            return self.result("completed")
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch("platform_core.native_workflow_service._native_preflight",
                      return_value=({"preflight_digest":"a"*64,"execution_as_of":"2026-01-01T00:00:00+00:00"},[])), \
                patch.object(service._supervisor.scheduler,"worker_step",side_effect=step) as worker:
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
                async with self.client(app) as client:
                    response=await client.get("/ops/workflow-status")
                    self.assertNotIn("a"*64,response.text)
                    self.assertNotIn("startup_receipt",response.text)
            worker.assert_called_once()
        self.assertEqual(journal.snapshot()["runs"][0]["state"],"completed")

    async def test_v3_receipt_failure_blocks_polling(self):
        journal,_=self.journal_service(strict=True)
        journal.upgrade(target_version=3)
        service=NativeWorkflowService(self.deployment,[self.pin],journal=journal,
            require_operational_preflight=True)
        app=service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch("platform_core.native_workflow_service._native_preflight",
                      return_value=({"preflight_digest":"a"*64,"execution_as_of":"2026-01-01T00:00:00+00:00"},[])), \
                patch.object(journal,"_insert_startup_receipt",side_effect=RuntimeError("storage failure")), \
                patch.object(service._supervisor.scheduler,"worker_step") as worker:
            with self.assertRaises(RuntimeError):
                async with app.router.lifespan_context(app):
                    self.fail("failed receipt must not start")
            worker.assert_not_called()
        self.assertEqual(journal.snapshot()["runs"],[])


    async def test_cross_host_contention_records_zero_step_failure(self):
        journal,_=self.journal_service()
        journal.upgrade(target_version=3)
        journal.upgrade(target_version=4)
        service=NativeWorkflowService(self.deployment,[self.pin],max_rounds=1,journal=journal,
            require_project_claim_fence=True,require_cross_host_supervision=True)
        app=service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(service._supervisor.scheduler,"supervision_guard",side_effect=ProjectSupervisorContention), \
                patch.object(service._supervisor.scheduler,"worker_step") as step:
            async with app.router.lifespan_context(app):
                await self.until(service._stop.is_set)
                self.assertEqual(service.status()["failure_blocker"],"project_supervisor_contended")
                self.assertEqual(service.status()["steps_started"],0)
                self.assertEqual(service.status()["journal_status"],"recorded")
                self.assertIsNone(service.report())
            step.assert_not_called()
        self.assertEqual(journal.snapshot()["pending_review"],1)

    async def test_runtime_claim_blockers_close_readiness_and_persist_fixed_code(self):
        for failure,code in ((ProjectClaimFenceConflict(),"project_worker_claim_pending"),
                             (ProjectPollLockConflict(),"project_worker_claim_contended"),
                             (PinnedClaimFenceConflict(),"native_claim_inspection_required")):
            journal,service=self.journal_service()
            app=service.create_app()
            with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                    patch.object(service._supervisor.scheduler,"worker_step",side_effect=failure) as step:
                async with app.router.lifespan_context(app):
                    await self.until(service._stop.is_set)
                    async with self.client(app) as client:
                        self.assertEqual((await client.get("/readyz")).status_code,503)
                        response=await client.get("/ops/workflow-status")
                        status=response.json()
                        self.assertEqual(status["state"],"failed")
                        self.assertEqual(status["journal_status"],"recorded")
                        self.assertEqual(status["failure_blocker"],code)
                        self.assertFalse(status["dispatch_enabled"])
                        self.assertNotIn(str(failure),response.text)
                        for key in ("task_id","workflow_id","claim_id","content_hash","attention","run_id"):
                            self.assertNotIn(key,status)
                        self.assertIsNone(service.report())
                step.assert_called_once()
            reopened=NativeWorkflowJournal(journal.path).snapshot()
            self.assertEqual(reopened["pending_review"],1)
            self.assertEqual(reopened["runs"][0]["state"],"failed")
            self.assertEqual(reopened["runs"][0]["counters"]["failure_blocker"],code)

    async def test_guarded_policy_is_persisted_before_poll_and_after_terminal(self):
        for preflight in (False,True):
            journal,_=self.journal_service()
            journal.upgrade(target_version=3)
            journal.upgrade(target_version=4)
            service=NativeWorkflowService(self.deployment,[self.pin],max_rounds=1,journal=journal,
                require_operational_preflight=preflight,require_project_claim_fence=True)
            app=service.create_app()
            def worker(*args,**kwargs):
                record=journal.snapshot()["runs"][0]
                self.assertEqual(record["state"],"started")
                self.assertIsNone(record["counters"])
                self.assertTrue(record["project_claim_fence_required"])
                return self.result("completed")
            with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                    patch("platform_core.native_workflow_service._native_preflight",return_value=({"preflight_digest":"a"*64,"execution_as_of":"2026-01-01T00:00:00+00:00"},[])), \
                    patch.object(service._supervisor.scheduler,"worker_step",side_effect=worker) as step:
                async with app.router.lifespan_context(app):
                    await self.until(lambda:service.report() is not None)
                    async with self.client(app) as client:
                        status=(await client.get("/ops/workflow-status")).json()
                        self.assertNotIn("project_claim_fence_required",status)
                step.assert_called_once()
            record=journal.snapshot()["runs"][0]
            self.assertEqual(record["state"],"completed")
            self.assertTrue(record["project_claim_fence_required"])
