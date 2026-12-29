"""Bounded isolated listener lifecycle; no HTTP scheduling or lease credentials."""
import asyncio
from pathlib import Path
import ssl
from threading import Event
import unittest
from unittest.mock import patch

import httpx
from fastapi import FastAPI

from platform_core.context_store import Principal
from platform_core.native_deployment import NativeDeployment, NativeEndpoint, DeploymentError, guard_native_listener
from platform_core.native_isolated_lease_service import NativeIsolatedLeaseService
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE


class IsolatedListenerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.endpoint=NativeEndpoint("db.example")
        self.db=PostgresDatabase(PostgresTarget("db","execution"),lambda:None)
        self.worker=Principal("private-tenant","private-worker")
        self.deployment=NativeDeployment(self.endpoint,{"execution":self.db},
            isolated_lease=True,isolated_lease_digest=CANDIDATE.digest)
        self.service=NativeIsolatedLeaseService(self.deployment,self.worker,"private-project",["private-task"],
                                                 max_rounds=2,interval_seconds=0.1)
        self.host=self.service._host

    def client(self,app):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example")

    async def until(self,predicate):
        async def wait():
            while not predicate():
                await asyncio.sleep(0.01)
        await asyncio.wait_for(wait(),timeout=5)

    def test_exact_isolated_profile_and_dedicated_app(self):
        for options in (dict(isolated_lease=True),dict(isolated_lease_digest=CANDIDATE.digest),
                        dict(isolated_lease=True,isolated_lease_digest="wrong"),
                        dict(isolated_lease=True,isolated_lease_digest=CANDIDATE.digest,schema_version=19)):
            with self.assertRaises(ValueError):
                NativeDeployment(self.endpoint,{"execution":self.db},**options)
        with self.assertRaises(ValueError):
            NativeDeployment(self.endpoint,{"context":self.db},isolated_lease=True,
                             isolated_lease_digest=CANDIDATE.digest)
        with self.assertRaises(ValueError):
            guard_native_listener(FastAPI(),self.deployment)
        with self.assertRaises(ValueError):
            guard_native_listener(FastAPI(),self.deployment,monitor_interval=5,_lease_service=self.service)
        with self.assertRaises(ValueError):
            self.service.create_app(monitor_interval=None)
        for ids in ([],["same","same"],[""]):
            with self.assertRaises(ValueError):
                NativeIsolatedLeaseService(self.deployment,self.worker,"project",ids)
        self.service.create_app()
        with self.assertRaises(RuntimeError):
            self.service.create_app()

    def test_listener_preparation_is_loopback_tls_and_never_starts(self):
        with patch.object(self.deployment,"verify_runtime") as verify, \
                patch("platform_core.native_content_service._private",side_effect=lambda value:Path(value)), \
                patch("platform_core.native_content_service._check_server_certificate") as certificate, \
                patch("uvicorn.Config") as config:
            with self.assertRaises(ValueError):
                self.service.prepare_listener(port=443,certificate="/cert",key="/key")
            with self.assertRaises(ValueError):
                self.service.prepare_listener(port=8843,certificate="/same",key="/same")
            server=self.service.prepare_listener(port=8843,certificate="/cert",key="/key")
            verify.assert_called_once()
            certificate.assert_called_once()
            kwargs=config.call_args.kwargs
            self.assertEqual(kwargs["host"],"127.0.0.1")
            self.assertEqual(kwargs["workers"],1)
            self.assertEqual(kwargs["lifespan"],"on")
            self.assertFalse(kwargs["proxy_headers"])
            self.assertFalse(kwargs["reload"])
            self.assertFalse(kwargs["access_log"])
            self.assertEqual(server.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
            self.assertEqual(self.service.status()["state"],"ready")

    async def test_startup_failure_no_lease(self):
        app=self.service.create_app()
        with patch.object(self.deployment,"verify_runtime",side_effect=DeploymentError("private error")), \
                patch.object(self.host,"acquire") as acquire:
            with self.assertRaises(DeploymentError):
                async with app.router.lifespan_context(app):
                    self.fail("must not serve")
            acquire.assert_not_called()
            self.assertEqual(self.service.status()["lease_state"],"unacquired")

    async def test_idle_limit_releases_once_and_cannot_restart(self):
        app=self.service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(self.host,"acquire") as acquire, patch.object(self.host,"release") as release, \
                patch.object(self.host,"claim_next",return_value=dict(state="idle",claim=None,dispatch_enabled=False)) as claim:
            async with self.client(app) as client:
                async with app.router.lifespan_context(app):
                    await self.until(lambda:self.service.report() is not None)
                    result=await client.get("/ops/lease-status")
                    self.assertEqual(result.json(),dict(state="poll_limit",lease_state="released",
                        rounds_started=2,rounds_finished=2,dispatch_enabled=False))
                    self.assertEqual(result.headers["Cache-Control"],"no-store")
                    self.assertEqual((await client.get("/readyz")).status_code,503)
                    self.assertEqual((await client.get("/livez")).status_code,200)
                    self.assertEqual((await client.post("/ops/lease-status")).status_code,503)
                    self.assertEqual((await client.get("/ops/workflow-status")).status_code,503)
                with self.assertRaises(RuntimeError):
                    async with app.router.lifespan_context(app):
                        self.fail("must not restart")
            acquire.assert_called_once()
            release.assert_called_once()
            self.assertEqual(claim.call_count,2)

    async def test_claim_retains_lease_and_redacts_http_status(self):
        app=self.service.create_app()
        claim=dict(task_id="private-task",claim_id="private-claim",binding="private-binding",
                   reserved_tokens=16,dispatch_enabled=False)
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(self.host,"acquire"),patch.object(self.host,"release") as release, \
                patch.object(self.host,"claim_next",return_value=dict(state="claim_acquired",claim=claim,dispatch_enabled=False)) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:self.service.report() is not None)
                async with self.client(app) as client:
                    status=await client.get("/ops/lease-status")
                    self.assertEqual(status.json()["state"],"claim_acquired")
                    self.assertEqual(status.json()["lease_state"],"retained")
                    self.assertNotIn("private-",status.text)
                    self.assertEqual(self.service.report()["claim"],claim)
            release.assert_not_called()
            step.assert_called_once_with(["private-task"])

    async def test_readiness_loss_drains_inflight_claim_no_release(self):
        entered,drain=Event(),Event()
        def blocked(*args):
            entered.set()
            if not drain.wait(5):
                raise RuntimeError("test timeout")
            return dict(state="idle",claim=None,dispatch_enabled=False)
        app=self.service.create_app(monitor_interval=1,probe_deadline=2)
        with patch.object(self.deployment,"verify_runtime",side_effect=[{"verified":True},DeploymentError("private")]), \
                patch.object(self.host,"acquire"),patch.object(self.host,"release") as release, \
                patch.object(self.host,"claim_next",side_effect=blocked) as step:
            async with app.router.lifespan_context(app):
                try:
                    await self.until(entered.is_set)
                    await self.until(self.service._stop.is_set)
                    async with self.client(app) as client:
                        self.assertEqual((await client.get("/readyz")).status_code,503)
                    self.assertIsNone(self.service.report())
                finally:
                    drain.set()
                await self.until(lambda:self.service.report() is not None)
                self.assertEqual(self.service.status()["state"],"inspection_required")
                self.assertEqual(self.service.status()["lease_state"],"retained")
            release.assert_not_called()
            step.assert_called_once()

    async def test_uncertain_acquire_or_claim_never_releases(self):
        app=self.service.create_app()
        with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}), \
                patch.object(self.host,"acquire"),patch.object(self.host,"release") as release, \
                patch.object(self.host,"claim_next",side_effect=RuntimeError("secret")) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:self.service.report() is not None)
                async with self.client(app) as client:
                    result=await client.get("/ops/lease-status")
                    self.assertEqual(result.json()["state"],"inspection_required")
                    self.assertEqual(result.json()["lease_state"],"unknown")
                    self.assertNotIn("secret",result.text)
            release.assert_not_called()
            step.assert_called_once()


class IsolatedWorkflowListenerTests(unittest.IsolatedAsyncioTestCase):
    setUp=IsolatedListenerTests.setUp
    client=IsolatedListenerTests.client
    until=IsolatedListenerTests.until
    def workflow(self):
        from platform_core.postgres_workflow_worker import WorkflowWorkerPin
        outbox=PostgresDatabase(PostgresTarget("db","outbox"),lambda:None)
        deployment=NativeDeployment(self.endpoint,{"execution":self.db,"outbox":outbox},
            isolated_lease=True,isolated_lease_digest=CANDIDATE.digest)
        pin=WorkflowWorkerPin(self.worker,"private-project","private-workflow","sha256:"+"a"*64)
        return NativeIsolatedLeaseService(deployment,self.worker,pin.project,workflow_pin=pin,max_rounds=1),pin

    async def test_pinned_workflow_claim_retention_and_redaction(self):
        service,pin=self.workflow()
        app=service.create_app()
        result=dict(state="claim_acquired",workflow_id=pin.workflow_id,content_hash=pin.expected_digest,
            dispatch_enabled=False,claim=dict(task_id="task",claim_id="claim",task_status="claimed",event_id="event"))
        with patch.object(service.deployment,"verify_runtime"),patch.object(service._host,"acquire"), \
                patch.object(service._host,"release") as release, \
                patch.object(service._host,"workflow_step",return_value=result) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
                async with self.client(app) as client:
                    status=await client.get("/ops/lease-status")
                    self.assertEqual(status.json()["state"],"claim_acquired")
                    self.assertEqual(status.json()["lease_state"],"retained")
                    self.assertNotIn(pin.workflow_id,status.text)
                    self.assertNotIn("claim_id",status.text)
                    self.assertEqual(service.report()["claim"],result["claim"])
            step.assert_called_once_with(pin.workflow_id,expected_digest=pin.expected_digest)
            release.assert_not_called()

    async def test_completed_releases_and_mismatched_pin_fails_closed(self):
        for mismatch in (False,True):
            service,pin=self.workflow()
            app=service.create_app()
            result=dict(state="completed",workflow_id="other" if mismatch else pin.workflow_id,
                        content_hash=pin.expected_digest,claim=None,dispatch_enabled=False)
            with patch.object(service.deployment,"verify_runtime"),patch.object(service._host,"acquire"), \
                    patch.object(service._host,"release") as release, \
                    patch.object(service._host,"workflow_step",return_value=result):
                async with app.router.lifespan_context(app):
                    await self.until(lambda:service.report() is not None)
                    self.assertEqual(service.status()["state"],"inspection_required" if mismatch else "completed")
                self.assertEqual(release.call_count,0 if mismatch else 1)

    def cohort(self,*,rounds=2):
        from platform_core.postgres_workflow_worker import WorkflowWorkerPin
        service,first=self.workflow()
        pins=(first,WorkflowWorkerPin(self.worker,first.project,"second-workflow","sha256:"+"b"*64),
              WorkflowWorkerPin(self.worker,first.project,"third-workflow","sha256:"+"c"*64))
        service=NativeIsolatedLeaseService(service.deployment,self.worker,first.project,
            workflow_pins=list(pins),max_rounds=rounds,interval_seconds=0.1)
        return service,pins

    def test_cohort_rejects_mixed_duplicate_and_out_of_scope_pins(self):
        from platform_core.postgres_workflow_worker import WorkflowWorkerPin
        service,pins=self.cohort()
        args=(service.deployment,self.worker,pins[0].project)
        wrong=WorkflowWorkerPin(self.worker,"other-project","other","sha256:"+"d"*64)
        for options in (dict(workflow_pins=[]),dict(workflow_pins=[pins[0]]*2),
                        dict(workflow_pins=[pins[0],wrong]),dict(workflow_pins=[None]),
                        dict(workflow_pins=pins,workflow_pin=pins[0]),
                        dict(workflow_pins=pins,task_ids=["task"]),
                        dict(workflow_pins=[WorkflowWorkerPin(self.worker,pins[0].project,
                            f"workflow-{i}","sha256:"+"d"*64) for i in range(33)])):
            with self.subTest(options=options),self.assertRaises(ValueError):
                NativeIsolatedLeaseService(*args,**options)

    @staticmethod
    def receipt(pin,state):
        return dict(state=state,workflow_id=pin.workflow_id,content_hash=pin.expected_digest,
                    claim=dict(task_id="task",claim_id="claim",task_status="claimed",event_id="event")
                        if state=="claim_acquired" else None,dispatch_enabled=False)

    async def test_cohort_order_claim_stops_and_redacts_identity(self):
        from unittest.mock import call
        service,pins=self.cohort()
        cohort=tuple((p.workflow_id,p.expected_digest) for p in pins)
        app=service.create_app()
        with patch.object(service.deployment,"verify_runtime"),patch.object(service._host,"acquire"), \
                patch.object(service._host,"release") as release, \
                patch.object(service._host,"workflow_step",side_effect=[
                    self.receipt(pins[0],"completed"),self.receipt(pins[1],"claim_acquired")]) as step:
            async with app.router.lifespan_context(app):
                await self.until(lambda:service.report() is not None)
                self.assertEqual(service.report()["workflow_id"],pins[1].workflow_id)
                self.assertEqual(service.report()["lease_state"],"retained")
                async with self.client(app) as client:
                    response=await client.get("/ops/lease-status")
                    for pin in pins:
                        self.assertNotIn(pin.workflow_id,response.text)
                        self.assertNotIn(pin.expected_digest,response.text)
            self.assertEqual(step.call_args_list,[call(p.workflow_id,expected_digest=p.expected_digest,
                                                       cohort=cohort) for p in pins[:2]])
            release.assert_not_called()

    async def test_cohort_full_sweeps_and_release_only_after_all_complete_or_limit(self):
        for states,expected in ((["completed","idle","completed"]*2,"poll_limit"),
                                (["completed","idle","completed"]+["completed"]*3,"completed")):
            service,pins=self.cohort()
            app=service.create_app()
            results=[self.receipt(pins[i%3],state) for i,state in enumerate(states)]
            with patch.object(service.deployment,"verify_runtime"),patch.object(service._host,"acquire"), \
                    patch.object(service._host,"release") as release, \
                    patch.object(service._host,"workflow_step",side_effect=results) as step:
                async with app.router.lifespan_context(app):
                    await self.until(lambda:service.report() is not None)
                    self.assertEqual(service.status()["state"],expected)
                    self.assertEqual(service.status()["rounds_finished"],2)
                self.assertEqual([c.args[0] for c in step.call_args_list],[p.workflow_id for p in pins]*2)
                release.assert_called_once()

    async def test_cohort_error_or_stop_does_not_advance_or_release(self):
        for stop in (False,True):
            service,pins=self.cohort()
            app=service.create_app()
            def step(*args,**kwargs):
                if stop:
                    service._request_stop()
                    return self.receipt(pins[0],"idle")
                # A different pin is never accepted as the selected response.
                return self.receipt(pins[1],"idle")
            with patch.object(service.deployment,"verify_runtime"),patch.object(service._host,"acquire"), \
                    patch.object(service._host,"release") as release, \
                    patch.object(service._host,"workflow_step",side_effect=step) as poll:
                async with app.router.lifespan_context(app):
                    await self.until(lambda:service.report() is not None)
                    self.assertEqual(service.status()["state"],"inspection_required")
                    self.assertEqual(service.status()["rounds_finished"],0)
                poll.assert_called_once()
                release.assert_not_called()

    def test_host_passes_full_cohort_to_native_scheduler_and_adopts_fence(self):
        from platform_core.postgres_supervisor_lease_candidate import SupervisorLeaseFence
        service,pins=self.cohort()
        host=service._host
        cohort=tuple((p.workflow_id,p.expected_digest) for p in pins)
        old=SupervisorLeaseFence(1,"a"*32)
        new=SupervisorLeaseFence(2,"b"*32)
        receipt=self.receipt(pins[1],"claim_acquired")
        with patch("platform_core.postgres_supervisor_lease_host.verify_lease_role"), \
                patch.object(host._lifecycle,"acquire",return_value=old), \
                patch("platform_core.postgres_supervisor_lease_host.PostgresWorkflowScheduler") as scheduler:
            host.acquire()
            scheduler.return_value.worker_step.return_value=dict(receipt,private_lease_fence=new)
            actual=host.workflow_step(pins[1].workflow_id,expected_digest=pins[1].expected_digest,cohort=cohort)
            self.assertEqual(actual,receipt)
            self.assertEqual(host._fence,new)
            scheduler.assert_called_once_with(host._database,outbox_database=host._outbox,
                require_project_claim_fence=True,isolated_lease_fence=old)
            scheduler.return_value.worker_step.assert_called_once_with(self.worker,pins[1].project,
                pins[1].workflow_id,expected_digest=pins[1].expected_digest,_cohort=cohort)

    def test_idle_renewals_only_between_complete_cohort_rounds(self):
        service,pins=self.cohort()
        service=NativeIsolatedLeaseService(service.deployment,self.worker,pins[0].project,
            workflow_pins=pins,max_rounds=3,interval_seconds=0.1,renew_between_rounds=True)
        calls=[]
        def step(workflow_id,**kwargs):
            calls.append(workflow_id)
            pin=next(p for p in pins if p.workflow_id==workflow_id)
            return self.receipt(pin,"idle")
        def renew():
            calls.append("renew")
            return dict(state="active",generation=len(calls),dispatch_enabled=False)
        with patch.object(service._host,"acquire"),patch.object(service._host,"release") as release, \
                patch.object(service._host,"workflow_step",side_effect=step), \
                patch.object(service._host,"renew_idle",side_effect=renew) as renewal:
            service._begin()
            service._run()
        order=[p.workflow_id for p in pins]
        self.assertEqual(calls,(order+["renew"])*2+order)
        self.assertEqual(service.status()["idle_renewals"],2)
        self.assertEqual(service.report()["idle_renewals"],2)
        self.assertEqual(service.status()["state"],"poll_limit")
        release.assert_called_once()
        self.assertEqual(renewal.call_count,2)

    def test_idle_renewal_failure_malformed_receipt_and_stop_never_continue(self):
        for mode in ("error","malformed","stop"):
            service,pins=self.cohort()
            service=NativeIsolatedLeaseService(service.deployment,self.worker,pins[0].project,
                workflow_pins=pins,max_rounds=3,interval_seconds=0.1,renew_between_rounds=True)
            def renew():
                if mode=="error":
                    raise RuntimeError("uncertain")
                if mode=="malformed":
                    return dict(state="active",generation=1,dispatch_enabled=True)
                service._request_stop()
                return dict(state="active",generation=2,dispatch_enabled=False)
            with patch.object(service._host,"acquire"),patch.object(service._host,"release") as release, \
                    patch.object(service._host,"workflow_step",side_effect=[self.receipt(p,"idle") for p in pins]) as step, \
                    patch.object(service._host,"renew_idle",side_effect=renew) as renewal:
                service._begin()
                if mode=="stop":
                    service._run()
                else:
                    with self.assertRaises((RuntimeError,ValueError)):
                        service._run()
            self.assertEqual(step.call_count,len(pins))
            renewal.assert_called_once()
            release.assert_not_called()
            self.assertEqual(service.status()["state"],"inspection_required")
            self.assertEqual(service.status()["idle_renewals"],1 if mode=="stop" else 0)

    def test_idle_renewal_skipped_on_claim_completion_and_default(self):
        for state,enabled in (("claim_acquired",True),("completed",True),("idle",False)):
            service,pin=self.workflow()
            service=NativeIsolatedLeaseService(service.deployment,self.worker,pin.project,
                workflow_pin=pin,max_rounds=2,interval_seconds=0.1,renew_between_rounds=enabled)
            with patch.object(service._host,"acquire"),patch.object(service._host,"release") as release, \
                    patch.object(service._host,"workflow_step",return_value=self.receipt(pin,state)), \
                    patch.object(service._host,"renew_idle") as renew:
                service._begin()
                service._run()
            renew.assert_not_called()
            self.assertEqual(release.call_count,0 if state=="claim_acquired" else 1)
            self.assertEqual(service.status().get("idle_renewals"),0 if enabled else None)

    def test_task_claim_after_idle_renewal_retains_lease(self):
        service=NativeIsolatedLeaseService(self.deployment,self.worker,"private-project",["task"],
            max_rounds=3,interval_seconds=0.1,renew_between_rounds=True)
        claim=dict(task_id="task",claim_id="claim",binding="binding",reserved_tokens=16,dispatch_enabled=False)
        with patch.object(service._host,"acquire"),patch.object(service._host,"release") as release, \
                patch.object(service._host,"claim_next",side_effect=[
                    dict(state="idle",claim=None,dispatch_enabled=False),
                    dict(state="claim_acquired",claim=claim,dispatch_enabled=False)]) as step, \
                patch.object(service._host,"renew_idle",return_value=dict(state="active",generation=2,dispatch_enabled=False)) as renew:
            service._begin()
            service._run()
        self.assertEqual(service.report()["claim"],claim)
        self.assertEqual(service.status()["lease_state"],"retained")
        self.assertEqual(service.status()["idle_renewals"],1)
        self.assertEqual(step.call_count,2)
        renew.assert_called_once()
        release.assert_not_called()

    def test_stop_after_idle_step_prevents_renewal(self):
        service,pin=self.workflow()
        service=NativeIsolatedLeaseService(service.deployment,self.worker,pin.project,workflow_pin=pin,
            max_rounds=3,interval_seconds=0.1,renew_between_rounds=True)
        def step(*args,**kwargs):
            service._request_stop()
            return self.receipt(pin,"idle")
        with patch.object(service._host,"acquire"),patch.object(service._host,"release") as release, \
                patch.object(service._host,"workflow_step",side_effect=step), \
                patch.object(service._host,"renew_idle") as renew:
            service._begin()
            service._run()
        renew.assert_not_called()
        release.assert_not_called()
        self.assertEqual(service.status()["state"],"inspection_required")
        self.assertEqual(service.status()["lease_state"],"retained")
