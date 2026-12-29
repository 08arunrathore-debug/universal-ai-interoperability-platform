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
