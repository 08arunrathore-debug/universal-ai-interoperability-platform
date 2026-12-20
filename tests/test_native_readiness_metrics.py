"""Opt-in durable native readiness counters and bounded private probe behavior."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

import httpx
from fastapi import FastAPI

from platform_core.native_deployment import (
    DeploymentError, NativeDeployment, guard_native_listener,
)
from platform_core.native_readiness_metrics import NativeReadinessMetrics


class MetricsTests(unittest.TestCase):
    def test_reopen_concurrent_counts_and_permissions(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"metrics.sqlite"
            store=NativeReadinessMetrics(path)
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(store.record,["passed"]*16+["failed"]*4))
            reopened=NativeReadinessMetrics(path)
            self.assertEqual(reopened.snapshot(),{"probe_outcomes":{"passed":16,"failed":4,"timed_out":0},
                                                   "probes_total":20})
            with self.assertRaises(ValueError):
                reopened.record("arbitrary secret label")
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                reopened.snapshot()
            with self.assertRaises(ValueError):
                NativeReadinessMetrics(path)

    def test_symlink_and_deleted_file_rejected(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"metrics.sqlite"
            store=NativeReadinessMetrics(path)
            link=Path(tmp)/"alias"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                NativeReadinessMetrics(link)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                store.record("passed")
            self.assertFalse(path.exists())


class ListenerTests(unittest.IsolatedAsyncioTestCase):
    def deployment(self):
        # Actual type required; mock only database verification boundary.
        return object.__new__(NativeDeployment)

    def app(self,deployment,**kwargs):
        app=FastAPI()
        @app.get("/work")
        async def work():
            return {"ok":True}
        return guard_native_listener(app,deployment,**kwargs)

    async def test_liveness_metrics_and_latched_failure(self):
        with TemporaryDirectory() as tmp:
            store=NativeReadinessMetrics(Path(tmp)/"metrics.sqlite")
            dep=self.deployment()
            app=self.app(dep,metrics=store,probe_deadline=1)
            with patch.object(dep,"verify_runtime",create=True,side_effect=[
                    {"verified":True},{"verified":True},RuntimeError("secret database detail")]) as verify:
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example") as c:
                    self.assertEqual((await c.get("/livez")).json(),{"status":"alive"})
                    self.assertEqual((await c.get("/readyz")).status_code,503)
                    async with app.router.lifespan_context(app):
                        self.assertEqual((await c.get("/readyz")).status_code,200)
                        self.assertEqual((await c.get("/work")).status_code,200)
                        failed=await c.get("/readyz")
                        self.assertEqual(failed.status_code,503)
                        self.assertNotIn("secret",failed.text)
                        self.assertEqual((await c.get("/work")).status_code,503)
                        self.assertEqual((await c.get("/readyz")).status_code,503)
                        self.assertEqual((await c.get("/livez")).status_code,200)
                        metrics=await c.get("/ops/readiness-metrics")
                        self.assertEqual(metrics.status_code,200)
                        self.assertEqual(metrics.headers["cache-control"],"no-store")
                        self.assertEqual(metrics.json()["probe_outcomes"],{"passed":2,"failed":1,"timed_out":0})
                    self.assertEqual(verify.call_count,3)
            self.assertEqual(NativeReadinessMetrics(store.path).snapshot()["probes_total"],3)

    async def test_on_demand_timeout_latches_and_counts(self):
        with TemporaryDirectory() as tmp:
            store=NativeReadinessMetrics(Path(tmp)/"metrics.sqlite")
            dep=self.deployment()
            app=self.app(dep,metrics=store,probe_deadline=1)
            release=Event()
            def blocked():
                release.wait(5)
                return {"verified":True}
            calls=iter((lambda:{"verified":True},blocked))
            def verify():
                return next(calls)()
            with patch.object(dep,"verify_runtime",create=True,side_effect=verify) as check:
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example") as c:
                        try:
                            response=await asyncio.wait_for(c.get("/readyz"),timeout=3)
                            self.assertEqual(response.status_code,503)
                            self.assertEqual((await c.get("/readyz")).status_code,503)
                            self.assertEqual(store.snapshot()["probe_outcomes"],{"passed":1,"failed":0,"timed_out":1})
                            self.assertEqual(check.call_count,2)
                        finally:
                            release.set()

    async def test_metrics_missing_disables_readiness_and_no_leak(self):
        with TemporaryDirectory() as tmp:
            store=NativeReadinessMetrics(Path(tmp)/"metrics.sqlite")
            dep=self.deployment()
            app=self.app(dep,metrics=store)
            with patch.object(dep,"verify_runtime",create=True,return_value={"verified":True}):
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example") as c:
                        store.path.unlink()
                        self.assertEqual((await c.get("/readyz")).status_code,503)
                        metrics=await c.get("/ops/readiness-metrics")
                        self.assertEqual(metrics.status_code,503)
                        self.assertEqual(metrics.json(),{"status":"unavailable"})
                        self.assertEqual((await c.get("/work")).status_code,503)

    async def test_startup_failure_and_opt_out(self):
        dep=self.deployment()
        app=self.app(dep)
        with patch.object(dep,"verify_runtime",create=True,side_effect=RuntimeError("private")):
            with self.assertRaises(DeploymentError):
                async with app.router.lifespan_context(app):
                    self.fail("startup must not succeed")
        with patch.object(dep,"verify_runtime",create=True,return_value={"verified":True}):
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example") as c:
                    self.assertEqual((await c.get("/ops/readiness-metrics")).status_code,404)
                    self.assertEqual((await c.get("/readyz")).status_code,200)

    async def test_periodic_probe_metrics_without_request_trigger(self):
        with TemporaryDirectory() as tmp:
            store=NativeReadinessMetrics(Path(tmp)/"metrics.sqlite")
            dep=self.deployment()
            app=self.app(dep,metrics=store,monitor_interval=1,probe_deadline=1)
            with patch.object(dep,"verify_runtime",create=True,side_effect=[
                    {"verified":True},RuntimeError("private")]) as verify:
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://private.example") as c:
                        self.assertEqual((await c.get("/readyz")).status_code,200)
                        async def wait_until_failed():
                            while store.snapshot()["probe_outcomes"]["failed"]!=1:
                                await asyncio.sleep(0.02)
                        await asyncio.wait_for(wait_until_failed(),timeout=5)
                        self.assertEqual((await c.get("/readyz")).status_code,503)
                        self.assertEqual((await c.get("/livez")).status_code,200)
                        self.assertEqual(verify.call_count,2)
