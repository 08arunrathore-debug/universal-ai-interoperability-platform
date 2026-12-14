"""Read-only production deployment checks; no live external endpoints."""
import unittest
import asyncio
from unittest.mock import Mock, patch

import httpx
from fastapi import FastAPI

from platform_core.native_deployment import NativeDeployment, NativeEndpoint, DeploymentError, guard_native_listener
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError


def db(role):
    return PostgresDatabase(PostgresTarget("fixture",role),lambda:None)


class DeploymentTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.endpoint=NativeEndpoint("db.example")
        self.deployment=NativeDeployment(self.endpoint,{"context":db("context")})

    def test_fixed_roles_and_transport(self):
        with self.assertRaises(ValueError):
            NativeDeployment(self.endpoint,{"context":db("same"),"document":db("same")})
        with self.assertRaises(ValueError):
            NativeDeployment(self.endpoint,{"arbitrary":db("other")})
        with self.assertRaises(ValueError):
            NativeEndpoint("db.example,other.example")
        conn=Mock()
        conn.info.host="db.example"
        conn.info.port=5432
        conn.info.get_parameters.return_value={"sslmode":"verify-full","sslrootcert":"/private/ca.pem"}
        conn.execute.return_value.fetchone.return_value=(True,"TLSv1.3")
        self.endpoint.check(conn)
        for params in ({"sslmode":"require","sslrootcert":"/private/ca.pem"},
                       {"sslmode":"verify-full"}):
            conn.info.get_parameters.return_value=params
            with self.assertRaises(DeploymentError):
                self.endpoint.check(conn)
        conn.info.get_parameters.return_value={"sslmode":"verify-full","sslrootcert":"/private/ca.pem","hostaddr":"127.0.0.1"}
        conn.info.hostaddr="127.0.0.1"
        self.endpoint.check(conn)
        conn.info.hostaddr="127.0.0.2"
        with self.assertRaises(DeploymentError):
            self.endpoint.check(conn)
        conn.info.host="127.0.0.2"
        with self.assertRaises(DeploymentError):
            NativeEndpoint("127.0.0.2").check(conn)
        conn.info.host="db.example"
        conn.info.get_parameters.return_value={"sslmode":"verify-full","sslrootcert":"/private/ca.pem"}
        conn.execute.return_value.fetchone.return_value=(False,None)
        with self.assertRaises(DeploymentError):
            self.endpoint.check(conn)

    def test_runtime_only_profile_cannot_grant(self):
        target=db("context")
        role=ContextRuntimeRole(target,"context",runtime_only=True)
        with self.assertRaises(RuntimeRoleError):
            role.configure(execute=True)
        with self.assertRaises(ValueError):
            ContextRuntimeRole(target,"other",runtime_only=True)

    async def test_startup_and_readiness_latch(self):
        app=FastAPI()
        @app.get("/resource")
        async def resource(): return {"ok":True}
        guard_native_listener(app,self.deployment)
        with self.assertRaises(ValueError):
            guard_native_listener(app,self.deployment)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://fixture.example") as client:
            self.assertEqual((await client.get("/resource")).status_code,503)
            with patch.object(self.deployment,"verify_runtime",side_effect=DeploymentError("private failure")):
                with self.assertRaisesRegex(DeploymentError,"startup preflight failed"):
                    async with app.router.lifespan_context(app):
                        self.fail("startup must fail")
            self.assertEqual((await client.get("/readyz")).status_code,503)
            with patch.object(self.deployment,"verify_runtime",return_value={"verified":True}):
                async with app.router.lifespan_context(app):
                    self.assertEqual((await client.get("/resource")).status_code,200)
                    self.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                    with patch.object(self.deployment,"verify_runtime",side_effect=DeploymentError("private failure")):
                        response=await client.get("/readyz")
                        self.assertEqual(response.status_code,503)
                        self.assertEqual(response.json(),{"status":"not-ready"})
                        self.assertEqual(response.headers["cache-control"],"no-store")
                    self.assertEqual((await client.get("/resource")).status_code,503)
                    self.assertEqual((await client.get("/readyz")).status_code,503)
            self.assertEqual((await client.get("/resource")).status_code,503)

    async def test_periodic_probe_latches_without_external_probe(self):
        app=FastAPI()
        @app.get("/resource")
        async def resource(): return {"ok":True}
        guard_native_listener(app,self.deployment,monitor_interval=1,probe_deadline=5)
        with patch.object(self.deployment,"verify_runtime",side_effect=[
                {"verified":True},DeploymentError("private failure")]) as probe:
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                        base_url="https://fixture.example") as client:
                    self.assertEqual((await client.get("/readyz")).status_code,200)
                    self.assertEqual(probe.call_count,1)
                    for _ in range(50):
                        await asyncio.sleep(.1)
                        response=await client.get("/resource")
                        if response.status_code==503:
                            break
                    self.assertEqual(response.status_code,503)
                    self.assertEqual(probe.call_count,2)
                    self.assertEqual((await client.get("/readyz")).json(),{"status":"not-ready"})
            self.assertEqual(probe.call_count,2)
