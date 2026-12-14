"""Fixed MCP profiles, canonical resource and Starlette readiness lifecycle."""
from contextlib import asynccontextmanager
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from platform_core.native_deployment import DeploymentError, NativeDeployment, NativeEndpoint, guard_native_listener
from platform_core.native_mcp_service import load_config, prepare, _HealthHost
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget


class MCPServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.obj={"version":1,"port":8778,"database":"fixture","host":"db.example","db_port":5432,
            "db_ca":self.file("db-ca"),"roles":{name:{"role":name+"_role","password_file":self.file(name)}
                for name in ("context","document","knowledge","promotion","semantic","organization")},
            "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
            "client_id":"fixture","client_secret_file":self.file("oauth"),"audience":"https://127.0.0.1:8778/mcp",
            "identities":[{"subject":"subject","tenant":"tenant","user":"user"}],
            "certificate":self.file("cert"),"key":self.file("key"),"audit_path":self.file("audit"),
            "monitor_interval":5,"embedding":{"model":"fixture:tag","digest":"a"*64}}

    def file(self,name,body="fixture"):
        p=self.root/name
        p.write_text(body)
        p.chmod(0o600)
        return str(p)

    def load(self,worker=False):
        return load_config(self.file("config.json",json.dumps(self.obj)),worker=worker)

    def test_fixed_roles_resource_and_embedding(self):
        human=self.load()
        self.assertEqual(human.verifier.config.required_scope,"mcp")
        self.assertEqual(human.embedding,("fixture:tag","a"*64))
        with self.assertRaises(DeploymentError):
            prepare(human,worker=True)
        self.obj["audience"]="https://outside.example/mcp"
        with self.assertRaises(DeploymentError):
            self.load()
        self.obj["audience"]="https://127.0.0.1:8778/mcp"
        self.obj["embedding"]["endpoint"]="https://outside.example"
        with self.assertRaises(DeploymentError):
            self.load()
        del self.obj["embedding"]["endpoint"]
        self.obj["client_ca"]=self.file("client-ca")
        with self.assertRaises(DeploymentError):
            self.load(True)
        self.obj["roles"]["ingest"]={"role":"ingest_role","password_file":self.file("ingest")}
        worker=self.load(True)
        self.assertEqual(len(worker.roles),7)
        with self.assertRaises(DeploymentError):
            prepare(worker,worker=False)

    async def test_starlette_lifespan_and_probe_host(self):
        events=[]
        @asynccontextmanager
        async def lifecycle(app):
            events.append("started")
            try:
                yield
            finally:
                events.append("stopped")
        async def resource(request):
            return JSONResponse({"ok":True})
        app=Starlette(routes=[Route("/mcp",resource)],lifespan=lifecycle)
        deployment=NativeDeployment(NativeEndpoint("db.example"),{
            "context":PostgresDatabase(PostgresTarget("fixture","context"),lambda:None)})
        guard_native_listener(app,deployment)
        app.add_middleware(_HealthHost,host="127.0.0.1:8778")
        with patch.object(deployment,"verify_runtime",return_value={"verified":True}):
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                        base_url="https://127.0.0.1:8778") as client:
                    self.assertEqual((await client.get("/readyz")).status_code,200)
                    self.assertEqual((await client.get("/readyz",headers={"Host":"wrong.example"})).status_code,403)
                    self.assertEqual((await client.get("/readyz",headers={"Origin":"https://outside.example"})).status_code,403)
                    self.assertEqual((await client.get("/mcp")).status_code,200)
                    with patch.object(deployment,"verify_runtime",side_effect=DeploymentError("private")):
                        self.assertEqual((await client.get("/readyz")).status_code,503)
                    self.assertEqual((await client.get("/mcp")).status_code,503)
        self.assertEqual(events,["started","stopped"])
