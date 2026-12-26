"""Read-only role, fixed assets and safe browser request contract."""
import unittest

from platform_core.postgres_management_dashboard import _HTML,_CSS,_JS,_CSP,_DashboardDatabase
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_runtime_role import ManagementDashboardRuntimeRole, RuntimeRoleError
from platform_core.context_store import Principal


class ManagementDashboardTests(unittest.TestCase):
    def test_read_only_role(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        tables,sequence=ManagementDashboardRuntimeRole(db,"dashboard")._profile(18)
        self.assertTrue(all(p in ((),("SELECT",)) for p in tables.values()))
        self.assertEqual(sequence,())
        for name in ("context_revisions","artifacts","handoffs","knowledge_revisions","connector_credentials"):
            self.assertEqual(tables[name],())
        with self.assertRaises(RuntimeRoleError):
            ManagementDashboardRuntimeRole(db,"dashboard")._profile(17)
        guard=_DashboardDatabase(db,Principal("tenant","user"))
        with self.assertRaises(PersistenceError):
            with guard.transaction():
                self.fail("unexpected write transaction")
        with self.assertRaises(PersistenceError):
            with guard.transaction(read_only=True,migration=True):
                self.fail("unexpected migration")

    def test_static_asset_contract(self):
        self.assertIn('type="password"',_HTML)
        self.assertIn('src="/dashboard-assets/dashboard.js"',_HTML)
        self.assertIn("textContent",_JS)
        for unsafe in ("innerHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(unsafe,_JS)
        self.assertIn('method:"GET"',_JS)
        self.assertIn('credentials:"omit"',_JS)
        self.assertIn("frame-ancestors 'none'",_CSP)
        self.assertIn("form-action 'none'",_CSP)
        self.assertIn("connect-src 'self'",_CSP)



class OperationsDashboardTests(unittest.IsolatedAsyncioTestCase):
    async def test_opt_in_scope_read_only_live_gate_and_snapshot_failure(self):
        from contextlib import contextmanager
        from pathlib import Path
        import json
        import tempfile
        import time
        import httpx
        from platform_core.context_store import ContextStore
        from platform_core.native_health_monitor import SERVICES
        from platform_core.native_monitor_snapshot import MonitorSnapshot
        from platform_core.postgres_api import NativeHumanBindings
        from platform_core.postgres_management_dashboard import create_postgres_management_dashboard_app
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier

        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            path=root/"snapshot"
            snapshot={"inventory_version":2,"failure_threshold":2,"checked_at":int(time.time()),
                      "services":{name:{"status":"ready","latency_ms":1,"samples":1,
                         "successful_samples":1,"consecutive_failures":0,"alert_active":False} for name in SERVICES}}
            path.write_text(json.dumps(snapshot))
            path.chmod(0o600)
            operator=Principal("tenant","operator")
            other=Principal("other","other")
            issuer="https://issuer.example"
            bindings=NativeHumanBindings({(issuer,"operator"):operator,(issuer,"limited"):operator,
                                          (issuer,"other"):other})
            class Stream(httpx.AsyncByteStream):
                def __init__(self,body): self.body=json.dumps(body).encode()
                async def __aiter__(self): yield self.body
            def introspect(request):
                from urllib.parse import parse_qs
                subject=parse_qs(request.content.decode())["token"][0]
                return httpx.Response(200,stream=Stream({"active":True,"iss":issuer,"sub":subject,"aud":"dashboard",
                    "scope":"platform.access dashboard.read project.manage"+
                        (" dashboard.operations.read" if subject!="limited" else ""),
                    "token_type":"Bearer","exp":time.time()+120}))
            verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
                client_secret="fixture",issuer=issuer,audience="dashboard",required_scope="platform.access"),
                transport=httpx.MockTransport(introspect))
            db=PostgresDatabase(PostgresTarget("fixture","dashboard"),lambda:None)
            suspended=False
            calls=[]
            class Cursor:
                def __init__(self,row): self.row=row
                def fetchone(self): return self.row
            class Connection:
                def execute(self,sql,args):
                    calls.append(sql)
                    if "to_regnamespace" in sql: return Cursor((None,))
                    if "principal_attributes" in sql: return Cursor(("human",))
                    if "principal_suspensions" in sql: return Cursor((1,) if suspended else None)
                    raise AssertionError("Unexpected database access")
            @contextmanager
            def transaction(*,read_only=False):
                self.assertTrue(read_only)
                yield Connection()
            db.transaction=transaction
            kwargs=dict(audit_store=ContextStore(root/"audit.sqlite"),administrators=frozenset((operator,other)),port=8765)
            unconfigured=create_postgres_management_dashboard_app(db,bindings,verifier,**kwargs)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=unconfigured),base_url="https://127.0.0.1:8765") as client:
                self.assertEqual((await client.get("/v1/dashboard/operations")).status_code,404)
            app=create_postgres_management_dashboard_app(db,bindings,verifier,**kwargs,
                monitor_snapshot=MonitorSnapshot(path),monitor_operators=frozenset((operator,)))
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://127.0.0.1:8765") as client:
                route="/v1/dashboard/operations"
                async def get(subject,status):
                    response=await client.get(route,headers={"Authorization":"Bearer "+subject})
                    self.assertEqual(response.status_code,status,response.text)
                    return response.json()
                await get("limited",403)
                await get("other",404)
                self.assertEqual(calls,[])
                report=await get("operator",200)
                self.assertTrue(report["all_ready"])
                self.assertEqual(len(report["services"]),17)
                self.assertEqual(len(calls),3)
                self.assertEqual((await client.post(route)).status_code,405)
                self.assertEqual((await client.get(route,headers={"Origin":"https://elsewhere.example"})).status_code,403)
                suspended=True
                await get("operator",404)
                suspended=False
                path.write_text("{}")
                await get("operator",503)
