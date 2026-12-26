"""Native human action review through the SQL-shaped credential broker fixture."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore
from platform_core.postgres_action_api import create_postgres_action_app
from platform_core.postgres_api import NativeHumanBindings
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
import test_postgres_credential_broker as broker_fixture


class ActionReviewTests(unittest.IsolatedAsyncioTestCase):
    make_service = broker_fixture.BrokerTests.make_service
    submit = broker_fixture.BrokerTests.submit

    def setUp(self):
        broker_fixture.BrokerTests.setUp(self)

    async def asyncSetUp(self):
        async def inline(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        p = patch("asyncio.to_thread", side_effect=inline)
        p.start()
        self.addCleanup(p.stop)
        execute = self.f.execute

        def dialect(sql, args=()):
            if sql == "SELECT pg_catalog.to_regnamespace(%s)":
                return self.f.db.execute("SELECT NULL")
            return execute(sql, args)
        self.f.execute = dialect
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        audit = ContextStore(Path(tmp.name) / "audit.sqlite")
        issuer = "https://issuer.example"
        self.claims = {"active": True, "iss": issuer, "sub": "reviewer", "aud": "action",
            "scope": "platform.access action.read action.approve", "token_type": "Bearer", "exp": time.time()+3600}
        claims = self.claims

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()

        verifier = TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect", client_id="fixture",
            client_secret="fixture", issuer=issuer, audience="action", required_scope="platform.access"),
            transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=Stream())))
        bindings = NativeHumanBindings({(issuer,"reviewer"):self.r,(issuer,"writer"):self.a})
        app = create_postgres_action_app(self.db,self.service._handlers,self.providers,bindings,verifier,
                                        audit_store=audit,browser_port=8770)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://127.0.0.1:8770")
        self.addAsyncCleanup(self.client.aclose)
        self.path = "/v1/action-review/projects/p/actions/"+self.aid
        self.auth = {"Authorization":"Bearer fixture"}
        self.origin = self.auth | {"Origin":"https://127.0.0.1:8770"}
        self.body = {"worker":"worker","approval_binding":self.approval,"approved":True,"consent":True}

    async def request(self, method, path, code, body=None, headers=None):
        response = await self.client.request(method,path,json=body,headers=self.auth if headers is None else headers)
        self.assertEqual(response.status_code,code,response.text)
        self.assertEqual(response.headers["cache-control"],"no-store")
        return response

    async def test_review_bound_decision_no_execution(self):
        record = (await self.request("GET",self.path,200)).json()
        self.assertEqual(record["status"],"approval")
        self.assertEqual(record["payload"],self.action["payload"])
        preview = (await self.request("POST",self.path+"/preview",200,{"worker":"worker"},self.origin)).json()
        self.assertEqual(preview["approval_binding"],self.approval)
        self.assertEqual(preview["action"]["config_digest"],self.action["config_digest"])
        self.assertEqual(preview["validity_seconds"],600)
        self.assertNotIn("reference",preview["action"])
        for changes in ({"consent":False},{"consent":"true"},{"approved":"true"},{"extra":1},{"approval_binding":"invalid"}):
            await self.request("POST",self.path+"/decision",422,self.body|changes,self.origin)
        await self.request("POST",self.path+"/decision",409,self.body|{"worker":"worker2"},self.origin)
        await self.request("POST",self.path+"/decision",200,self.body,self.origin)
        self.assertEqual((await self.request("GET",self.path,200)).json()["status"],"approved")
        await self.request("POST",self.path+"/preview",409,{"worker":"worker"},self.origin)
        await self.request("POST",self.path+"/decision",409,self.body,self.origin)
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(self.effects,[])

    async def test_boundary_roles_and_rejection(self):
        for asset in ("/action-review","/action-review-assets/review.js","/action-review-assets/review.css"):
            response = await self.request("GET",asset,200,headers={})
            self.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
        await self.request("GET",self.path,401,headers={})
        await self.request("GET",self.path,403,headers=self.auth|{"Host":"evil.example"})
        await self.request("GET",self.path,403,headers=self.auth|{"Sec-Fetch-Site":"cross-site"})
        await self.request("POST",self.path+"/decision",403,self.body,self.auth)
        await self.request("POST",self.path+"/decision",403,self.body,self.auth|{"Origin":"https://evil.example"})
        await self.request("GET",self.path.replace("/p/","/other/"),404)
        self.claims["scope"]="platform.access action.read"
        await self.request("POST",self.path+"/preview",403,{"worker":"worker"},self.origin)
        self.claims["scope"]="platform.access action.read action.approve"
        self.claims["sub"]="writer"
        await self.request("POST",self.path+"/preview",404,{"worker":"worker"},self.origin)
        self.claims["sub"]="reviewer"
        await self.request("POST",self.path+"/decision",200,self.body|{"approved":False},self.origin)
        self.assertEqual((await self.request("GET",self.path,200)).json()["status"],"rejected")
        for route in ("run","recover","reconcile"):
            await self.request("POST",self.path+"/"+route,404,{},self.origin)
        self.assertEqual(self.provider.calls,0)
