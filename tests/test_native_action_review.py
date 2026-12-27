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

    async def test_bounded_inventory_current_visibility_and_state(self):
        root="/v1/action-review/projects/p/actions"
        native="/v1/projects/p/actions"
        third=self.actions.submit(self.a,"p","fixture",{"message":"4111 1111 1111 1111"},"third")["action_id"]
        visible=sorted([self.ident,self.aid,third])
        self.claims["scope"]="platform.access action.read"
        items=[]
        cursor=None
        for expected in visible:
            route=root+"?limit=1"+("&after="+cursor if cursor else "")
            page=(await self.request("GET",route,200)).json()
            self.assertEqual(len(page["items"]),1)
            row=page["items"][0]
            self.assertEqual(set(row),{"action_id","kind","created_at","status"})
            self.assertEqual(row["action_id"],expected)
            self.assertEqual(row["status"],"approval")
            items.append(row)
            cursor=page["next_cursor"]
            self.assertEqual(cursor,expected if expected!=visible[-1] else None)
        self.assertEqual((await self.request("GET",native,200)).json()["items"],items)
        for route in (root+"?limit=0",root+"?limit=51",root+"?after=",root+"?limit=1&after="+("a"*129)):
            await self.request("GET",route,422)
        await self.request("GET",root,401,headers={})
        await self.request("GET",root,403,headers=self.auth|{"Origin":"https://elsewhere.example"})
        await self.request("GET",root.replace("/p/","/other/"),404)
        self.claims["scope"]="platform.access"
        await self.request("GET",root,403)
        self.claims["scope"]="platform.access action.read"
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','action',?,3)",(self.ident,))
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        filtered=(await self.request("GET",root+"?limit=1",200)).json()
        self.assertEqual([r["action_id"] for r in filtered["items"]],[self.aid])
        self.assertIsNone(filtered["next_cursor"])
        await self.request("GET",root+"/"+third,404)
        self.f.db.execute("DELETE FROM uai_persistence.document_labels")
        self.f.db.execute("DELETE FROM uai_persistence.project_dlp_policies")
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES (?,?)",
                          (self.r.tenant_id,self.r.user_id))
        await self.request("GET",root,404)
        self.f.db.execute("DELETE FROM uai_persistence.principal_suspensions")
        with patch("platform_core.postgres_approved_actions.MAX_ACTION_SCAN",1):
            await self.request("GET",root,503)
        self.claims["scope"]="platform.access action.read action.approve"
        await self.request("POST",self.path+"/decision",200,self.body,self.origin)
        def status(page):
            return next(r["status"] for r in page["items"] if r["action_id"]==self.aid)
        self.assertEqual(status((await self.request("GET",root,200)).json()),"approved")
        self.service._start(self.w,"p",self.aid,self.approval)
        self.assertEqual(status((await self.request("GET",root,200)).json()),"running")
        self.now+=61
        self.assertEqual(status((await self.request("GET",root,200)).json()),"expired")
        self.service.recover_expired(self.r,"p",self.aid,consent=True)
        self.service.reconcile(self.r,"p",self.aid,finding="reported_not_applied",evidence="operator observation",consent=True)
        final=(await self.request("GET",root,200)).json()
        self.assertEqual(status(final),"unknown")
        self.assertNotIn("operator observation",str(final))
        self.f.db.execute("UPDATE uai_persistence.external_action_requests SET binding='corrupt' WHERE action_id=?",(self.aid,))
        await self.request("GET",root,500)
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(self.effects,[])

    async def test_recovery_review_consent_and_no_replay(self):
        path=self.path.replace("/action-review/","/action-recovery/")
        self.claims["scope"]="platform.access action.read action.approve action.manage"
        body={"operation":"recover"}
        for asset in ("/action-recovery","/action-recovery-assets/recovery.js","/action-recovery-assets/recovery.css"):
            response=await self.request("GET",asset,200,headers={})
            self.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
        await self.request("POST",path+"/preview",403,body,self.auth)
        await self.request("POST",path+"/preview",403,body,self.origin|{"Host":"bad.example"})
        await self.request("POST",path+"/preview",401,body,{"Origin":self.origin["Origin"]})
        await self.request("POST",path+"/preview",409,body,self.origin)
        await self.request("POST",self.path+"/decision",200,self.body,self.origin)
        await self.request("POST",path+"/preview",409,body,self.origin)
        self.service._start(self.w,"p",self.aid,self.approval)
        await self.request("POST",path+"/preview",409,body,self.origin)
        self.now+=61
        review=(await self.request("POST",path+"/preview",200,body,self.origin)).json()
        self.assertEqual(review["status"],"expired")
        self.assertFalse(review["provider_verified"])
        self.assertFalse(review["dispatch_enabled"])
        self.assertNotIn(self.approval,str(review))
        confirm=body|{"review_digest":review["review_digest"],"consent":True}
        for changes,code in (({"consent":False},422),({"consent":"true"},422),
                             ({"review_digest":"invalid"},422),({"review_digest":"sha256:"+"0"*64},409),
                             ({"finding":"reported_applied"},422),({"extra":1},422)):
            await self.request("POST",path+"/confirm",code,confirm|changes,self.origin)
        self.claims["scope"]="platform.access action.read"
        await self.request("POST",path+"/confirm",403,confirm,self.origin)
        self.claims["scope"]="platform.access action.read action.manage"
        self.claims["sub"]="writer"
        await self.request("POST",path+"/confirm",409,confirm,self.origin)
        self.claims["sub"]="reviewer"
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','action',?,3)",(self.aid,))
        await self.request("POST",path+"/confirm",404,confirm,self.origin)
        self.f.db.execute("DELETE FROM uai_persistence.document_labels")
        result=(await self.request("POST",path+"/confirm",200,confirm,self.origin)).json()
        self.assertEqual(result["status"],"unknown")
        self.assertFalse(result["provider_verified"])
        await self.request("POST",path+"/confirm",409,confirm,self.origin)
        reconciliation={"operation":"reconcile","finding":"reported_not_applied","evidence":"operator observation <script>"}
        preview=(await self.request("POST",path+"/preview",200,reconciliation,self.origin)).json()
        self.assertEqual(preview["evidence"],reconciliation["evidence"])
        self.assertEqual(preview["status"],"unknown")
        self.assertNotIn(self.approval,str(preview))
        confirm=reconciliation|{"review_digest":preview["review_digest"],"consent":True}
        await self.request("POST",path+"/confirm",409,confirm|{"evidence":"changed"},self.origin)
        await self.request("POST",path+"/confirm",409,confirm|{"finding":"reported_applied"},self.origin)
        await self.request("POST",path+"/preview",422,reconciliation|{"evidence":"é"*2049},self.origin)
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        await self.request("POST",path+"/preview",404,reconciliation|{"evidence":"4111 1111 1111 1111"},self.origin)
        result=(await self.request("POST",path+"/confirm",200,confirm,self.origin)).json()
        self.assertEqual(result["finding"],reconciliation["finding"])
        self.assertFalse(result["dispatch_enabled"])
        await self.request("POST",path+"/confirm",409,confirm,self.origin)
        state=(await self.request("GET",self.path,200)).json()
        self.assertEqual(state["status"],"unknown")
        self.assertEqual(state["reconciliation"]["evidence"],reconciliation["evidence"])
        self.assertFalse(state["reconciliation"]["provider_verified"])
        self.assertEqual(self.provider.calls,0)
        self.assertEqual(self.effects,[])
