"""Actual SDK and ASGI adapters with synthetic, separately bound identities."""
from contextlib import AsyncExitStack
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from urllib.parse import parse_qs

import httpx
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from platform_core.access_policy import AccessPolicy
from platform_core.api import create_app
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.identity_map import IdentityMap
from platform_core.knowledge_store import KnowledgeStore
from platform_core.remote_mcp import create_remote_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


class Stream(httpx.AsyncByteStream):
    def __init__(self, body): self.body = body
    async def __aiter__(self): yield self.body


class KnowledgeTransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"hub.sqlite"
        self.store = ContextStore(self.path)
        self.path.chmod(0o600)
        self.store.provision_project("tenant","project")
        policy = AccessPolicy(self.store)
        self.identities = IdentityMap(self.store)
        for user, kind in (("owner","human"),("a","service"),("b","service")):
            self.store.set_membership("tenant","project",user,"writer")
            policy.set_subject("tenant",user,clearance="internal",subject_type=kind)
            self.identities.provision("https://issuer.example",user,"tenant",user)
        self.a, self.b = Principal("tenant","a"), Principal("tenant","b")
        apps = ApplicationRegistry(self.store)
        kb = self.kb = KnowledgeStore(self.store)
        self.private = {}
        for actor in (self.a,self.b):
            app = apps.register(Principal("tenant","owner"),"project",actor.user_id,"other","stdio")
            self.private[actor.user_id] = kb.provision("tenant","project",classification="internal",
                    application_id=app["application_id"],service_principal=actor.user_id)
        self.shared = kb.provision("tenant","project",classification="internal")
        kb.set_grant("tenant","project",self.shared,"a","writer",expected_revision=0)
        kb.set_grant("tenant","project",self.shared,"b","viewer",expected_revision=0)
        self.tokens = {"a":("a","base knowledge.read knowledge.write"),
                       "b":("b","base knowledge.read knowledge.write"),
                       "read":("a","base knowledge.read"),"none":("a","base context.read")}
        self.secret = kb.publish(self.a,"project",self.private["a"],"Private title","Private finding","private")
        self.shared_entry = kb.publish(self.a,"project",self.shared,"Shared title","Common finding","shared")

    def verifier(self, audience):
        def introspect(request):
            token = parse_qs(request.content.decode())["token"][0]
            user,scope = self.tokens[token]
            body = {"active":True,"iss":"https://issuer.example","sub":user,"aud":audience,
                    "scope":scope,"token_type":"Bearer","exp":time.time()+3600}
            return httpx.Response(200,stream=Stream(json.dumps(body).encode()))
        return TokenVerifier(IntrospectionConfig(endpoint="https://issuer.example/introspect",
            client_id="client",client_secret="secret",issuer="https://issuer.example",
            audience=audience,required_scope="base"),transport=httpx.MockTransport(introspect))

    def test_store_pagination_latest_only_and_revocation(self):
        ns = self.private["a"]
        for i in range(3):
            self.kb.publish(self.a,"project",ns,"Marker","Needle "+str(i),"key-"+str(i))
        page = self.kb.search(self.a,"project",ns,"NEEDLE",limit=2)
        self.assertEqual(len(page["items"]),2)
        self.assertTrue(all("content" not in item for item in page["items"]))
        second = self.kb.search(self.a,"project",ns,"needle",limit=2,after=page["next_cursor"])
        self.assertEqual(len(second["items"]),1)
        self.assertIsNone(second["next_cursor"])
        ident = self.secret["knowledge_id"]
        self.kb.publish(self.a,"project",ns,"Revised","Different","rev",knowledge_id=ident,expected_version=1)
        self.assertEqual(self.kb.search(self.a,"project",ns,"Private")["items"],[])
        history = self.kb.history(self.a,"project",ns,ident,limit=1)
        self.assertEqual(history["next_cursor"],1)
        self.assertEqual(self.kb.history(self.a,"project",ns,ident,after=1)["items"][0]["version"],2)
        self.assertEqual({n["namespace_id"] for n in self.kb.namespaces(self.b,"project")["items"]},
                         {self.private["b"],self.shared})
        with self.assertRaises(AccessDenied):
            self.kb.search(self.b,"project",ns,"Needle")
        self.kb.set_grant("tenant","project",self.shared,"b",None,expected_revision=1)
        self.assertEqual([n["namespace_id"] for n in self.kb.namespaces(self.b,"project")["items"]],
                         [self.private["b"]])

    async def test_http_scopes_isolation_history_and_validation(self):
        app = create_app(self.store,self.identities,self.verifier("https://api.example"))
        root = "/v1/projects/project/knowledge"
        ns = root+"/"+self.private["a"]
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://api.example") as c:
            def h(token): return {"Authorization":"Bearer "+token}
            self.assertEqual((await c.get(root,headers=h("none"))).status_code,403)
            result = await c.get(root,headers=h("b"))
            self.assertEqual({n["namespace_id"] for n in result.json()["items"]},{self.shared,self.private["b"]})
            self.assertEqual((await c.post(ns+"/search",json={"query":"Private"},headers=h("b"))).status_code,404)
            body = {"title":"New","content":"Synthetic result","request_key":"http"}
            self.assertEqual((await c.post(ns+"/items",json=body,headers=h("read"))).status_code,403)
            created = await c.post(ns+"/items",json=body,headers=h("a"))
            self.assertEqual(created.status_code,201,created.text)
            item = ns+"/items/"+created.json()["knowledge_id"]
            updated = await c.put(item,json={**body,"request_key":"update","expected_version":1},headers=h("a"))
            self.assertEqual(updated.json()["version"],2)
            self.assertEqual((await c.get(item+"/history",headers=h("a"))).json()["items"][0]["version"],1)
            self.assertEqual((await c.get(item,headers=h("b"))).status_code,404)
            rejected = await c.put(item,json={**body,"expected_version":"secret-bad-input"},headers=h("a"))
            self.assertEqual(rejected.status_code,422)
            self.assertNotIn("secret-bad-input",rejected.text)
            self.store.set_membership("tenant","project","a",None)
            self.assertEqual((await c.get(item,headers=h("a"))).status_code,404)

    async def test_stdio_independent_identities(self):
        async with AsyncExitStack() as stack:
            clients = {}
            for user in ("a","b"):
                params = StdioServerParameters(command=sys.executable,args=["-m","platform_core.mcp_server",
                    "--db",str(self.path),"--tenant","tenant","--project","project","--user",user],
                    cwd=Path(__file__).resolve().parents[1])
                read,write = await stack.enter_async_context(stdio_client(params))
                client = await stack.enter_async_context(ClientSession(read,write))
                await client.initialize()
                clients[user] = client
            async def call(user,name,args):
                return await clients[user].call_tool(name,args)
            listing = await call("b","knowledge_namespaces",{})
            self.assertEqual({n["namespace_id"] for n in listing.structuredContent["items"]},
                             {self.shared,self.private["b"]})
            self.assertTrue((await call("b","knowledge_get",{"namespace_id":self.private["a"],
                              "knowledge_id":self.secret["knowledge_id"]})).isError)
            self.assertFalse((await call("b","knowledge_get",{"namespace_id":self.shared,
                              "knowledge_id":self.shared_entry["knowledge_id"]})).isError)
            data = {"namespace_id":self.private["a"],"title":"Local","content":"Fixture","request_key":"stdio"}
            item = await call("a","knowledge_publish",data)
            self.assertFalse(item.isError,item)
            updated = await call("a","knowledge_update",{**data,"knowledge_id":item.structuredContent["knowledge_id"],
                                      "request_key":"stdio-update","expected_version":1})
            self.assertEqual(updated.structuredContent["version"],2)
            self.assertTrue((await call("b","knowledge_publish",{**data,"namespace_id":self.shared})).isError)
            self.store.set_membership("tenant","project","a",None)
            self.assertTrue((await call("a","knowledge_namespaces",{})).isError)

    async def test_remote_sdk_scope_and_identity_switch(self):
        app = create_remote_app(self.store,self.identities,self.verifier("https://mcp.example/mcp"),
            allowed_hosts=["mcp.example"],allowed_origins=[],resource_url="https://mcp.example/mcp",
            issuer_url="https://issuer.example")
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://mcp.example",
                    headers={"Authorization":"Bearer a"}) as http:
                async with streamable_http_client("https://mcp.example/mcp",http_client=http) as (r,w,_):
                    async with ClientSession(r,w) as client:
                        await client.initialize()
                        args = {"project_id":"project","namespace_id":self.private["a"],
                                "knowledge_id":self.secret["knowledge_id"]}
                        own = await client.call_tool("knowledge_get",args)
                        self.assertEqual(own.structuredContent["content"],"Private finding")
                        http.headers["Authorization"]="Bearer b"
                        self.assertTrue((await client.call_tool("knowledge_get",args)).isError)
                        search = await client.call_tool("knowledge_search",{"project_id":"project",
                            "namespace_id":self.shared,"query":"Common"})
                        self.assertEqual(search.structuredContent["items"][0]["knowledge_id"],self.shared_entry["knowledge_id"])
                        http.headers["Authorization"]="Bearer read"
                        denied = await http.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/call",
                            "params":{"name":"knowledge_publish","arguments":{"project_id":"project",
                                "namespace_id":self.private["a"],"title":"No","content":"No","request_key":"no"}}},
                            headers={"Accept":"application/json, text/event-stream"})
                        self.assertEqual(denied.status_code,403)
                        self.assertIn("knowledge.write",denied.headers["www-authenticate"])
                        self.identities.revoke("https://issuer.example","a")
                        response = await http.post("/mcp",json={"jsonrpc":"2.0","id":2,"method":"tools/call",
                            "params":{"name":"knowledge_get","arguments":args}},
                            headers={"Accept":"application/json, text/event-stream"})
                        self.assertEqual(response.status_code,403)

    async def test_semantic_http_explicit_configuration_and_scopes(self):
        from platform_core.knowledge_semantic import KnowledgeSemantic
        class Fixture:
            fingerprint = "transport-test"
            def embed(self,texts): return [[1,0] for _ in texts]
        memory=KnowledgeSemantic(self.store,Fixture())
        app=create_app(self.store,self.identities,self.verifier("https://api.example"),knowledge_memory=memory)
        ns="/v1/projects/project/knowledge/"+self.private["a"]
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://api.example") as c:
            def h(token): return {"Authorization":"Bearer "+token}
            path=ns+"/semantic-index/"+self.secret["knowledge_id"]
            self.assertEqual((await c.post(path,headers=h("read"))).status_code,403)
            indexed=await c.post(path,headers=h("a"))
            self.assertEqual(indexed.status_code,200,indexed.text)
            found=await c.post(ns+"/semantic-search",json={"query":"finding"},headers=h("a"))
            self.assertEqual(found.status_code,200,found.text)
            self.assertEqual(found.json()["items"][0]["knowledge_id"],self.secret["knowledge_id"])
            self.assertEqual((await c.post(ns+"/semantic-search",json={"query":"finding"},headers=h("b"))).status_code,404)

    async def test_dashboard_browse_import_review_and_expiry(self):
        self.tokens["a"]=("a","base knowledge.read knowledge.write knowledge.ingest knowledge.share")
        self.tokens["owner"]=("owner","base knowledge.read knowledge.write knowledge.approve")
        self.tokens["fake-review"]=("b","base knowledge.read knowledge.write knowledge.approve")
        self.tokens["ingest-only"]=("a","base knowledge.read knowledge.ingest")
        self.tokens["write-only"]=("a","base knowledge.read knowledge.write")
        self.kb.set_grant("tenant","project",self.shared,"owner","writer",expected_revision=0)
        self.kb.set_approver("tenant","project",self.shared,"owner",True,expected_revision=0)
        source=self.store.publish(self.a,"project","Imported","Source finding")
        app=create_app(self.store,self.identities,self.verifier("https://api.example"))
        root="/v1/projects/project/knowledge"
        private=root+"/"+self.private["a"]; shared=root+"/"+self.shared
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://api.example") as c:
            def h(token):return {"Authorization":"Bearer "+token}
            page=await c.get(private+"/items",headers=h("a"))
            self.assertEqual(page.status_code,200)
            self.assertEqual(page.json()["items"][0]["knowledge_id"],self.secret["knowledge_id"])
            self.assertNotIn("content",page.json()["items"][0])
            self.assertEqual((await c.get(private+"/items",headers=h("b"))).status_code,404)
            body={"kind":"context","source_id":source["context_id"],"source_version":1,"request_key":"import","consent":True}
            for token in ("read","ingest-only","write-only"):
                self.assertEqual((await c.post(private+"/ingest",json=body,headers=h(token))).status_code,403)
            self.assertEqual((await c.post(private+"/ingest",json={**body,"kind":"task"},headers=h("a"))).status_code,404)
            self.assertEqual((await c.post(private+"/ingest",json={**body,"consent":False},headers=h("a"))).status_code,422)
            imported=await c.post(private+"/ingest",json=body,headers=h("a"))
            self.assertEqual(imported.status_code,201,imported.text)
            ident=imported.json()["knowledge_id"]
            self.assertEqual(imported.json()["source"]["id"],source["context_id"])
            promotion=await c.post(shared+"/promotions",headers=h("a"),json={"source_namespace":self.private["a"],
                "knowledge_id":ident,"source_version":1,"request_key":"share"})
            self.assertEqual(promotion.status_code,201,promotion.text)
            p=promotion.json()
            self.assertEqual((await c.get(shared+"/promotions",headers=h("fake-review"))).status_code,404)
            queue=await c.get(shared+"/promotions",headers=h("owner"))
            self.assertEqual(queue.json()["items"],[p])
            self.assertNotIn(self.private["a"],queue.text)
            path=shared+"/promotions/"+p["promotion_id"]
            preview=await c.get(path,headers=h("owner"))
            self.assertEqual(preview.json()["content"],"Source finding")
            decision=await c.post(path+"/decision",headers=h("owner"),json={"approved":True,
                "expected_revision":p["revision"],"binding_hash":p["binding_hash"]})
            self.assertEqual(decision.status_code,200,decision.text)
            self.assertEqual((await c.get(shared+"/promotions",headers=h("owner"))).json()["items"],[])
            self.assertEqual((await c.get(shared+"/items/"+p["promotion_id"],headers=h("b"))).json()["content"],"Source finding")
            from platform_core.knowledge_lifecycle import KnowledgeLifecycle
            lifecycle=KnowledgeLifecycle(self.kb)
            policy=lifecycle.configure("tenant","project",self.private["a"],ident,days=1,expected_revision=0)
            self.assertEqual((await c.get(private+"/items/"+ident,headers=h("a"))).json()["expires_at"],policy["expires_at"])
            from unittest.mock import patch
            with patch("platform_core.knowledge_lifecycle.time.time",return_value=policy["expires_at"]+1):
                self.assertEqual((await c.get(private+"/items/"+ident,headers=h("a"))).status_code,404)
                self.assertNotIn(p["promotion_id"],(await c.get(shared+"/items",headers=h("b"))).text)

    async def test_organization_read_rest_and_remote_mcp_scope(self):
        from platform_core.knowledge_organization import OrganizationKnowledge
        org=OrganizationKnowledge(self.kb)
        self.kb.set_grant("tenant","project",self.shared,"owner","writer",expected_revision=0)
        collection=org.provision("tenant","project",self.shared,"owner","Collection",classification="internal",consent=True)
        item=self.shared_entry
        preview=org.preview("tenant",collection,item["knowledge_id"],1)
        export=org.export("tenant",collection,item["knowledge_id"],1,binding=preview["binding"],consent=True)
        org.set_grant("tenant",collection,"project","b",True,expected_revision=0,consent=True)
        self.tokens["org"]=("b","base knowledge.organization.read")
        self.tokens["other-org"]=("a","base knowledge.organization.read")
        root="/v1/projects/project/knowledge/organization"
        app=create_app(self.store,self.identities,self.verifier("https://api.example"))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://api.example") as c:
            def h(t):return {"Authorization":"Bearer "+t}
            self.assertEqual((await c.get(root,headers=h("b"))).status_code,403)
            self.assertEqual((await c.get(root,headers=h("org"))).json()["items"][0]["collection_id"],collection)
            path=root+"/"+collection+"/exports/"+export
            self.assertEqual((await c.get(path,headers=h("org"))).json()["content"],"Common finding")
            self.assertEqual((await c.get(path,headers=h("other-org"))).status_code,404)
        app=create_remote_app(self.store,self.identities,self.verifier("https://mcp.example/mcp"),
            allowed_hosts=["mcp.example"],allowed_origins=[],resource_url="https://mcp.example/mcp",issuer_url="https://issuer.example")
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://mcp.example",
                    headers={"Authorization":"Bearer org"}) as http:
                async with streamable_http_client("https://mcp.example/mcp",http_client=http) as (r,w,_):
                    async with ClientSession(r,w) as client:
                        await client.initialize()
                        args={"project_id":"project","collection_id":collection,"export_id":export}
                        result=await client.call_tool("knowledge_org_get",args)
                        self.assertFalse(result.isError,result)
                        self.assertEqual(result.structuredContent["content"],"Common finding")
                        http.headers["Authorization"]="Bearer other-org"
                        self.assertTrue((await client.call_tool("knowledge_org_get",args)).isError)
                        http.headers["Authorization"]="Bearer org"
                        org.set_grant("tenant",collection,"project","b",False,expected_revision=1)
                        self.assertTrue((await client.call_tool("knowledge_org_get",args)).isError)
