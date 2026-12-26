"""Exercise the browser aliases through native human auth and SQL-shaped stores."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore
from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
import test_postgres_knowledge_promotion as fixture


class WorkspaceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fixture.PromotionTests.setUp(self)
        self.pending=fixture.PromotionTests.request(self)
        self.f.db.execute("UPDATE uai_persistence.principal_attributes SET subject_type='human' WHERE user_id='b'")

    async def asyncSetUp(self):
        async def inline(fn,*args,**kwargs):
            return fn(*args,**kwargs)
        p=patch("asyncio.to_thread",side_effect=inline)
        p.start()
        self.addCleanup(p.stop)
        execute=self.f.execute

        def dialect(sql, args=()):
            if sql=="SELECT pg_catalog.to_regnamespace(%s)":
                return self.f.db.execute("SELECT NULL")
            return execute(sql,args)
        self.f.execute=dialect
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        issuer="https://issuer.example"
        self.claims={"active":True,"iss":issuer,"sub":"reviewer","aud":"native",
            "scope":"platform.access knowledge.read knowledge.write knowledge.approve","token_type":"Bearer","exp":time.time()+3600}
        claims=self.claims

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()

        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience="native",required_scope="platform.access"),
            transport=httpx.MockTransport(lambda _:httpx.Response(200,stream=Stream())))
        bindings=NativeHumanBindings({(issuer,"reviewer"):self.human,(issuer,"reader"):self.b,(issuer,"service"):self.a})
        dbs=[]
        for name in ("context","document","knowledge","promotion"):
            db=PostgresDatabase(PostgresTarget("db",name),lambda:None)
            db.transaction=self.f.transaction
            dbs.append(db)
        audit=ContextStore(Path(tmp.name)/"audit.sqlite")
        app=create_postgres_app(*dbs[:2],bindings,verifier,audit_store=audit,
            knowledge_database=dbs[2],promotion_database=dbs[3],browser_port=8770)
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://127.0.0.1:8770")
        self.addAsyncCleanup(self.client.aclose)
        self.root="/v1/knowledge-workspace/projects/p/knowledge"
        self.ns=self.root+"/"+self.shared
        self.auth={"Authorization":"Bearer fixture"}
        self.origin=self.auth|{"Origin":"https://127.0.0.1:8770"}

    async def call(self,method,path,status,body=None,headers=None):
        response=await self.client.request(method,path,json=body,headers=self.origin if headers is None else headers)
        self.assertEqual(response.status_code,status,response.text)
        self.assertEqual(response.headers["cache-control"],"no-store")
        return response

    async def test_publish_update_pinned_history_and_search(self):
        namespaces=(await self.call("GET",self.root,200)).json()
        self.assertEqual([row["namespace_id"] for row in namespaces["items"]],[self.shared])
        await self.call("GET",self.root+"/"+self.private+"/items",404)
        body={"title":"<b>Literal title</b>","content":"first","request_key":"publish","consent":True}
        await self.call("POST",self.ns+"/items",403,body,self.auth)
        await self.call("POST",self.ns+"/items",422,body|{"consent":"true"})
        await self.call("POST",self.ns+"/items",422,body|{"consent":False})
        item=(await self.call("POST",self.ns+"/items",201,body)).json()
        path=self.ns+"/items/"+item["knowledge_id"]
        update=body|{"content":"second","request_key":"update","expected_version":1}
        await self.call("PUT",path,200,update)
        await self.call("PUT",path,409,update|{"request_key":"stale"})
        self.assertEqual((await self.call("GET",path+"?version=1",200)).json()["content"],"first")
        history=(await self.call("GET",path+"/history",200)).json()
        self.assertEqual([row["version"] for row in history["items"]],[1,2])
        self.assertTrue(all("content" not in row for row in history["items"]))
        result=(await self.call("POST",self.ns+"/search",200,{"query":"Literal"})).json()
        self.assertEqual([row["knowledge_id"] for row in result["items"]],[item["knowledge_id"]])
        self.claims["scope"]="platform.access knowledge.read"
        await self.call("POST",self.ns+"/items",403,body)

    async def test_review_boundary_and_independent_decision(self):
        for path in ("/knowledge-workspace","/knowledge-workspace-assets/workspace.js","/knowledge-workspace-assets/workspace.css"):
            r=await self.call("GET",path,200,headers={})
            self.assertIn("frame-ancestors 'none'",r.headers["content-security-policy"])
        await self.call("GET",self.root,401,headers={})
        await self.call("GET",self.root,403,headers=self.auth|{"Host":"evil.example"})
        await self.call("GET",self.root,403,headers=self.auth|{"Sec-Fetch-Site":"cross-site"})
        await self.call("GET",self.root.replace("/p/","/other/"),404)
        queue=(await self.call("GET",self.ns+"/promotions",200)).json()
        self.assertEqual(queue["items"],[self.pending])
        self.assertNotIn("content",queue["items"][0])
        path=self.ns+"/promotions/"+self.pending["promotion_id"]
        preview=(await self.call("GET",path,200)).json()
        self.assertEqual(preview["content"],"pinned text")
        self.assertNotIn("source_namespace",preview)
        body={"approved":True,"expected_revision":1,"binding_hash":preview["binding_hash"],"consent":True}
        await self.call("POST",path+"/decision",403,body,self.auth|{"Origin":"https://evil.example"})
        await self.call("POST",path+"/decision",422,body|{"consent":False})
        await self.call("POST",path+"/decision",409,body|{"binding_hash":"sha256:"+"a"*64})
        self.claims["sub"]="reader"
        await self.call("GET",path,404)
        self.claims["sub"]="service"
        await self.call("GET",path,404)
        self.claims["sub"]="reviewer"
        result=(await self.call("POST",path+"/decision",200,body)).json()
        self.assertEqual(result["status"],"approved")
        await self.call("POST",path+"/decision",409,body)
        self.assertEqual((await self.call("GET",self.ns+"/items/"+self.pending["promotion_id"],200)).json()["content"],"pinned text")
        await self.call("POST",path+"/revoke",404,{"expected_revision":2})
        await self.call("POST",self.ns+"/ingest",404,{})

    async def test_rejection(self):
        path=self.ns+"/promotions/"+self.pending["promotion_id"]
        result=(await self.call("POST",path+"/decision",200,{"approved":False,"expected_revision":1,
            "binding_hash":self.pending["binding_hash"],"consent":True})).json()
        self.assertEqual(result["status"],"rejected")
        await self.call("GET",self.ns+"/items/"+self.pending["promotion_id"],404)
