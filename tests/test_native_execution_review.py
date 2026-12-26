"""Human execution-review HTTP aliases over SQL-shaped task/attempt stores."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_task_api import create_postgres_task_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from test_postgres_execution_attempts import AttemptFixture


class ExecutionReviewTests(AttemptFixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.f.db.execute("""CREATE TABLE uai_persistence.local_dispatch_consents(tenant_id,project_id,task_id,claim_id,
            reviewer,payload_hash,dispatch_binding,approved_at,PRIMARY KEY(tenant_id,project_id,task_id))""")
        async def inline(fn,*args,**kwargs):
            return fn(*args,**kwargs)
        p=patch("asyncio.to_thread",side_effect=inline)
        p.start()
        self.addCleanup(p.stop)
        execute=self.f.execute

        def dialect(sql,args=()):
            if sql=="SELECT pg_catalog.to_regnamespace(%s)":
                return self.f.db.execute("SELECT NULL")
            return execute(sql,args)
        self.f.execute=dialect
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        audit=ContextStore(Path(tmp.name)/"audit.sqlite")
        issuer="https://issuer.example"
        self.scopes="platform.access task.read task.execution.approve task.local_dispatch.approve"
        self.claims={"active":True,"iss":issuer,"sub":"reviewer","aud":"task","scope":self.scopes,
                     "token_type":"Bearer","exp":time.time()+3600}
        claims=self.claims

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()

        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience="task",required_scope="platform.access"),
            transport=httpx.MockTransport(lambda _:httpx.Response(200,stream=Stream())))
        roles=[]
        for name in ("intent","admission","attempt","dispatch"):
            db=PostgresDatabase(PostgresTarget("db",name),lambda:None)
            db.transaction=self.f.transaction
            roles.append(db)
        bindings=NativeHumanBindings({(issuer,"reviewer"):self.r,(issuer,"writer"):self.a})
        app=create_postgres_task_app(*roles,bindings,verifier,audit_store=audit,browser_port=8770)
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://127.0.0.1:8770")
        self.addAsyncCleanup(self.client.aclose)
        self.root="/v1/execution-review/projects/p/tasks/"
        self.auth={"Authorization":"Bearer fixture"}
        self.origin=self.auth|{"Origin":"https://127.0.0.1:8770"}

    async def call(self,method,path,code,body=None,headers=None):
        response=await self.client.request(method,path,json=body,headers=self.origin if headers is None else headers)
        self.assertEqual(response.status_code,code,response.text)
        self.assertEqual(response.headers["cache-control"],"no-store")
        return response

    async def test_admission_and_dispatch_are_separate_bound_consents(self):
        ident=self.task("new")
        path=self.root+ident
        review=(await self.call("GET",path,200)).json()
        self.assertEqual(review["status"],"approved")
        await self.call("GET",path+"/execution",404)
        preview=(await self.call("POST",path+"/admission/preview",200,{"worker":"worker"})).json()
        self.assertEqual(preview["task"],review)
        self.assertEqual(preview["token_limit"],"512")
        self.assertEqual(preview["remaining_tokens"],"256")
        self.assertEqual(preview["deployment"]["model"]["digest"],"a"*64)
        body={"worker":"worker","binding":preview["binding"],"consent":True}
        for changes in ({"consent":False},{"consent":"true"},{"binding":"wrong"},{"extra":1}):
            await self.call("POST",path+"/admission/approve",422,body|changes)
        await self.call("POST",path+"/admission/approve",409,body|{"worker":"worker2"})
        await self.call("POST",path+"/admission/approve",403,body,self.auth)
        self.claims["sub"]="writer"
        await self.call("POST",path+"/admission/approve",404,body)
        self.claims["sub"]="reviewer"
        admitted=(await self.call("POST",path+"/admission/approve",200,body)).json()
        self.assertFalse(admitted["dispatch_enabled"])
        await self.call("POST",path+"/admission/approve",409,body)
        await self.call("GET",path+"/execution",404)
        claim=self.service.claim(self.w,"p",ident,binding=preview["binding"])
        self.assertEqual((await self.call("GET",path+"/execution",200)).json()["status"],"claimed")
        await self.call("POST",path+"/dispatch/preview",404,{"claim_id":"wrong"})
        preview=(await self.call("POST",path+"/dispatch/preview",200,{"claim_id":claim["claim_id"]})).json()
        self.assertEqual(preview["model_digest"],"a"*64)
        self.assertIn("payload_hash",preview)
        self.assertNotIn("messages",preview)
        body={"claim_id":claim["claim_id"],"dispatch_binding":preview["dispatch_binding"],"consent":True}
        await self.call("POST",path+"/dispatch/approve",422,body|{"consent":False})
        await self.call("POST",path+"/dispatch/approve",409,body|{"dispatch_binding":"sha256:"+"b"*64})
        self.claims["scope"]="platform.access task.read task.execution.approve"
        await self.call("POST",path+"/dispatch/approve",403,body)
        self.claims["scope"]=self.scopes
        self.assertTrue((await self.call("POST",path+"/dispatch/approve",200,body)).json()["consented"])
        await self.call("POST",path+"/dispatch/approve",409,body)
        for suffix in ("/admission/claim","/dispatch/run","/execution/recover"):
            await self.call("POST",path+suffix,404,{})
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_attempts").fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0],0)

    async def test_boundary_and_pending_intent(self):
        for asset in ("/execution-review","/execution-review-assets/review.js","/execution-review-assets/review.css"):
            response=await self.call("GET",asset,200,headers={})
            self.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
        path=self.root+self.ident
        await self.call("GET",path,401,headers={})
        await self.call("GET",path,403,headers=self.auth|{"Host":"evil.example"})
        await self.call("GET",path,403,headers=self.auth|{"Sec-Fetch-Site":"cross-site"})
        await self.call("GET",path.replace("/p/","/other/"),404)
        await self.call("POST",path+"/dispatch/preview",403,{"claim_id":self.claim["claim_id"]},
                        self.auth|{"Origin":"https://evil.example"})
        pending=self.task("pending",approved=False)
        await self.call("POST",self.root+pending+"/admission/preview",409,{"worker":"worker"})
        self.claims["scope"]="platform.access task.read"
        await self.call("POST",path+"/admission/preview",403,{"worker":"worker"})

    async def test_worker_recovery_review_and_atomic_quarantine(self):
        from datetime import timedelta
        self.claims["scope"]=self.scopes+" task.execution.recover"
        other=self.task("recovery-other")
        preview=self.service.preview(self.r,"p",other,"worker2")
        admitted=self.service.approve(self.r,"p",other,"worker2",binding=preview["binding"],consent=True)
        other_claim=self.service.claim(self.w2,"p",other,binding=admitted["binding"])
        root="/v1/worker-recovery/"
        cohort={"project":"p","workers":["worker","worker2"]}
        for asset in ("/worker-recovery","/worker-recovery-assets/console.js","/worker-recovery-assets/console.css"):
            response=await self.call("GET",asset,200,headers={})
            self.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
        await self.call("POST",root+"preview",403,cohort,self.auth)
        await self.call("POST",root+"preview",403,cohort,self.origin|{"Host":"evil.example"})
        await self.call("POST",root+"preview",403,cohort,self.origin|{"Sec-Fetch-Site":"cross-site"})
        await self.call("POST",root+"preview",401,cohort,{"Origin":"https://127.0.0.1:8770"})
        await self.call("POST",root+"preview",404,cohort|{"project":"absent"})
        for change in ({"workers":[]},{"workers":["worker"]*33},{"workers":["worker","worker"]},
                       {"workers":[3]},{"workers":["a\n"]},{"extra":True}):
            await self.call("POST",root+"preview",422,cohort|change)
        self.claims["scope"]=self.scopes
        await self.call("POST",root+"preview",403,cohort)
        self.claims["scope"]=self.scopes+" task.execution.recover"
        fresh=(await self.call("POST",root+"preview",200,cohort)).json()
        self.assertEqual(fresh["project"],"p")
        self.assertEqual(fresh["expired_count"],0)
        self.assertCountEqual([x["claim_id"] for x in fresh["claims"]],
                              [self.claim["claim_id"],other_claim["claim_id"]])
        self.assertFalse(fresh["dispatch_enabled"])
        self.assertNotIn("action_binding",str(fresh))
        self.assertNotIn("objective",str(fresh))
        body=cohort|{"expected_review_digest":fresh["review_digest"],"consent":True}
        await self.call("POST",root+"quarantine",409,body)
        self.clock+=timedelta(seconds=90)
        await self.call("POST",root+"quarantine",409,body)
        expired=(await self.call("POST",root+"preview",200,cohort)).json()
        self.assertEqual(expired["expired_count"],2)
        body=cohort|{"expected_review_digest":expired["review_digest"],"consent":True}
        for change in ({"consent":False},{"consent":"true"},{"expected_review_digest":"bad"},{"extra":1}):
            await self.call("POST",root+"quarantine",422,body|change)
        await self.call("POST",root+"quarantine",409,body|{"workers":["worker"]})
        self.claims["sub"]="writer"
        await self.call("POST",root+"quarantine",409,body)
        self.claims["sub"]="reviewer"
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES (?,?)",
                          (self.r.tenant_id,self.r.user_id))
        await self.call("POST",root+"preview",404,cohort)
        await self.call("POST",root+"quarantine",404,body)
        self.f.db.execute("DELETE FROM uai_persistence.principal_suspensions")
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','task',?,3)",(other,))
        await self.call("POST",root+"preview",404,cohort)
        await self.call("POST",root+"quarantine",404,body)
        self.f.db.execute("DELETE FROM uai_persistence.document_labels WHERE resource_id=?",(other,))
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0],0)
        result=(await self.call("POST",root+"quarantine",200,body)).json()
        self.assertEqual(result["quarantined_count"],2)
        self.assertFalse(result["dispatch_enabled"])
        await self.call("POST",root+"quarantine",409,body)
        self.assertEqual((await self.call("POST",root+"preview",200,cohort)).json()["claims"],[])
        self.assertCountEqual(self.f.db.execute("SELECT status FROM uai_persistence.execution_outcomes").fetchall(),
                              [("unknown",),("unknown",)])
        self.assertEqual(self.f.db.execute("SELECT SUM(tokens) FROM uai_persistence.execution_admissions").fetchone()[0],512)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_attempts").fetchone()[0],0)
        await self.call("POST",root+"dispatch",404,cohort)
