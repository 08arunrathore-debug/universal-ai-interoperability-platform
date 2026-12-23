"""Fail-closed configuration and authentication without a PostgreSQL server."""
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore, Principal
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_task_api import create_postgres_task_app
from platform_core.postgres_workflow_scheduler_api import create_postgres_workflow_scheduler_app
from platform_core.postgres_execution_admission import PostgresExecutionAdmission
from platform_core.postgres_workflow_scheduler import PostgresWorkflowScheduler
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import VerifiedPeer, WorkloadRegistry


class NativeWorkloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_dual_authentication_precedes_native_connection(self):
        issuer="https://issuer.example"
        principal=Principal("tenant","service")
        claims={"active":True,"iss":issuer,"sub":"service-sub","aud":"workload",
                "scope":"platform.access knowledge.read","token_type":"Bearer",
                "exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
            client_id="fixture",client_secret="fixture",issuer=issuer,audience="workload",
            required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        connections=[]
        def unavailable():
            connections.append(True)
            raise RuntimeError("private connection detail")
        knowledge=PostgresDatabase(PostgresTarget("native","knowledge_role"),unavailable)
        promotion=PostgresDatabase(PostgresTarget("native","promotion_role"),unavailable)
        mappings={(issuer,"service-sub"):principal,(issuer,"other-sub"):Principal("tenant","other")}
        bindings=NativeServiceBindings(mappings)
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            other=WorkloadRegistry(ContextStore(Path(tmp)/"other.sqlite"))
            registry.provision("a"*64,"spiffe://fixture.example/service","tenant","service")
            for db,identity,workloads in ((knowledge,bindings,registry),
                    (promotion,NativeHumanBindings(mappings),registry),
                    (promotion,bindings,other)):
                with self.assertRaises(ValueError):
                    create_postgres_workload_app(knowledge,db,identity,verifier,
                                                 audit_store=audit,workloads=workloads)
            app=create_postgres_workload_app(knowledge,promotion,bindings,verifier,
                                             audit_store=audit,workloads=registry)
            peer=[None]
            async def adapter(scope,receive,send):
                await app({**scope,"uaip.verified_peer":peer[0]},receive,send)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),
                                         base_url="https://workload.example") as client:
                path="/v1/projects/project/knowledge"
                headers={"Authorization":"Bearer fixture","X-Client-Cert":"a"*64}
                self.assertEqual((await client.get(path,headers=headers)).status_code,401)
                peer[0]=VerifiedPeer("a"*64,("spiffe://fixture.example/service",),
                                     time.time()-60,time.time()+60)
                self.assertEqual((await client.get(path)).status_code,401)
                claims["sub"]="other-sub"
                self.assertEqual((await client.get(path,headers=headers)).status_code,403)
                claims["sub"]="service-sub"
                with patch.object(registry,"resolve",side_effect=sqlite3.OperationalError("private detail")):
                    response=await client.get(path,headers=headers)
                    self.assertEqual(response.status_code,503)
                    self.assertNotIn("private detail",response.text)
                self.assertEqual(connections,[])
                response=await client.get(path,headers=headers)
                self.assertEqual(response.status_code,503)
                self.assertNotIn("private connection detail",response.text)
                self.assertEqual(connections,[True])
                registry.set_enabled("a"*64,False)
                self.assertEqual((await client.get(path,headers=headers)).status_code,401)
                self.assertEqual(connections,[True])

    async def test_claim_fence_is_trusted_factory_configuration(self):
        issuer="https://issuer.example"
        actor=Principal("tenant","service")
        claims={"active":True,"iss":issuer,"sub":"service","aud":"workload",
                "scope":"platform.access task.read task.execution.claim context.read task.outbox.deliver",
                "token_type":"Bearer","exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
            client_id="fixture",client_secret="fixture",issuer=issuer,audience="workload",
            required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        def unavailable():
            self.fail("constructor/configuration test must not connect to PostgreSQL")
        targets=[PostgresDatabase(PostgresTarget("native",name),unavailable)
                 for name in ("intent","execution","attempt","dispatch","outbox")]
        bindings=NativeServiceBindings({(issuer,"service"):actor})
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            uri="spiffe://fixture.example/service"
            registry.provision("a"*64,uri,"tenant","service")
            peer=VerifiedPeer("a"*64,(uri,),time.time()-60,time.time()+60)
            headers={"Authorization":"Bearer fixture"}
            task_path="/v1/projects/project/tasks/task/admission/claim"
            root="/v1/projects/project/workflows/workflow/schedule"
            digest={"expected_digest":"sha256:"+"b"*64}

            def observe(store,*args,**kwargs):
                return {"enabled":store._require_project_claim_fence}

            def transport(app):
                async def adapter(scope,receive,send):
                    await app({**scope,"uaip.verified_peer":peer},receive,send)
                return httpx.ASGITransport(app=adapter)

            for enabled in (False,True):
                options={"require_project_claim_fence":True} if enabled else {}
                task=create_postgres_task_app(*targets[:4],bindings,verifier,
                    audit_store=audit,workloads=registry,**options)
                workflow=create_postgres_workflow_scheduler_app(targets[1],bindings,verifier,
                    audit_store=audit,workloads=registry,outbox_database=targets[4],**options)
                with patch.object(PostgresExecutionAdmission,"claim",autospec=True,side_effect=observe), \
                        patch.object(PostgresWorkflowScheduler,"claim",autospec=True,side_effect=observe), \
                        patch.object(PostgresWorkflowScheduler,"claim_next",autospec=True,side_effect=observe), \
                        patch.object(PostgresWorkflowScheduler,"worker_step",autospec=True,side_effect=observe):
                    async with httpx.AsyncClient(transport=transport(task),base_url="https://workload.example") as t, \
                            httpx.AsyncClient(transport=transport(workflow),base_url="https://workload.example") as w:
                        for client,path,body in (
                                (t,task_path,{"binding":"binding"}),
                                (w,root+"/claim",{**digest,"task_id":"task","binding":"binding"}),
                                (w,root+"/claim-next",digest),
                                (w,root+"/worker-step",digest)):
                            response=await client.post(path,json=body,headers=headers)
                            self.assertEqual(response.status_code,200,response.text)
                            self.assertEqual(response.json(),{"enabled":enabled})
                        response=await t.post(task_path,headers=headers,
                            json={"binding":"binding","require_project_claim_fence":False})
                        self.assertEqual(response.status_code,422)
            for invalid in (1,None,"true"):
                with self.assertRaises(ValueError):
                    create_postgres_task_app(*targets[:4],bindings,verifier,audit_store=audit,
                        workloads=registry,require_project_claim_fence=invalid)
                with self.assertRaises(ValueError):
                    create_postgres_workflow_scheduler_app(targets[1],bindings,verifier,
                        audit_store=audit,workloads=registry,require_project_claim_fence=invalid)
