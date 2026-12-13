"""One native project, independent MCP processes and authenticated HTTP lifecycles.

Only synthetic data, disposable PostgreSQL and a separate consumer inbox.
HTTP is ASGI in this scenario; network TLS, real Codex, Ollama and Vault are
covered separately by the required integration gates.
"""
import asyncio
import base64
from contextlib import AsyncExitStack, closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from urllib.parse import parse_qs

import httpx
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from platform_core.context_store import ContextStore
from platform_core.credential_broker import CredentialMaterial
from platform_core.model_gateway import LocalModelTarget
from platform_core.native_event_consumer import NativeEventInbox, consume_once
from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
from platform_core.postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
from platform_core.postgres_task_api import create_postgres_task_app
from platform_core.postgres_action_api import create_postgres_action_app
from platform_core.postgres_outbox_api import create_postgres_outbox_app
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_promotion import PromotionAdmin
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin
from platform_core.postgres_credential_broker import ConnectorCredentialAdmin, brokered_binding
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import WorkloadRegistry, VerifiedPeer


async def verify_native_end_to_end(test,database,roles,role_dsns,writer,reviewer,worker):
    project="native-end-to-end"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,reviewer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",
                         (project,actor.user_id))
        conn.execute("INSERT INTO uai_persistence.applications VALUES ('t',%s,'e2e-app','E2E fixture','codex','stdio','enabled','writer','now')",(project,))
    namespaces=KnowledgeNamespaceAdmin(database)
    shared=namespaces.provision("t",project,classification="internal")
    private=namespaces.provision("t",project,classification="internal",
                                 application_id="e2e-app",service_principal=worker.user_id)
    for actor in (writer,reviewer,worker):
        namespaces.set_grant("t",project,shared,actor.user_id,"writer",expected_revision=0)
    PromotionAdmin(database).set_approver("t",project,shared,reviewer.user_id,True,expected_revision=0)
    deployment=DeploymentAdmin(database)
    deployment.provision_model("t",project,"model",LocalModelTarget("fixture:tag","a"*64,64))
    deployment.provision_agent("t",project,"agent","model",["text.generate"])
    ExecutionBudgetAdmin(database).provision("t",project,64)

    original="Synthetic interoperability context revision one"
    revised="Synthetic interoperability context revision two"
    generated="Synthetic reviewed summary"
    class Local:
        calls=0
        async def complete(self,target,messages,max_tokens):
            self.calls+=1
            test.assertEqual(target.digest,"a"*64)
            test.assertEqual(max_tokens,32)
            test.assertIn(original,messages[0]["content"])
            test.assertNotIn(revised,messages[0]["content"])
            return {"text":generated,"usage":{"prompt_tokens":20,"completion_tokens":4}}
    local=Local()

    class Provider:
        calls=0
        def validate_reference(self,reference):
            if reference!="uaip/e2e-fixture":
                raise ValueError("invalid fixture reference")
        async def read(self,reference):
            self.calls+=1
            return CredentialMaterial("synthetic-e2e-credential",1)
    provider=Provider()
    providers={"fixture":provider}
    descriptor=ConnectorCredentialAdmin(database,providers).provision("t",project,"github",
        "github.create","github","owner/repo","fixture","uaip/e2e-fixture",material_version=1)
    effects=[]
    def connector(request):
        test.assertEqual(str(request.url),"https://api.github.com/repos/owner/repo/issues")
        test.assertEqual(request.headers["authorization"],"Bearer synthetic-e2e-credential")
        effects.append(json.loads(request.content))
        return httpx.Response(201,json={"number":23})
    handlers={("t",project,"github.create"):brokered_binding(descriptor,transport=httpx.MockTransport(connector))}

    issuer="https://issuer.example"
    scopes=" ".join(("platform.access","context.read","context.write","handoff.read",
        "knowledge.read","knowledge.write","knowledge.ingest","knowledge.share","knowledge.approve",
        "task.read","task.submit","task.approve","task.execution.approve","task.execution.claim",
        "task.local_dispatch.approve","task.local_dispatch.run","task.outbox.deliver",
        "action.read","action.submit","action.approve","action.execute","action.credential.use"))
    actors={"writer":writer,"reviewer":reviewer,"worker":worker}
    mappings={(issuer,name):actor for name,actor in actors.items()}
    class Stream(httpx.AsyncByteStream):
        def __init__(self,claims): self.claims=claims
        async def __aiter__(self): yield json.dumps(self.claims).encode()
    def verifier(audience):
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            who,sep,resource=token.partition(".")
            claims={"active":who in actors and bool(sep),"iss":issuer,"sub":who,
                    "aud":resource,"scope":scopes,"token_type":"Bearer","exp":time.time()+3600}
            return httpx.Response(200,stream=Stream(claims))
        return TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience=audience,required_scope="platform.access"),
            transport=httpx.MockTransport(introspect))
    human=NativeHumanBindings(mappings)
    service=NativeServiceBindings(mappings)
    targets=tuple(roles[n] for n in ("intent","execution","attempt","dispatch"))
    root="/v1/projects/"+project

    with tempfile.TemporaryDirectory(prefix="native-e2e-") as tmp:
        directory=Path(tmp)
        audit=ContextStore(directory/"audit.sqlite")
        registry=WorkloadRegistry(audit)
        uri="spiffe://fixture.example/e2e-worker"
        registry.provision("d"*64,uri,"t",worker.user_id)
        peer=VerifiedPeer("d"*64,(uri,),time.time()-60,time.time()+3600)
        async with AsyncExitStack() as stack:
            async def http(app,actor,audience,*,workload=False):
                async def adapter(scope,receive,send):
                    await app({**scope,"uaip.verified_peer":peer},receive,send)
                return await stack.enter_async_context(httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=adapter if workload else app),
                    base_url="https://"+audience+".example",
                    headers={"Authorization":"Bearer "+actor+"."+audience}))
            content_app=create_postgres_app(roles["context"],roles["document"],human,verifier("content"),
                audit_store=audit,knowledge_database=roles["knowledge"],promotion_database=roles["promotion"])
            content=await http(content_app,"writer","content")
            review_content=await http(content_app,"reviewer","content")
            knowledge=await http(create_postgres_workload_app(roles["knowledge"],roles["promotion"],
                service,verifier("knowledge"),audit_store=audit,workloads=registry,ingestion_database=roles["ingest"]),
                "worker","knowledge",workload=True)
            task_app=create_postgres_task_app(*targets,human,verifier("task"),audit_store=audit)
            submitter=await http(task_app,"writer","task")
            approver=await http(task_app,"reviewer","task")
            runner=await http(create_postgres_task_app(*targets,service,verifier("task-worker"),
                audit_store=audit,workloads=registry,local_client=local),"worker","task-worker",workload=True)
            action_app=create_postgres_action_app(roles["broker"],handlers,providers,human,verifier("action"),audit_store=audit)
            action_submitter=await http(action_app,"writer","action")
            action_approver=await http(action_app,"reviewer","action")
            action_runner=await http(create_postgres_action_app(roles["broker"],handlers,providers,service,
                verifier("action-worker"),audit_store=audit,workloads=registry),"worker","action-worker",workload=True)
            delivery=await http(create_postgres_outbox_app(roles["outbox"],service,verifier("delivery"),
                audit_store=audit,workloads=registry),"worker","delivery",workload=True)

            async def call(client,method,path,status,body=None,**options):
                response=await client.request(method,root+path,
                    **({} if body is None else {"json":body}),**options)
                test.assertEqual(response.status_code,status,f"{method} {path}: {response.status_code}")
                test.assertEqual(response.headers.get("cache-control"),"no-store")
                test.assertNotIn("synthetic-e2e-credential",response.text)
                return response.json()

            async def session(actor,subject_type):
                repo=Path(__file__).resolve().parents[1]
                config={"tenant":"t","user":actor.user_id,"project":project,"subject_type":subject_type,
                    "roles":{n:{"database":roles[n].target.database,"role":roles[n].target.role,
                                "dsn":role_dsns[n]} for n in ("context","document","knowledge","promotion","semantic","ingest")}}
                params=StdioServerParameters(command=sys.executable,
                    args=[str(Path(__file__).with_name("native_mcp_stdio_fixture.py"))],cwd=repo,
                    env={"PYTHONPATH":str(repo),"UAI_NATIVE_MCP_TEST_CONFIG":json.dumps(config)})
                read,write=await stack.enter_async_context(stdio_client(params))
                result=await stack.enter_async_context(ClientSession(read,write))
                await result.initialize()
                return result

            async def tool(client,name,args,*,denied=False):
                result=await client.call_tool(name,args)
                test.assertEqual(result.isError,denied,name)
                return result.structuredContent

            publisher=await session(writer,"human")
            collaborator=await session(worker,"service")
            tag="Native end to end"
            context=await tool(publisher,"context_publish",{"summary":tag,"content":original})
            cid=context["context_id"]
            found=await tool(collaborator,"context_search_page",{"query":tag})
            test.assertEqual([row["context_id"] for row in found["items"]],[cid])
            pinned=await tool(collaborator,"context_get",{"context_id":cid,"version":1})
            handoff=await tool(collaborator,"handoff_create",{"summary":tag,"instructions":"Review pinned input",
                "context_refs":[{"context_id":cid,"version":pinned["version"]}]})
            await tool(publisher,"context_publish",{"summary":tag,"content":revised,
                "context_id":cid,"expected_version":1})
            retrieved=await call(content,"GET","/handoffs/"+handoff["handoff_id"],200)
            test.assertEqual(retrieved["context_refs"],[{"context_id":cid,"version":1}])
            test.assertEqual((await call(content,"GET","/contexts/"+cid+"?version=1",200))["content"],original)

            # The task is submitted with the exact refs discovered from the handoff.
            task=await call(submitter,"POST","/tasks",201,{"target_agent":"agent",
                "objective":"Summarize the reviewed input","request_key":"e2e-task",
                "capabilities":["text.generate"],"context_refs":retrieved["context_refs"],
                "max_tokens":32,"max_runtime_seconds":90})
            path="/tasks/"+task["task_id"]
            decision={"approved":True,"expected_revision":1,"binding":task["binding"]}
            await call(submitter,"POST",path+"/decision",404,decision)
            await call(approver,"POST",path+"/decision",200,decision)
            preview=await call(approver,"POST",path+"/admission/preview",200,{"worker":worker.user_id})
            await call(approver,"POST",path+"/admission/approve",200,{"worker":worker.user_id,
                "binding":preview["binding"],"consent":True})
            claim=await call(runner,"POST",path+"/admission/claim",200,{"binding":preview["binding"]})
            preview=await call(approver,"POST",path+"/dispatch/preview",200,{"claim_id":claim["claim_id"]})
            run={"claim_id":claim["claim_id"],"dispatch_binding":preview["dispatch_binding"]}
            await call(runner,"POST",path+"/dispatch/run",404,run)
            test.assertEqual(local.calls,0)
            await call(approver,"POST",path+"/dispatch/approve",200,{**run,"consent":True})
            outcome=await call(runner,"POST",path+"/dispatch/run",200,run)
            test.assertEqual(outcome["status"],"completed")
            test.assertEqual(outcome["result"],generated)
            test.assertEqual(outcome["trust_level"],"untrusted")
            test.assertEqual(local.calls,1)

            # Import exactly the durable result, not a copied model response.
            kroot="/knowledge/"
            import_body={"kind":"task","source_id":task["task_id"],"source_version":1,
                         "request_key":"e2e-import","consent":True}
            item=await call(knowledge,"POST",kroot+private+"/ingest",201,import_body)
            test.assertEqual(item["content"],generated)
            test.assertEqual(item["source"]["kind"],"task")
            kid=item["knowledge_id"]
            await tool(publisher,"knowledge_get",{"namespace_id":private,"knowledge_id":kid},denied=True)
            imported=await tool(collaborator,"knowledge_get",{"namespace_id":private,"knowledge_id":kid})
            test.assertEqual(imported["source"],item["source"])
            promotion=await tool(collaborator,"knowledge_promote_request",{"source_namespace":private,
                "knowledge_id":kid,"source_version":1,"target_namespace":shared,"request_key":"e2e-promote"})
            pid=promotion["promotion_id"]
            await tool(publisher,"knowledge_get",{"namespace_id":shared,"knowledge_id":pid},denied=True)
            review=await call(review_content,"GET",kroot+shared+"/promotions/"+pid,200)
            test.assertEqual(review["content"],generated)
            await call(review_content,"POST",kroot+shared+"/promotions/"+pid+"/decision",200,
                {"approved":True,"expected_revision":1,"binding_hash":review["binding_hash"]})
            promoted=await tool(publisher,"knowledge_get",{"namespace_id":shared,"knowledge_id":pid})
            test.assertEqual(promoted["content"],generated)
            test.assertEqual(promoted["trust_level"],"untrusted")

            # Deliberate separate request and human decision; no auto-action
            # from model output or knowledge promotion.
            test.assertEqual(provider.calls,0)
            test.assertEqual(effects,[])
            payload={"operation":"create_issue","title":"Reviewed summary","body":promoted["content"]}
            action=await call(action_submitter,"POST","/actions",201,{"kind":"github.create",
                "payload":payload,"request_key":"e2e-action"})
            apath="/actions/"+action["action_id"]
            preview=await call(action_approver,"POST",apath+"/preview",200,{"worker":worker.user_id})
            test.assertEqual(preview["action"]["payload"],payload)
            arun={"approval_binding":preview["approval_binding"]}
            await call(action_runner,"POST",apath+"/run",404,arun)
            test.assertEqual(provider.calls,0)
            await call(action_approver,"POST",apath+"/decision",200,{**arun,"worker":worker.user_id,"approved":True})
            result=await call(action_runner,"POST",apath+"/run",200,arun)
            test.assertEqual(result["status"],"completed")
            test.assertEqual(result["result"]["number"],23)
            test.assertEqual(effects,[{"title":payload["title"],"body":generated}])
            await call(action_runner,"POST",apath+"/run",409,arun)
            test.assertEqual(provider.calls,1)

            # Cross-audience token cannot access the delivery listener.
            await call(delivery,"POST","/execution-events/claim",401,
                       headers={"Authorization":"Bearer worker.task-worker"})
            inbox=NativeEventInbox(directory/"inbox.sqlite","t",project)
            seen=[]
            for _ in range(8):
                event=await consume_once(delivery,inbox)
                if event is None:
                    break
                test.assertTrue(event["inserted"])
                seen.append(event["event_id"])
            test.assertEqual(len(set(seen)),6)
            test.assertIsNone(await consume_once(delivery,inbox))
            with closing(sqlite3.connect(inbox.path)) as db:
                events=[json.loads(row[0]) for row in db.execute("SELECT event_json FROM native_event_inbox")]
            test.assertEqual({e["task_id"] for e in events},{task["task_id"]})
            test.assertEqual({e["kind"] for e in events},{"intent.approval","intent.approved",
                "execution.admitted","execution.claimed","execution.started","execution.completed"})
            test.assertTrue(all(set(e)=={"tenant_id","project_id","task_id","event_id","kind","created_at"} for e in events))

            await call(review_content,"POST",kroot+shared+"/promotions/"+pid+"/revoke",200,{"expected_revision":2})
            await tool(publisher,"knowledge_get",{"namespace_id":shared,"knowledge_id":pid},denied=True)
            registry.set_enabled("d"*64,False)
            await call(knowledge,"GET",kroot+private+"/items/"+kid,401)
            await call(action_runner,"GET",apath,401)
            await call(delivery,"POST","/execution-events/claim",401)
    print("Native end-to-end: MCP pinned handoff, HTTP task, derived knowledge promotion, separate approved connector and durable task events verified")
