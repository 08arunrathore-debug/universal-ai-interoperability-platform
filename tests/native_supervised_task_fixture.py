"""Required real TLS task-service deployment and approved local dispatch."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import ssl
import tempfile
import time
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
from psycopg.conninfo import conninfo_to_dict

from native_mcp_tls_fixture import _certificates, _listener, _serve, _Stream
from native_browser_fixture import enabled as browser_enabled, verify_finops_browser
from platform_core.context_store import ContextStore
from platform_core.model_gateway import LocalModelTarget
from platform_core.native_task_service import load_config, prepare
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin
from platform_core.token_verifier import TokenVerifier
from platform_core.workload_identity import WorkloadRegistry


async def verify_supervised_task(test,database,dsn,roles,role_dsns,writer,reviewer,worker,*,schema_version=18,recovery_activation=None,workflow_fixture=None):
    project="native-supervised-task" if recovery_activation is None else "v19-recovered-supervised-task"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,reviewer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,actor.user_id))
    context=PostgresContextStore(roles["context"]).publish(writer,project,"Fixture input","Supervised pinned source")
    admin=DeploymentAdmin(database,schema_version=19 if schema_version==19 else None,recovery_activation=recovery_activation)
    admin.provision_model("t",project,"model",LocalModelTarget("fixture:tag","a"*64,64))
    admin.provision_agent("t",project,"agent","model",["text.generate"])
    ExecutionBudgetAdmin(database,schema_version=19 if schema_version==19 else None,
        recovery_activation=recovery_activation).provision("t",project,128)
    params=conninfo_to_dict(dsn)
    issuer="https://issuer.example"
    scopes="platform.access task.usage.read task.read task.submit task.approve task.execution.approve task.execution.claim task.local_dispatch.approve task.local_dispatch.run"
    with tempfile.TemporaryDirectory() as directory,_listener() as human_socket,_listener() as worker_socket:
        root=Path(directory)
        _certificates(root)
        def private(name,data):
            path=root/name
            path.write_text(data)
            path.chmod(0o600)
            return str(path)
        ca=private("db-ca.pem",Path(params["sslrootcert"]).read_text())
        specs={}
        for name in ("intent","execution","attempt","dispatch"):
            target=conninfo_to_dict(role_dsns[name])
            specs[name]={"role":target["user"],"password_file":private(name+".secret",target["password"])}
        audit_path=private("worker.sqlite","")
        registry=WorkloadRegistry(ContextStore(audit_path))
        fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())).hexdigest()
        registry.provision(fingerprint,"spiffe://fixture.example/native-tls","t",worker.user_id)
        def config(sock,service):
            audience="task-worker" if service else "task-human"
            principals={"worker":worker,"reviewer":reviewer} if service else {"writer":writer,"reviewer":reviewer,"reviewer-limited":reviewer}
            obj={"version":1,"port":sock.getsockname()[1],"database":params["dbname"],
                "host":params["host"],"db_port":int(params["port"]),"db_ca":ca,"roles":specs,
                "issuer":issuer,"introspection_endpoint":issuer+"/introspect",
                "client_id":"fixture","client_secret_file":private(audience+".secret","fixture"),
                "audience":audience,"identities":[{"subject":subject,"tenant":actor.tenant_id,
                    "user":actor.user_id} for subject,actor in principals.items()],
                "certificate":str(root/"server.pem"),"key":str(root/"server.key"),
                "audit_path":audit_path if service else private("human.sqlite",""),"monitor_interval":30}
            if schema_version==19:
                obj["schema_version"]=19
            if recovery_activation is not None:
                obj["recovery_activation"]=recovery_activation
            if service:
                obj["client_ca"]=str(root/"ca.pem")
            cfg=load_config(private(audience+".json",json.dumps(obj)),worker=service)
            def introspect(request):
                token=parse_qs(request.content.decode()).get("token",[""])[0]
                return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,
                    "aud":audience,"scope":scopes.replace("task.usage.read ","") if token=="reviewer-limited" else scopes,"token_type":"Bearer","exp":time.time()+120}))
            return replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            human=prepare(config(human_socket,False),worker=False)
            service=prepare(config(worker_socket,True),worker=True)
        test.assertEqual(service.ssl.verify_mode,ssl.CERT_REQUIRED)
        test.assertEqual(human.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
        def client(sock,cert=False):
            ssl_context=ssl.create_default_context(cafile=str(root/"ca.pem"))
            if cert:
                ssl_context.load_cert_chain(root/"client.pem",root/"client.key")
            return httpx.AsyncClient(verify=ssl_context,trust_env=False,timeout=15,
                base_url=f"https://127.0.0.1:{sock.getsockname()[1]}")
        class Local:
            calls=0
            async def complete(self,target,messages,max_tokens):
                self.calls+=1
                test.assertEqual(target.digest,"a"*64)
                test.assertIn("Supervised pinned source",messages[0]["content"])
                return {"text":"Supervised result","usage":{"prompt_tokens":20,"completion_tokens":4}}
        local=Local()
        path="/v1/projects/"+project+"/tasks"
        async with _serve(human,human_socket),_serve(service,worker_socket):
            async with client(human_socket) as h,client(worker_socket,True) as w:
                async def call(client,method,url,subject,status,body=None):
                    result=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(result.status_code,status)
                    return result.json()
                test.assertEqual((await h.get("/readyz")).json(),{"status":"ready"})
                test.assertEqual((await w.get("/readyz")).json(),{"status":"ready"})
                usage_path="/v1/projects/"+project+"/execution-usage"
                finops_path="/v1/finops/projects/"+project+"/usage"
                for asset in ("/finops","/finops-assets/dashboard.js","/finops-assets/dashboard.css"):
                    response=await h.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertEqual(response.headers["cache-control"],"no-store")
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                    test.assertEqual((await w.get(asset,headers={"Authorization":"Bearer worker"})).status_code,404)
                test.assertEqual((await h.get("/finops",headers={"Host":"untrusted.example"})).status_code,403)
                test.assertEqual((await h.get(finops_path,headers={"Origin":"https://untrusted.example"})).status_code,403)
                test.assertEqual((await h.get(finops_path,headers={"Sec-Fetch-Site":"cross-site"})).status_code,403)
                test.assertEqual((await h.get(finops_path)).status_code,401)
                await call(h,"GET",finops_path,"reviewer-limited",403)
                await call(w,"GET",finops_path,"worker",404)
                await call(h,"POST",finops_path,"reviewer",405,{})
                empty=await call(h,"GET",usage_path,"reviewer",200)
                test.assertEqual(empty["reserved_output_tokens"],0)
                test.assertEqual(empty["remaining_output_tokens"],128)
                if schema_version==19:
                    test.assertEqual(empty["provider_usage"]["models"],[])
                    test.assertEqual(empty["provider_usage"]["measured_prompt_tokens"],"0")
                else:
                    test.assertNotIn("provider_usage",empty)
                if recovery_activation is not None:
                    await call(h,"GET","/v1/projects/v19-after-release/execution-usage","reviewer",404)
                await call(w,"GET",usage_path,"worker",404)
                task=await call(h,"POST",path,"writer",201,{"target_agent":"agent","objective":"Summarize approved source",
                    "request_key":"supervised-task","capabilities":["text.generate"],
                    "context_refs":[{"context_id":context["context_id"],"version":1}],"max_tokens":32,"max_runtime_seconds":90})
                item=path+"/"+task["task_id"]
                decision={"approved":True,"expected_revision":1,"binding":task["binding"]}
                await call(w,"POST",item+"/decision","worker",404,decision)
                await call(h,"POST",item+"/decision","writer",404,decision)
                await call(h,"POST",item+"/decision","reviewer",200,decision)
                preview=await call(h,"POST",item+"/admission/preview","reviewer",200,{"worker":worker.user_id})
                await call(h,"POST",item+"/admission/approve","reviewer",200,
                    {"worker":worker.user_id,"binding":preview["binding"],"consent":True})
                admitted=await call(h,"GET",usage_path,"reviewer",200)
                test.assertEqual(admitted["states"]["admitted"],{"count":1,"reserved_output_tokens":32})
                test.assertEqual(admitted["remaining_output_tokens"],96)
                await call(w,"POST",item+"/admission/claim","reviewer",403,{"binding":preview["binding"]})
                workflow_service=None
                if workflow_fixture is not None:
                    from native_v19_workflow_service_fixture import (
                        create_v19_workflow_service,run_v19_workflow_service,verify_recovered_workflow_denials,
                    )
                    raw_roles,deployment=workflow_fixture
                    workflow_service,pin=create_v19_workflow_service(test,database,raw_roles,deployment,
                        writer,worker,project,task["task_id"])
                    await verify_recovered_workflow_denials(test,database,raw_roles,workflow_service.deployment,pin)
                    report=await run_v19_workflow_service(test,workflow_service,"claim_acquired")
                    claim=report["attention"]["claim"]
                    test.assertEqual(claim["task_id"],task["task_id"])
                    test.assertEqual(local.calls,0)
                    await call(w,"POST",item+"/admission/claim","worker",409,{"binding":preview["binding"]})
                else:
                    claim=await call(w,"POST",item+"/admission/claim","worker",200,{"binding":preview["binding"]})
                claimed=await call(h,"GET",usage_path,"reviewer",200)
                test.assertEqual(claimed["states"]["claimed"],{"count":1,"reserved_output_tokens":32})
                dispatch=await call(h,"POST",item+"/dispatch/preview","reviewer",200,{"claim_id":claim["claim_id"]})
                body={"claim_id":claim["claim_id"],"dispatch_binding":dispatch["dispatch_binding"]}
                await call(h,"POST",item+"/dispatch/run","reviewer",404,body)
                with patch("platform_core.postgres_local_dispatch.LiteLLMLocalClient",return_value=local):
                    await call(w,"POST",item+"/dispatch/run","worker",404,body)
                    test.assertEqual(local.calls,0)
                    await call(h,"POST",item+"/dispatch/approve","reviewer",200,{**body,"consent":True})
                    result=await call(w,"POST",item+"/dispatch/run","worker",200,body)
                    test.assertEqual(result["result"],"Supervised result")
                    await call(w,"POST",item+"/dispatch/run","worker",409,body)
                    test.assertEqual(local.calls,1)
                if workflow_service is not None:
                    from platform_core.native_workflow_service import NativeWorkflowService
                    restarted=NativeWorkflowService(workflow_service.deployment,[pin],max_rounds=1)
                    terminal=await run_v19_workflow_service(test,restarted,"completed")
                    test.assertIsNone(terminal["attention"])
                    test.assertEqual(local.calls,1)
                usage=await call(h,"GET",usage_path,"reviewer",200)
                test.assertEqual(usage["states"]["completed"],{"count":1,"reserved_output_tokens":32})
                test.assertEqual(usage["reported_completed_output_tokens"],4)
                test.assertEqual(usage["remaining_output_tokens"],96)
                test.assertEqual(usage["billing_status"],"not_accounted")
                test.assertNotIn("Supervised result",json.dumps(usage))
                if schema_version==19:
                    test.assertEqual(usage["provider_usage"],{
                        "source":"local_provider_report","coverage_basis":"completed_execution_records",
                        "completed_executions":1,"measured_completed_executions":1,
                        "unmeasured_completed_executions":0,"measured_prompt_tokens":"20",
                        "measured_completion_tokens":4,"unmeasured_reported_completion_tokens":0,
                        "models":[{"model":"fixture:tag","model_digest":"a"*64,
                            "completed_executions":1,"prompt_tokens":"20","completion_tokens":4,
                            "reserved_output_tokens":32}]})
                else:
                    test.assertNotIn("provider_usage",usage)
                test.assertEqual(await call(h,"GET",finops_path,"reviewer",200),usage)
                if browser_enabled():
                    await verify_finops_browser(root,str(h.base_url).rstrip("/"),project,schema_version=schema_version)
                state=await call(h,"GET",item+"/execution","reviewer",200)
                test.assertEqual(state["outcome"]["result"],"Supervised result")
                await call(h,"GET",item,"worker",403)
                registry.set_enabled(fingerprint,False)
                test.assertEqual((await w.get("/readyz")).status_code,401)
                await call(w,"GET",item,"worker",401)
            async with client(worker_socket) as anonymous:
                with test.assertRaises(httpx.HTTPError):
                    await anonymous.get("/readyz")
    print("Native supervised task: real TLS human approval, mTLS claim, consent-bound deterministic dispatch, durable result and replay denial verified")
