"""Required real TLS task-service deployment and approved local dispatch."""
import asyncio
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
from native_browser_fixture import enabled as browser_enabled, verify_finops_browser, verify_task_review_browser, verify_execution_review_browser
from platform_core.context_store import ContextStore
from platform_core.model_gateway import LocalModelTarget
from platform_core.native_task_service import load_config, prepare
from platform_core.native_task_claim_poller import NativeTaskClaimPoller, TaskClaimPollError
from platform_core.native_task_claim_journal import NativeTaskClaimJournal
from platform_core.native_task_poll_supervisor import NativeTaskPollSupervisor
from platform_core.native_task_poll_launcher import load_config as load_poll_config, check as check_poll, prepare as prepare_poll
from platform_core.native_task_claim_reconciliation import TaskPollReviewScope, reconcile_task_poll, acknowledge_task_poll
from platform_core.native_content_service import build_deployment
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin, _acquire_project_poll_lock, _acquire_project_supervision_lock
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
    scopes="platform.access task.usage.read task.read task.submit task.approve task.execution.approve task.execution.claim task.execution.recover task.local_dispatch.approve task.local_dispatch.run"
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
                obj["require_project_claim_fence"]=True
                obj["enable_task_claim_next"]=True
            cfg=load_config(private(audience+".json",json.dumps(obj)),worker=service)
            test.assertIs(cfg.require_project_claim_fence,service)
            test.assertIs(cfg.enable_task_claim_next,service)
            def introspect(request):
                token=parse_qs(request.content.decode()).get("token",[""])[0]
                return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,
                    "aud":audience,"scope":scopes.replace("task.usage.read ","") if token=="reviewer-limited" else scopes,"token_type":"Bearer","exp":time.time()+120}))
            return replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            human_config=config(human_socket,False)
            human=prepare(human_config,worker=False)
            review_deployment=build_deployment(replace(human_config,roles=tuple(
                row for row in human_config.roles if row[0]=="attempt")))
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
                review_root="/v1/task-review/projects/"+project+"/tasks"
                for asset in ("/task-review","/task-review-assets/review.js","/task-review-assets/review.css"):
                    response=await h.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                    test.assertEqual((await w.get(asset,headers={"Authorization":"Bearer worker"})).status_code,404)
                test.assertEqual((await h.get("/task-review",headers={"Host":"untrusted.example"})).status_code,403)
                test.assertEqual((await h.get(review_root,headers={"Origin":"https://untrusted.example"})).status_code,403)
                test.assertEqual((await h.get(review_root)).status_code,401)
                await call(w,"GET",review_root,"worker",404)
                objective="Summarize approved source <b>literal</b>"
                task=await call(h,"POST",path,"writer",201,{"target_agent":"agent","objective":objective,
                    "request_key":"supervised-task","capabilities":["text.generate"],
                    "context_refs":[{"context_id":context["context_id"],"version":1}],"max_tokens":32,"max_runtime_seconds":90})
                item=path+"/"+task["task_id"]
                decision={"approved":True,"expected_revision":1,"binding":task["binding"]}
                await call(w,"POST",item+"/decision","worker",404,decision)
                await call(h,"POST",item+"/decision","writer",404,decision)
                review_item=review_root+"/"+task["task_id"]
                review=(await call(h,"GET",review_item,"reviewer",200))
                test.assertEqual(review["objective"],objective)
                test.assertEqual(review["binding"],task["binding"])
                test.assertEqual(review["context_refs"],[{"context_id":context["context_id"],"version":"1"}])
                test.assertEqual((await call(h,"GET",review_item+"/events","reviewer",200))[0]["status"],"approval")
                origin=str(h.base_url).rstrip("/")
                consent={**decision,"consent":True}
                response=await h.post(review_item+"/decision",json=consent,
                    headers={"Authorization":"Bearer reviewer"})
                test.assertEqual(response.status_code,403)
                response=await h.post(review_item+"/decision",json={**consent,"consent":False},
                    headers={"Authorization":"Bearer reviewer","Origin":origin})
                test.assertEqual(response.status_code,422)
                response=await h.post(review_item+"/decision",json=consent,
                    headers={"Authorization":"Bearer writer","Origin":origin})
                test.assertEqual(response.status_code,404)
                if browser_enabled() and schema_version==18:
                    await verify_task_review_browser(root,origin,project,task["task_id"],objective,context["context_id"])
                else:
                    response=await h.post(review_item+"/decision",json=consent,
                        headers={"Authorization":"Bearer reviewer","Origin":origin})
                    test.assertEqual(response.status_code,200,response.text)
                    test.assertEqual(response.json()["status"],"approved")
                response=await h.post(review_item+"/decision",json=consent,
                    headers={"Authorization":"Bearer reviewer","Origin":origin})
                test.assertEqual(response.status_code,409)
                preview=await call(h,"POST",item+"/admission/preview","reviewer",200,{"worker":worker.user_id})
                inventory_path="/v1/projects/"+project+"/execution-inventory"
                inventory_alias="/v1/execution-review/projects/"+project+"/tasks"
                async def inventory_state(expected,reserved):
                    native=await call(h,"GET",inventory_path,"reviewer",200)
                    test.assertEqual(await call(h,"GET",inventory_alias,"reviewer",200),native)
                    rows=[row for row in native["items"] if row["task_id"]==task["task_id"]]
                    test.assertEqual(len(rows),1)
                    test.assertEqual(set(rows[0]),{"task_id","intent_status","execution_status","reserved_output_tokens","deadline"})
                    test.assertEqual(rows[0]["execution_status"],expected)
                    test.assertEqual(rows[0]["reserved_output_tokens"],reserved)
                    test.assertEqual(rows[0]["deadline"] is None,expected in ("not_admitted","admitted"))
                    test.assertNotIn(objective,json.dumps(native))
                    test.assertNotIn("Supervised result",json.dumps(native))
                await inventory_state("not_admitted",0)
                await call(w,"GET",inventory_path,"worker",404)
                await call(w,"GET",inventory_alias,"worker",404)
                test.assertEqual((await h.get(inventory_alias)).status_code,401)
                test.assertEqual((await h.get(inventory_alias,headers={"Origin":"https://untrusted.example"})).status_code,403)
                await call(w,"GET",item+"/admission/handoff","worker",404)
                await call(w,"GET",item+"/dispatch/handoff","worker",404)
                await call(h,"GET",item+"/claim/handoff","reviewer",404)
                await call(h,"GET",item+"/admission/handoff","reviewer",404)
                await call(h,"GET",item+"/dispatch/handoff","reviewer",404)
                await call(w,"GET",item+"/claim/handoff","worker",404)
                claim_next_path="/v1/projects/"+project+"/execution/claim-next"
                cohort_body={"task_ids":[task["task_id"]]}
                test.assertEqual(await call(w,"POST",claim_next_path,"worker",200,cohort_body),
                    {"state":"idle","claim":None,"dispatch_enabled":False})
                batch_path="/v1/projects/"+project+"/execution/claim-batch"
                batch_body={**cohort_body,"max_rounds":2,"interval_ms":100}
                test.assertEqual(await call(w,"POST",batch_path,"worker",200,batch_body),
                    dict(state="poll_limit",claim=None,dispatch_enabled=False,rounds=2))
                await call(h,"POST",batch_path,"reviewer",404,batch_body)
                await call(w,"POST",batch_path,"reviewer",403,batch_body)
                for invalid in ({"max_rounds":True},{"max_rounds":4},{"interval_ms":99},{"interval_ms":1001}):
                    await call(w,"POST",batch_path,"worker",422,{**batch_body,**invalid})
                with roles["execution"].transaction(read_only=True) as conn:
                    _acquire_project_supervision_lock(conn,worker,project)
                    await call(w,"POST",batch_path,"worker",409,batch_body)
                supervised_path="/v1/projects/"+project+"/execution/claim-supervised"
                supervised_body={**batch_body,"max_batches":2,"cooldown_ms":100}
                test.assertEqual(await call(w,"POST",supervised_path,"worker",200,supervised_body),
                    dict(state="batch_limit",claim=None,dispatch_enabled=False,rounds=4,batches=2))
                await call(h,"POST",supervised_path,"reviewer",404,supervised_body)
                await call(w,"POST",supervised_path,"reviewer",403,supervised_body)
                for invalid in ({"max_batches":True},{"max_batches":4},{"cooldown_ms":99},{"cooldown_ms":1001}):
                    await call(w,"POST",supervised_path,"worker",422,{**supervised_body,**invalid})
                with roles["execution"].transaction(read_only=True) as conn:
                    _acquire_project_supervision_lock(conn,worker,project)
                    await call(w,"POST",supervised_path,"worker",409,supervised_body)
                # A separate restricted-role connection holds the same lock.
                # Rollback must release it without any native execution writes.
                class RollbackPollLock(Exception):
                    pass
                try:
                    with roles["execution"].transaction(read_only=False) as conn:
                        _acquire_project_poll_lock(conn,worker,project)
                        await call(w,"POST",claim_next_path,"worker",409,cohort_body)
                        raise RollbackPollLock()
                except RollbackPollLock:
                    pass
                test.assertEqual(await call(w,"POST",claim_next_path,"worker",200,cohort_body),
                    {"state":"idle","claim":None,"dispatch_enabled":False})
                await inventory_state("not_admitted",0)
                await call(h,"POST",claim_next_path,"reviewer",404,cohort_body)
                await call(w,"POST",claim_next_path,"reviewer",403,cohort_body)
                await call(w,"POST",claim_next_path,"worker",422,{"task_ids":[]})
                await call(w,"POST",claim_next_path,"worker",422,{"task_ids":[task["task_id"]]*2})
                poll_journal=NativeTaskClaimJournal.initialize(private("poll-history.sqlite",""))
                conflict_journal=NativeTaskClaimJournal.initialize(private("poll-conflict.sqlite",""))
                poll_journal.upgrade()
                conflict_journal.upgrade()
                def review_scope(rounds=3,*,batch=False,supervised=False):
                    return TaskPollReviewScope(review_deployment,worker,worker_socket.getsockname()[1],
                        project,tuple(cohort_body["task_ids"]),rounds,0.1,server_guarded_batch=batch,
                        server_guarded_run=supervised,max_batches=2 if supervised else None,
                        batch_interval_seconds=0.1 if supervised else None)
                def poller(rounds=3,journal=None,*,batch=False):
                    tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
                    tls.minimum_version=ssl.TLSVersion.TLSv1_3
                    tls.load_cert_chain(root/"client.pem",root/"client.key")
                    return NativeTaskClaimPoller(port=worker_socket.getsockname()[1],tls=tls,
                        project=project,task_ids=cohort_body["task_ids"],max_rounds=rounds,interval_seconds=0.1,journal=journal,
                        review_pin=review_scope(rounds,batch=batch).pin if journal is not None else None,server_guarded_batch=batch)
                def supervisor(rounds=3,journal=poll_journal,*,batch=False,supervised=False):
                    tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
                    tls.minimum_version=ssl.TLSVersion.TLSv1_3
                    tls.load_cert_chain(root/"client.pem",root/"client.key")
                    return NativeTaskPollSupervisor(port=worker_socket.getsockname()[1],tls=tls,project=project,
                        task_ids=cohort_body["task_ids"],max_rounds=rounds,interval_seconds=0.1,
                        journal=journal,review_pin=review_scope(rounds,batch=batch,supervised=supervised).pin,max_batches=2,batch_interval_seconds=0.1,
                        server_guarded_batch=batch,server_guarded_run=supervised)
                # Existing HTTP 409 is intentionally indistinguishable from
                # other state conflicts; one batch stops and needs review.
                supervisor_conflict=NativeTaskClaimJournal.initialize(private("poll-supervisor-conflict.sqlite",""))
                supervisor_conflict.upgrade()
                blocked=supervisor(rounds=3,journal=supervisor_conflict,supervised=True)
                with roles["execution"].transaction(read_only=True) as conn:
                    _acquire_project_supervision_lock(conn,worker,project)
                    test.assertEqual(await call(w,"POST",claim_next_path,"worker",409,cohort_body),
                        {"detail":"Task state changed; inspect current state"})
                    with test.assertRaises(TaskClaimPollError):
                        await blocked.run("worker")
                    test.assertEqual(blocked.status(),{"state":"inspection_required","batches_started":2,
                        "batches_finished":0,"rounds":6,"dispatch_enabled":False})
                test.assertEqual(supervisor_conflict.snapshot()["pending_review"],1)
                record=supervisor_conflict.snapshot()["runs"][0]
                test.assertEqual(record["state"],"inspection_required")
                test.assertEqual(record["rounds"],6)
                test.assertEqual(record["max_rounds"],6)
                with test.assertRaises(RuntimeError):
                    await asyncio.to_thread(reconcile_task_poll,review_scope(batch=True),supervisor_conflict,
                        record["run_id"],reviewer)
                observed=await asyncio.to_thread(reconcile_task_poll,review_scope(supervised=True),supervisor_conflict,
                    record["run_id"],reviewer)
                test.assertFalse(observed["project_claim_pending"])
                test.assertEqual(observed["assigned_admissions"],0)
                await asyncio.to_thread(acknowledge_task_poll,review_scope(supervised=True),supervisor_conflict,
                    record["run_id"],reviewer,expected_review_digest=observed["review_digest"],confirmed=True)
                test.assertEqual(supervisor_conflict.snapshot()["pending_review"],0)
                test.assertEqual((await poller(rounds=1,journal=supervisor_conflict).run("worker"))["state"],"poll_limit")
                await inventory_state("not_admitted",0)
                poll_pin=review_scope(supervised=True).pin
                poll_cfg=load_poll_config(private("poll-launch.json",json.dumps({
                    "version":3,"server_guarded_run":True,"port":worker_socket.getsockname()[1],"project":project,
                    "task_ids":cohort_body["task_ids"],"max_rounds":3,"interval_seconds":0.1,
                    "max_batches":2,"batch_interval_seconds":0.1,
                    "ca":private("poll-ca.pem",(root/"ca.pem").read_text()),
                    "certificate":private("poll-client.pem",(root/"client.pem").read_text()),
                    "key":private("poll-client.key",(root/"client.key").read_text()),
                    "token_file":private("poll-token","worker"),"history_file":str(poll_journal.path),
                    "review_pin":{"poll_digest":poll_pin.poll_digest,"digest":poll_pin.digest}})))
                test.assertEqual(check_poll(poll_cfg),{"configuration_valid":True,"startup_gate_clear":True,
                    "native_authorization_checked":False,"dispatch_enabled":False})
                idle_supervisor,_,poll_token=prepare_poll(poll_cfg)
                idle=await idle_supervisor.run(poll_token)
                test.assertEqual(idle,{"state":"batch_limit","batches_started":2,"batches_finished":2,
                    "rounds":6,"claim":None,"dispatch_enabled":False})
                test.assertEqual(poll_journal.snapshot()["pending_review"],0)
                test.assertEqual(poll_journal.snapshot()["runs"][0]["state"],"poll_limit")
                test.assertEqual(len(poll_journal.snapshot()["runs"]),1)
                test.assertEqual(poll_journal.snapshot()["runs"][0]["rounds"],6)
                await inventory_state("not_admitted",0)
                test.assertEqual(local.calls,0)
                workflow_service=None
                pin=None
                async def claim_after_admission():
                    nonlocal workflow_service,pin
                    admitted=await call(h,"GET",usage_path,"reviewer",200)
                    test.assertEqual(admitted["states"]["admitted"],{"count":1,"reserved_output_tokens":32})
                    test.assertEqual(admitted["remaining_output_tokens"],96)
                    await inventory_state("admitted",32)
                    handoff=await call(w,"GET",item+"/admission/handoff","worker",200)
                    test.assertEqual(handoff,{"task_id":task["task_id"],"binding":preview["binding"],
                                               "reserved_tokens":32,"dispatch_enabled":False})
                    await call(w,"GET",item+"/admission/handoff","reviewer",403)
                    await inventory_state("admitted",32)
                    await call(w,"POST",item+"/admission/claim","reviewer",403,{"binding":preview["binding"]})
                    with roles["execution"].transaction(read_only=False) as conn:
                        _acquire_project_poll_lock(conn,worker,project)
                        await call(w,"POST",item+"/admission/claim","worker",409,{"binding":preview["binding"]})
                        test.assertEqual(await call(w,"GET",item+"/admission/handoff","worker",200),handoff)
                    with roles["execution"].transaction(read_only=True) as conn:
                        _acquire_project_supervision_lock(conn,worker,project)
                        test.assertEqual(await call(w,"POST",item+"/admission/claim","worker",409,{"binding":preview["binding"]}),
                            {"detail":"Task state changed; inspect current state"})
                        await call(w,"POST",claim_next_path,"worker",409,cohort_body)
                        test.assertEqual(await call(w,"GET",item+"/admission/handoff","worker",200),handoff)
                    await inventory_state("admitted",32)
                    test.assertEqual(local.calls,0)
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
                        selected=await supervisor(supervised=True).run("worker")
                        test.assertEqual(selected["state"],"claim_acquired")
                        test.assertEqual(selected["batches_started"],1)
                        test.assertEqual(selected["rounds"],1)
                        test.assertFalse(selected["dispatch_enabled"])
                        claim=selected["claim"]
                        test.assertEqual(claim["binding"],handoff["binding"])
                        observed=poll_journal.snapshot()
                        test.assertEqual(observed["pending_review"],1)
                        test.assertEqual(observed["runs"][0]["state"],"claim_acquired")
                        test.assertNotIn(claim["claim_id"],json.dumps(observed))
                        with test.assertRaises(RuntimeError):
                            check_poll(poll_cfg)
                        locally_blocked=supervisor(supervised=True)
                        with test.assertRaises(TaskClaimPollError):
                            await locally_blocked.run("worker")
                        test.assertEqual(locally_blocked.status()["rounds"],0)
                        test.assertEqual(locally_blocked.status()["batches_started"],0)
                    await call(w,"POST",claim_next_path,"worker",409,cohort_body)
                    blocked_poller=poller(journal=conflict_journal)
                    with test.assertRaises(TaskClaimPollError):
                        await blocked_poller.run("worker")
                    test.assertEqual(blocked_poller.status(),
                        {"state":"inspection_required","rounds":1,"dispatch_enabled":False})
                    test.assertEqual(conflict_journal.snapshot()["pending_review"],1)
                    test.assertEqual(conflict_journal.snapshot()["runs"][0]["state"],"inspection_required")
                    row=conflict_journal.snapshot()["runs"][0]
                    observed=await asyncio.to_thread(reconcile_task_poll,review_scope(),conflict_journal,row["run_id"],reviewer)
                    test.assertTrue(observed["project_claim_pending"])
                    test.assertEqual(observed["assigned_states"],{"claimed":1})
                    with test.assertRaisesRegex(RuntimeError,"nonterminal"):
                        await asyncio.to_thread(acknowledge_task_poll,review_scope(),conflict_journal,
                            row["run_id"],reviewer,expected_review_digest=observed["review_digest"],confirmed=True)
                    await call(w,"GET",item+"/admission/handoff","worker",409)
                    claimed=await call(h,"GET",usage_path,"reviewer",200)
                    test.assertEqual(claimed["states"]["claimed"],{"count":1,"reserved_output_tokens":32})
                    await inventory_state("claimed",32)
                    return claim

                async def before_dispatch(claim):
                    handoff=await call(h,"GET",item+"/claim/handoff","reviewer",200)
                    test.assertEqual(set(handoff),{"task_id","claim_id","worker","deadline","dispatch_enabled"})
                    test.assertEqual(handoff["claim_id"],claim["claim_id"])
                    test.assertFalse(handoff["dispatch_enabled"])
                    await call(h,"GET",item+"/claim/handoff","writer",404)
                    await call(w,"GET",item+"/dispatch/handoff","worker",404)
                    dispatch=await call(h,"POST",item+"/dispatch/preview","reviewer",200,{"claim_id":handoff["claim_id"]})
                    body={"claim_id":claim["claim_id"],"dispatch_binding":dispatch["dispatch_binding"]}
                    await call(h,"POST",item+"/dispatch/run","reviewer",404,body)
                    with patch("platform_core.postgres_local_dispatch.LiteLLMLocalClient",return_value=local):
                        await call(w,"POST",item+"/dispatch/run","worker",404,body)
                    test.assertEqual(local.calls,0)
                    return body

                for asset in ("/execution-review","/execution-review-assets/review.js","/execution-review-assets/review.css"):
                    response=await h.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                    test.assertEqual((await w.get(asset,headers={"Authorization":"Bearer worker"})).status_code,404)
                if browser_enabled() and schema_version==18:
                    body=await verify_execution_review_browser(root,origin,project,task["task_id"],worker.user_id,
                        preview["binding"],claim_after_admission,before_dispatch)
                else:
                    await call(h,"POST",item+"/admission/approve","reviewer",200,
                        {"worker":worker.user_id,"binding":preview["binding"],"consent":True})
                    claim=await claim_after_admission()
                    body=await before_dispatch(claim)
                    await call(h,"POST",item+"/dispatch/approve","reviewer",200,{**body,"consent":True})
                test.assertEqual(local.calls,0)
                handoff=await call(w,"GET",item+"/dispatch/handoff","worker",200)
                test.assertEqual(set(handoff),{"task_id","claim_id","dispatch_binding","deadline","dispatch_enabled"})
                test.assertEqual(handoff["claim_id"],body["claim_id"])
                test.assertEqual(handoff["dispatch_binding"],body["dispatch_binding"])
                test.assertFalse(handoff["dispatch_enabled"])
                test.assertEqual(local.calls,0)
                await call(w,"GET",item+"/dispatch/handoff","reviewer",403)
                await inventory_state("claimed",32)
                with patch("platform_core.postgres_local_dispatch.LiteLLMLocalClient",return_value=local):
                    result=await call(w,"POST",item+"/dispatch/run","worker",200,
                                      {"claim_id":handoff["claim_id"],"dispatch_binding":handoff["dispatch_binding"]})
                    test.assertEqual(result["result"],"Supervised result")
                    await call(w,"POST",item+"/dispatch/run","worker",409,body)
                    test.assertEqual(local.calls,1)
                if workflow_service is not None:
                    from native_v19_workflow_service_fixture import verify_recovered_workflow_launcher
                    await verify_recovered_workflow_launcher(test,root,dsn,role_dsns,pin,recovery_activation)
                    test.assertEqual(local.calls,1)
                await call(w,"GET",item+"/dispatch/handoff","worker",409)
                await call(h,"GET",item+"/claim/handoff","reviewer",409)
                await inventory_state("completed",32)
                # Independently observed completion above; only then attest
                # the local records. Attestation does not mutate PostgreSQL.
                for journal in (poll_journal,conflict_journal):
                    snapshot=journal.snapshot()
                    if snapshot["pending_review"]:
                        row=snapshot["runs"][0]
                        scope=review_scope(supervised=journal is poll_journal)
                        observed=await asyncio.to_thread(reconcile_task_poll,scope,journal,row["run_id"],reviewer)
                        test.assertEqual(observed["assigned_states"],{"completed":1})
                        test.assertFalse(observed["project_claim_pending"])
                        with test.assertRaises(RuntimeError):
                            journal.acknowledge(row["run_id"],row["scope_digest"],confirmed=True)
                        receipt=await asyncio.to_thread(acknowledge_task_poll,scope,journal,row["run_id"],
                            reviewer,expected_review_digest=observed["review_digest"],confirmed=True)
                        test.assertEqual(journal.snapshot()["runs"][0]["review_receipt"],receipt["receipt"])
                    test.assertEqual(journal.snapshot()["pending_review"],0)
                test.assertEqual((await poller(1,journal=poll_journal,batch=True).run("worker"))["state"],"poll_limit")
                test.assertEqual(await call(w,"POST",claim_next_path,"worker",200,cohort_body),
                    {"state":"idle","claim":None,"dispatch_enabled":False})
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
                review_result=await call(h,"GET",review_item+"/execution","reviewer",200)
                test.assertEqual(review_result["result"],"Supervised result")
                test.assertEqual(review_result["trust_level"],"untrusted")
                test.assertNotIn("binding",str(review_result))
                await call(h,"GET",item,"worker",403)
                # All supported task deployment profiles expose the human-only
                # review alias; completed claims are excluded from the cohort.
                review_response=await h.post("/v1/worker-recovery/preview",
                    json={"project":project,"workers":[worker.user_id]},
                    headers={"Authorization":"Bearer reviewer","Origin":origin})
                test.assertEqual(review_response.status_code,200,review_response.text)
                test.assertEqual(review_response.json()["claims"],[])
                test.assertFalse(review_response.json()["dispatch_enabled"])
                # Exercise the actual launcher option on two distinct admissions
                # without changing the primary FinOps/usage or v19 recovery fixture.
                if schema_version==18:
                    fence_project="native-supervised-task-fence"
                    with database.transaction() as conn:
                        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(fence_project,))
                        for actor in (writer,reviewer,worker):
                            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",
                                         (fence_project,actor.user_id))
                    admin.provision_model("t",fence_project,"model",LocalModelTarget("fixture:tag","a"*64,64))
                    admin.provision_agent("t",fence_project,"agent","model",["text.generate"])
                    ExecutionBudgetAdmin(database).provision("t",fence_project,32)
                    fence_path="/v1/projects/"+fence_project+"/tasks"
                    admitted_pair=[]
                    for name in ("first","second"):
                        candidate=await call(h,"POST",fence_path,"writer",201,
                            {"target_agent":"agent","objective":"Disposable claim fence",
                             "request_key":"supervised-fence-"+name,"capabilities":["text.generate"],
                             "context_refs":[],"max_tokens":16,"max_runtime_seconds":1})
                        candidate_path=fence_path+"/"+candidate["task_id"]
                        await call(h,"POST",candidate_path+"/decision","reviewer",200,
                            {"approved":True,"expected_revision":1,"binding":candidate["binding"]})
                        bound=await call(h,"POST",candidate_path+"/admission/preview","reviewer",200,
                            {"worker":worker.user_id})
                        await call(h,"POST",candidate_path+"/admission/approve","reviewer",200,
                            {"worker":worker.user_id,"binding":bound["binding"],"consent":True})
                        admitted_pair.append((candidate_path,bound["binding"],candidate["task_id"]))

                    def inventory():
                        with database.transaction(read_only=True) as conn:
                            def rows(table,columns):
                                return conn.execute("SELECT "+columns+" FROM uai_persistence."+table+
                                    " WHERE tenant_id='t' AND project_id=%s ORDER BY 1,2",(fence_project,)).fetchall()
                            return dict(claims=rows("execution_claims","task_id,claim_id"),
                                events=rows("execution_outbox","task_id,kind"),
                                audit=rows("audit_events","operation,resource_id"),
                                admissions=rows("execution_admissions","task_id,tokens"),
                                outcomes=rows("execution_outcomes","task_id,status"),
                                attempts=rows("execution_attempts","task_id,attempt_id"),
                                consents=rows("local_dispatch_consents","task_id,claim_id"))

                    first,second=admitted_pair
                    before=inventory()
                    cohort_path="/v1/projects/"+fence_project+"/execution/claim-next"
                    async def acquire(candidate,ordered,*,batch=False,supervised=False):
                        body={"task_ids":[item[2] for item in ordered]}
                        if supervised:
                            selected=await call(w,"POST",cohort_path.replace("claim-next","claim-supervised"),"worker",200,
                                {**body,"max_rounds":2,"interval_ms":100,"max_batches":2,"cooldown_ms":100})
                            test.assertEqual(selected["rounds"],1)
                            test.assertEqual(selected["batches"],1)
                        elif batch:
                            selected=await call(w,"POST",cohort_path.replace("claim-next","claim-batch"),"worker",200,
                                {**body,"max_rounds":2,"interval_ms":100})
                            test.assertEqual(selected["rounds"],1)
                        else:
                            selected=await call(w,"POST",cohort_path,"worker",200,body)
                        test.assertEqual(selected["state"],"claim_acquired")
                        test.assertFalse(selected["dispatch_enabled"])
                        acquired=selected["claim"]
                        test.assertEqual(acquired["binding"],candidate[1])
                        test.assertEqual(acquired["task_id"],candidate[2])
                        test.assertFalse(acquired["dispatch_enabled"])
                        return acquired

                    def check_acquired(prior,current,candidate,acquired):
                        test.assertCountEqual(current["claims"],prior["claims"]+[
                            (candidate[2],acquired["claim_id"])])
                        test.assertCountEqual(current["events"],prior["events"]+[(candidate[2],"execution.claimed")])
                        test.assertCountEqual(current["audit"],prior["audit"]+[("execution.claim",candidate[2])])
                        for key in ("admissions","outcomes","attempts","consents"):
                            test.assertEqual(current[key],prior[key])

                    async def blocked(candidate):
                        result=await call(w,"POST",candidate[0]+"/admission/claim","worker",409,
                            {"binding":candidate[1]})
                        test.assertEqual(result,{"detail":"Task state changed; inspect current state"})

                    async def expired(candidate):
                        deadline=time.monotonic()+15
                        while True:
                            observed=await call(h,"GET",candidate[0]+"/execution","reviewer",200)
                            if observed["status"]=="expired":
                                return
                            test.assertEqual(observed["status"],"claimed")
                            test.assertLess(time.monotonic(),deadline)
                            await asyncio.sleep(0.05)

                    async def quarantine(candidate,acquired):
                        result=await call(h,"POST",candidate[0]+"/execution/recover","reviewer",200,
                            {"claim_id":acquired["claim_id"],"consent":True})
                        test.assertEqual(result["status"],"unknown")
                        test.assertFalse(result["dispatch_enabled"])

                    first_claim=await acquire(first,[first,second],batch=True)
                    after=inventory()
                    check_acquired(before,after,first,first_claim)
                    await blocked(second)
                    await call(w,"POST",cohort_path,"worker",409,{"task_ids":[second[2]]})
                    await expired(first)
                    await blocked(second)
                    await call(w,"POST",cohort_path,"worker",409,{"task_ids":[second[2]]})
                    test.assertEqual(inventory(),after)
                    # The cohort browser uses the same scoped attempt role as
                    # the atomic recovery store; no dispatch or new permission.
                    from native_browser_fixture import browser
                    recovery_root="/v1/worker-recovery/"
                    cohort={"project":fence_project,"workers":[worker.user_id]}
                    auth={"Authorization":"Bearer reviewer","Origin":origin}
                    for asset in ("/worker-recovery","/worker-recovery-assets/console.js",
                                  "/worker-recovery-assets/console.css"):
                        response=await h.get(asset)
                        test.assertEqual(response.status_code,200)
                        test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                        test.assertEqual((await w.get(asset,headers={"Authorization":"Bearer worker"})).status_code,404)
                    await call(w,"POST",recovery_root+"preview","worker",404,cohort)
                    test.assertEqual((await h.post(recovery_root+"preview",json=cohort,
                        headers={"Authorization":"Bearer reviewer"})).status_code,403)
                    reviewed=await h.post(recovery_root+"preview",json=cohort,headers=auth)
                    test.assertEqual(reviewed.status_code,200,reviewed.text)
                    snapshot=reviewed.json()
                    test.assertEqual(snapshot["expired_count"],1)
                    test.assertEqual(snapshot["claims"][0]["claim_id"],first_claim["claim_id"])
                    test.assertEqual(snapshot["claims"][0]["task_id"],first[2])
                    test.assertNotIn("objective",str(snapshot))
                    confirmation={**cohort,"expected_review_digest":snapshot["review_digest"],"consent":True}
                    no_consent=await h.post(recovery_root+"quarantine",
                        json={**confirmation,"consent":False},headers=auth)
                    test.assertEqual(no_consent.status_code,422)
                    test.assertEqual(inventory(),after)
                    if browser_enabled():
                        async with browser(root,origin,"/worker-recovery") as ui:
                            await ui.fill("token","reviewer")
                            await ui.fill("project",fence_project)
                            await ui.fill("workers",worker.user_id)
                            await ui.click("review")
                            await ui.wait("document.querySelectorAll('#claims tbody tr').length===1",
                                "reviewed expired claim")
                            await ui.wait("document.getElementById('claims').textContent.includes("+json.dumps(first_claim["claim_id"])+")",
                                "exact expired claim identifier")
                            await ui.wait("!document.getElementById('token').value&&localStorage.length===0&&sessionStorage.length===0",
                                "recovery token stays in memory")
                            await ui.wait("document.getElementById('apply').disabled","consent required")
                            await ui.click("consent")
                            await ui.click("apply")
                            await ui.wait("document.getElementById('result').textContent.includes('1 claims quarantined as unknown')",
                                "confirmed quarantine")
                            await ui.click("disconnect")
                            await ui.wait("document.getElementById('claims').textContent===''&&document.getElementById('result').textContent===''",
                                "recovery disconnect clears metadata")
                    else:
                        changed=await h.post(recovery_root+"quarantine",json=confirmation,headers=auth)
                        test.assertEqual(changed.status_code,200,changed.text)
                        test.assertEqual(changed.json()["quarantined_count"],1)
                        test.assertFalse(changed.json()["dispatch_enabled"])
                    replay=await h.post(recovery_root+"quarantine",json=confirmation,headers=auth)
                    test.assertEqual(replay.status_code,409)
                    cleared=inventory()
                    test.assertCountEqual(cleared["outcomes"],[(first[2],"unknown")])
                    test.assertEqual(cleared["admissions"],before["admissions"])
                    test.assertEqual(cleared["attempts"],[])
                    test.assertEqual(cleared["consents"],[])
                    await call(w,"POST",cohort_path,"worker",409,{"task_ids":[second[2],first[2]]})
                    test.assertEqual(inventory(),cleared)
                    second_claim=await acquire(second,[second],supervised=True)
                    check_acquired(cleared,inventory(),second,second_claim)
                    await expired(second)
                    await quarantine(second,second_claim)
                    final=inventory()
                    test.assertCountEqual(final["outcomes"],[(first[2],"unknown"),(second[2],"unknown")])
                    test.assertEqual(final["admissions"],before["admissions"])
                    test.assertEqual(final["attempts"],[])
                    test.assertEqual(final["consents"],[])
                    test.assertEqual(local.calls,1)
                registry.set_enabled(fingerprint,False)
                denied_poller=poller(journal=poll_journal)
                with test.assertRaises(TaskClaimPollError):
                    await denied_poller.run("worker")
                test.assertEqual(denied_poller.status()["rounds"],1)
                test.assertEqual(denied_poller.status()["state"],"inspection_required")
                test.assertEqual(poll_journal.snapshot()["pending_review"],1)
                test.assertEqual((await w.get("/readyz")).status_code,401)
                await call(w,"GET",item,"worker",401)
            async with client(worker_socket) as anonymous:
                with test.assertRaises(httpx.HTTPError):
                    await anonymous.get("/readyz")
    print("Native supervised task: real TLS human approval, mTLS claim, consent-bound deterministic dispatch, durable result and replay denial verified")

