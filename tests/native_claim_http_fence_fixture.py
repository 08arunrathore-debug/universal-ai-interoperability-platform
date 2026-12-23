"""Live v18 HTTP acceptance of opt-in native task/workflow claim cooperation."""
import asyncio
from pathlib import Path
import tempfile
import time

import httpx

from platform_core.context_store import ContextStore
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_task_api import create_postgres_task_app
from platform_core.postgres_workflow_scheduler_api import create_postgres_workflow_scheduler_app
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.workload_identity import WorkloadRegistry


async def verify_http_claim_fence(test,database,roles,project,worker,reviewer,mappings,verifier,
        claims,scopes,peer,uri,task_id,pin,binding,*,blocked):
    """Use authenticated ASGI routes and real restricted PostgreSQL roles."""
    key=(worker.tenant_id,project)
    task_path=f"/v1/projects/{project}/tasks/{task_id}"
    schedule=f"/v1/projects/{project}/workflows/{pin['workflow_id']}/schedule"
    digest={"expected_digest":pin["content_hash"]}
    headers={"Authorization":"Bearer fixture"}

    def evidence():
        with database.transaction(read_only=True) as conn:
            def rows(table,columns,order):
                return conn.execute("SELECT "+columns+" FROM uai_persistence."+table+
                    " WHERE tenant_id=%s AND project_id=%s ORDER BY "+order,key).fetchall()
            return {
                "claims":rows("execution_claims","task_id,worker,claim_id","task_id"),
                "admissions":rows("execution_admissions","task_id,worker,binding,tokens","task_id"),
                "events":rows("execution_outbox","task_id,kind","task_id,kind"),
                "audit":rows("audit_events","operation,resource_id,actor_id","operation,resource_id,actor_id"),
                "attempts":rows("execution_attempts","task_id","task_id"),
                "outcomes":rows("execution_outcomes","task_id,status","task_id"),
                "consents":rows("local_dispatch_consents","task_id","task_id"),
            }

    original=claims.copy()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            registry.provision("e"*64,uri,worker.tenant_id,worker.user_id)
            targets=tuple(roles[name] for name in ("intent","execution","attempt","dispatch"))
            bindings=NativeServiceBindings(mappings)
            with test.assertRaises(ValueError):
                create_postgres_task_app(*targets,bindings,verifier,audit_store=audit,
                    workloads=registry,require_project_claim_fence=1)
            with test.assertRaises(ValueError):
                create_postgres_workflow_scheduler_app(roles["execution"],bindings,verifier,
                    audit_store=audit,workloads=registry,require_project_claim_fence="true")
            task_app=create_postgres_task_app(*targets,bindings,verifier,audit_store=audit,
                workloads=registry,require_project_claim_fence=True)
            schedule_app=create_postgres_workflow_scheduler_app(roles["execution"],bindings,verifier,
                audit_store=audit,workloads=registry,outbox_database=roles["outbox"],
                require_project_claim_fence=True)
            human_app=create_postgres_task_app(*targets,NativeHumanBindings(mappings),verifier,
                audit_store=audit)

            def transport(app):
                async def adapter(scope,receive,send):
                    await app({**scope,"uaip.verified_peer":peer},receive,send)
                return httpx.ASGITransport(app=adapter)

            async with httpx.AsyncClient(transport=transport(task_app),base_url="https://workload.example") as task, \
                    httpx.AsyncClient(transport=transport(schedule_app),base_url="https://workload.example") as workflow, \
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=human_app),base_url="https://human.example") as human:
                claims["scope"]=scopes+" context.read task.outbox.deliver"
                claims["sub"]="worker"
                before=evidence()
                if blocked:
                    for client,path,body in (
                            (task,task_path+"/admission/claim",{"binding":binding}),
                            (workflow,schedule+"/claim",{**digest,"task_id":task_id,"binding":binding}),
                            (workflow,schedule+"/claim-next",digest),
                            (workflow,schedule+"/worker-step",digest)):
                        response=await client.post(path,json=body,headers=headers)
                        test.assertEqual(response.status_code,409,response.text)
                        expected=("Task state changed; inspect current state" if client is task else
                                  "Workflow scheduling state changed; inspect current state")
                        test.assertEqual(response.json(),{"detail":expected})
                        test.assertEqual(response.headers["cache-control"],"no-store")
                    # A request body cannot override the trusted host policy.
                    response=await task.post(task_path+"/admission/claim",headers=headers,
                        json={"binding":binding,"require_project_claim_fence":False})
                    test.assertEqual(response.status_code,422)
                    test.assertEqual(evidence(),before)
                    return

                response=await task.post(task_path+"/admission/claim",json={"binding":binding},headers=headers)
                test.assertEqual(response.status_code,200,response.text)
                claim=response.json()
                test.assertEqual(claim["task_id"],task_id)
                test.assertFalse(claim["dispatch_enabled"])
                after=evidence()
                test.assertCountEqual(after["claims"],before["claims"]+[
                    (task_id,worker.user_id,claim["claim_id"])])
                test.assertCountEqual(after["events"],before["events"]+[(task_id,"execution.claimed")])
                test.assertCountEqual(after["audit"],before["audit"]+[
                    ("execution.claim",task_id,worker.user_id)])
                for name in ("admissions","attempts","outcomes","consents"):
                    test.assertEqual(after[name],before[name])
                claims["sub"]="reviewer"
                deadline=time.monotonic()+15
                while True:
                    state=await human.get(task_path+"/execution",headers=headers)
                    test.assertEqual(state.status_code,200,state.text)
                    if state.json()["status"]=="expired":
                        break
                    test.assertEqual(state.json()["status"],"claimed")
                    test.assertLess(time.monotonic(),deadline)
                    await asyncio.sleep(0.05)
                recovered=await human.post(task_path+"/execution/recover",
                    json={"claim_id":claim["claim_id"],"consent":True},headers=headers)
                test.assertEqual(recovered.status_code,200,recovered.text)
                test.assertEqual(recovered.json()["status"],"unknown")
                test.assertFalse(recovered.json()["dispatch_enabled"])
                final=evidence()
                test.assertEqual(final["claims"],after["claims"])
                test.assertCountEqual(final["outcomes"],after["outcomes"]+[(task_id,"unknown")])
                for name in ("admissions","attempts","consents"):
                    test.assertEqual(final[name],after[name])
    finally:
        claims.clear()
        claims.update(original)
