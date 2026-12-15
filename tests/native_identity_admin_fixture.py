"""Real TLS deprovisioning and previously consented task execution denial."""
from dataclasses import replace
import json
import os
from pathlib import Path
import ssl
import tempfile
import time
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
import psycopg
from psycopg.conninfo import conninfo_to_dict

from native_mcp_tls_fixture import _certificates, _listener, _serve, _Stream
from platform_core.native_health_monitor import Target, probe
from native_browser_fixture import enabled as browser_enabled, confirm_in_browser
from platform_core.context_store import AccessDenied, Principal
from platform_core.model_gateway import LocalModelTarget
from platform_core.native_identity_admin_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin, PostgresExecutionAdmission
from platform_core.postgres_identity_admin import PostgresIdentityAdministration
from platform_core.postgres_local_dispatch import PostgresLocalDispatch
from platform_core.postgres_membership_admin import PostgresMembershipAdministration
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.token_verifier import TokenVerifier


async def verify_identity_admin(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"identity-fixture"
    project="identity-project"
    other_project="identity-second"
    actor=Principal(tenant,"admin")
    requester=Principal(tenant,"requester")
    reviewer=Principal(tenant,"reviewer")
    worker=Principal(tenant,"worker")
    foreign=Principal(prefix+"identity-other","requester")
    with database.transaction() as conn:
        for t,p in ((tenant,project),(tenant,other_project),(foreign.tenant_id,project)):
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(t,p))
            conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES (%s,%s,1,%s,%s,1)",
                (t,p,'{"*":["viewer","writer"]}','["human","service"]'))
        for principal,clearance,kind in ((actor,2,"human"),(requester,2,"human"),
                (reviewer,2,"human"),(worker,2,"service"),(foreign,2,"human"),
                (Principal(tenant,"high"),3,"human"),(Principal(tenant,"no-membership"),1,"human")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,%s,%s)",
                (principal.tenant_id,principal.user_id,clearance,kind))
        for principal in (actor,requester,reviewer,worker,foreign):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                (principal.tenant_id,project,principal.user_id))
        conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
            (tenant,other_project,requester.user_id))
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"identity-admin":roles["identity-admin"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    admin=PostgresIdentityAdministration(deployment.runtime_database("identity-admin"),frozenset((actor,)))
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_identity-admin"')
    try:
        with test.assertRaises(PersistenceError):
            admin.suspend(actor,project,requester.user_id,consent=True)
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_identity-admin"')
    test.assertFalse(admin.get(actor,project,requester.user_id)["suspended"])
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships WHERE tenant_id=%s AND user_id=%s",(tenant,requester.user_id)).fetchone()[0],2)
    for sql in ("DELETE FROM uai_persistence.principal_suspensions","UPDATE uai_persistence.principal_attributes SET clearance=3",
                "DELETE FROM uai_persistence.execution_claims","DELETE FROM uai_persistence.audit_events"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["identity-admin"].transaction() as conn:
                conn.execute(sql)
    context=PostgresContextStore(roles["context"])
    item=context.publish(requester,project,"Identity fixture","Pinned source")
    models=DeploymentAdmin(database,schema_version=19 if schema_version==19 else None,recovery_activation=recovery_activation)
    models.provision_model(tenant,project,"model",LocalModelTarget("fixture:tag","a"*64,64))
    models.provision_agent(tenant,project,"agent","model",["text.generate"])
    ExecutionBudgetAdmin(database,schema_version=19 if schema_version==19 else None,recovery_activation=recovery_activation).provision(tenant,project,128)
    intents=PostgresTaskIntentStore(roles["intent"])
    task=intents.submit(requester,project,"agent","Synthetic approved work","identity-fence",["text.generate"],
        [{"context_id":item["context_id"],"version":1}],max_tokens=32,max_runtime_seconds=90)
    ident=task["task_id"]
    intents.decide(reviewer,project,ident,True,expected_revision=1,binding=task["binding"])
    admissions=PostgresExecutionAdmission(roles["execution"])
    preview=admissions.preview(reviewer,project,ident,worker.user_id)
    admissions.approve(reviewer,project,ident,worker.user_id,binding=preview["binding"],consent=True)
    claim=admissions.claim(worker,project,ident,binding=preview["binding"])
    class Local:
        calls=0
        async def complete(self,*args):
            self.calls+=1
            raise AssertionError("revoked task must never invoke provider")
    local=Local()
    dispatch=PostgresLocalDispatch(roles["dispatch"],client=local,accounting_version=schema_version)
    plan=dispatch.preview(reviewer,project,ident,claim["claim_id"])
    dispatch.approve(reviewer,project,ident,claim["claim_id"],dispatch_binding=plan["dispatch_binding"],consent=True)
    issuer="https://issuer.example"
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        db=conninfo_to_dict(role_dsns["identity-admin"])
        audience="identity-admin-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"identity-admin":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("limited",actor),("api-only",actor),("worker",worker),("foreign",foreign))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage"+(" identity.manage" if token!="limited" else "")+(" identity.console.manage" if token!="api-only" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects/"+project+"/identities"
                endpoint=path+"/requester/suspend"
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status,response.text)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("identity-admin",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                body={"consent":True}
                await call("POST",endpoint,"limited",403,body)
                await call("POST",endpoint,"unmapped",403,body)
                await call("POST",endpoint,"worker",404,body)
                await call("POST",endpoint,"foreign",404,body)
                await call("POST",path+"/admin/suspend","admin",404,body)
                await call("POST",path+"/high/suspend","admin",404,body)
                await call("POST",endpoint,"admin",422,{"consent":False})
                await call("POST",endpoint,"admin",422,{"consent":True,"tenant_id":foreign.tenant_id})
                console="/v1/identity-console/projects/"+project+"/identities/requester"
                origin=str(client.base_url).rstrip("/")
                headers={"Authorization":"Bearer admin","Origin":origin}
                page=await client.get("/identity-console")
                test.assertEqual(page.status_code,200)
                test.assertEqual(page.headers["cache-control"],"no-store")
                test.assertEqual((await client.get(console+"/review",headers={"Authorization":"Bearer api-only"})).status_code,403)
                test.assertEqual((await client.get(console+"/review",headers=headers|{"Origin":"https://invalid.example"})).status_code,403)
                preview=(await client.get(console+"/review",headers=headers)).json()
                test.assertEqual(preview["current"]["membership_count"],2)
                test.assertFalse(preview["current"]["suspended"])
                test.assertTrue(preview["can_confirm"])
                confirmation=preview["confirmation"]|{"consent":True}
                for invalid,status in ((confirmation|{"consent":False},422),
                    (confirmation|{"expected_tenant":foreign.tenant_id},404),
                    (confirmation|{"binding":"0"*64},409)):
                    test.assertEqual((await client.post(console+"/confirm",headers=headers,json=invalid)).status_code,status)
                test.assertEqual((await client.post(console+"/confirm",headers={"Authorization":"Bearer admin"},json=confirmation)).status_code,403)
                test.assertFalse(admin.get(actor,project,requester.user_id)["suspended"])
                # Membership-role change invalidates the reviewed digest even at the same count.
                async def drift_membership():
                    with database.transaction() as conn:
                        conn.execute("UPDATE uai_persistence.memberships SET role='viewer' WHERE tenant_id=%s AND project_id=%s AND user_id=%s",
                            (tenant,other_project,requester.user_id))
                if browser_enabled():
                    await confirm_in_browser(root,origin,"/identity-console",{"project":project,"ident":"requester"},
                        "admin",console+"/confirm",409,before_confirm=drift_membership)
                else:
                    await drift_membership()
                test.assertEqual((await client.post(console+"/confirm",headers=headers,json=confirmation)).status_code,409)
                fresh=(await client.get(console+"/review",headers=headers)).json()
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/identity-console",{"project":project,"ident":"requester"},"admin",console+"/confirm",denied_tokens=("api-only","foreign"))
                else:
                    response=await client.post(console+"/confirm",headers=headers,json=fresh["confirmation"]|{"consent":True})
                test.assertEqual(response.status_code,200,response.text)
                result=response.json()
                test.assertFalse((await client.get(console+"/review",headers=headers)).json()["can_confirm"])
                test.assertEqual((await client.post(console+"/confirm",headers=headers,json=fresh["confirmation"]|{"consent":True})).status_code,409)
                test.assertTrue(result["suspended"])
                test.assertEqual(await call("GET",path+"/requester","admin",200),result)
                test.assertEqual(await call("POST",endpoint,"admin",200,body),result)
                await call("POST",path+"/requester/restore","admin",404,body)
                with test.assertRaises(AccessDenied):
                    context.get(requester,project,item["context_id"])
                with test.assertRaises(AccessDenied):
                    intents.submit(requester,project,"agent","Denied","denied",["text.generate"],[])
                with test.assertRaises(AccessDenied):
                    await dispatch.run(worker,project,ident,claim["claim_id"],dispatch_binding=plan["dispatch_binding"])
                test.assertEqual(local.calls,0)
                membership=PostgresMembershipAdministration(roles["membership-admin"],frozenset((actor,)))
                current=membership.get_membership(actor,project,requester.user_id)
                with test.assertRaises(AccessDenied):
                    membership.set_membership(actor,project,requester.user_id,"writer",
                        expected_role=current["role"],expected_revision=current["revision"])
                no_members=await call("POST",path+"/no-membership/suspend","admin",200,body)
                test.assertTrue(no_members["suspended"])
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships WHERE tenant_id=%s AND user_id=%s",(tenant,requester.user_id)).fetchone()[0],0)
        test.assertEqual(conn.execute("SELECT role FROM uai_persistence.memberships WHERE tenant_id=%s AND project_id=%s AND user_id=%s",(foreign.tenant_id,project,foreign.user_id)).fetchone(),("writer",))
        test.assertEqual(conn.execute("""SELECT project_id FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND resource_id=%s AND operation='identity.suspend' ORDER BY project_id""",
            (tenant,requester.user_id)).fetchall(),[(project,),(other_project,)])
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.execution_attempts WHERE tenant_id=%s AND project_id=%s AND task_id=%s",(tenant,project,ident)).fetchone()[0],0)
    print("Native identity admin: real TLS, tenant-wide durable suspension, atomic membership removal and preapproved dispatch fencing verified")
