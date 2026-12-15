"""Required native application administration, real TLS and namespace revocation."""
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
from platform_core.native_application_admin_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_application_admin import PostgresApplicationAdministration
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_discovery import PostgresDiscovery
from platform_core.postgres_persistence import PersistenceError
from platform_core.token_verifier import TokenVerifier


async def verify_application_admin(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"application-fixture"
    project="application-project"
    actor=Principal(tenant,"admin")
    worker=Principal(tenant,"worker")
    foreign=Principal(prefix+"application-other","admin")
    with database.transaction() as conn:
        for t in (tenant,foreign.tenant_id):
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(t,project))
            conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES (%s,%s,1,%s,%s,1)",
                (t,project,'{"*":["viewer","writer"]}','["human","service"]'))
        for principal,kind,role in ((actor,"human","writer"),(worker,"service","writer"),
                (foreign,"human","writer"),(Principal(tenant,"viewer"),"human","viewer")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,2,%s)",
                (principal.tenant_id,principal.user_id,kind))
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,%s)",
                (principal.tenant_id,project,principal.user_id,role))
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"application-admin":roles["application-admin"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    store=PostgresApplicationAdministration(deployment.runtime_database("application-admin"),frozenset((actor,)))
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_application-admin"')
    try:
        with test.assertRaises(PersistenceError):
            store.register(actor,project,"Rollback fixture","codex","stdio")
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_application-admin"')
    test.assertEqual(store.list(actor,project)["items"],[])
    for sql in ("DELETE FROM uai_persistence.applications","UPDATE uai_persistence.principal_attributes SET clearance=3",
                "UPDATE uai_persistence.knowledge_namespaces SET enabled=1","DELETE FROM uai_persistence.audit_events"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["application-admin"].transaction() as conn:
                conn.execute(sql)
    issuer="https://issuer.example"
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        db=conninfo_to_dict(role_dsns["application-admin"])
        audience="application-admin-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"application-admin":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("console",actor),("limited",actor),("foreign",foreign),
                                  ("viewer",Principal(tenant,"viewer")),("worker",worker))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage"+(" application.manage" if token!="limited" else "")+(" application.console.manage" if token=="console" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects/"+project+"/applications"
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status,response.text)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("application-admin",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                body={"name":"Synthetic application","client_kind":"codex","transport":"stdio"}
                await call("POST",path,"limited",403,body)
                await call("POST",path,"unmapped",403,body)
                await call("POST",path,"worker",404,body)
                await call("POST",path,"viewer",404,body)
                await call("POST",path,"admin",422,{**body,"tenant_id":foreign.tenant_id})
                await call("POST",path,"admin",422,{**body,"status":"enabled"})
                first=await call("POST",path,"admin",201,body)
                ident=first["application_id"]
                item=path+"/"+ident
                test.assertEqual(first["status"],"disabled")
                test.assertEqual(first["connection_state"],"disabled")
                test.assertGreater(first["revision"],0)
                await call("GET",item,"foreign",404)
                test.assertEqual((await call("GET",path,"foreign",200))["items"],[])
                test.assertEqual((await call("GET",path,"admin",200))["items"],[first])
                def change(old,status):
                    return {"status":status,"expected_status":old["status"],"expected_revision":old["revision"]}
                origin=f"https://127.0.0.1:{listener.getsockname()[1]}"
                headers={"Authorization":"Bearer console","Origin":origin}
                console="/v1/application-console/projects/"+project+"/applications/"+ident
                for route in ("/application-console","/application-console-assets/console.js","/application-console-assets/console.css"):
                    response=await client.get(route)
                    test.assertEqual(response.status_code,200)
                    test.assertEqual(response.headers["cache-control"],"no-store")
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                test.assertEqual((await client.get("/application-console",headers={"Host":"untrusted.example"})).status_code,403)
                test.assertEqual((await client.get(console)).status_code,401)
                await call("GET",console,"admin",403)
                reviewed=await call("GET",console,"console",200)
                test.assertNotIn("name",reviewed)
                test.assertEqual(reviewed["revision"],str(first["revision"]))
                confirm={"status":"enabled","expected_status":"disabled","expected_revision":reviewed["revision"],"consent":True}
                route=console+"/status"
                test.assertEqual((await client.put(route,headers={"Authorization":"Bearer console"},json=confirm)).status_code,403)
                test.assertEqual((await client.put(route,headers=headers|{"Origin":"https://untrusted.example"},json=confirm)).status_code,403)
                test.assertEqual((await client.put(route,headers=headers|{"Authorization":"Bearer admin"},json=confirm)).status_code,403)
                test.assertEqual((await client.put(route,headers=headers,json=confirm|{"consent":False})).status_code,422)
                test.assertEqual((await client.put(route,headers=headers,json=confirm|{"expected_revision":first["revision"]})).status_code,422)
                test.assertEqual((await client.put(route,headers=headers,json=confirm|{"tenant_id":foreign.tenant_id})).status_code,422)
                test.assertEqual((await call("GET",item,"admin",200))["status"],"disabled")
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/application-console",{"project":project,"application":ident},"console",route,denied_tokens=("admin",))
                else:
                    response=await client.put(route,headers=headers,json=confirm)
                test.assertEqual(response.status_code,200,response.text)
                enabled=await call("GET",item,"admin",200)
                test.assertEqual(response.json()["revision"],str(enabled["revision"]))
                test.assertEqual((await client.put(route,headers=headers,json=confirm)).status_code,409)
                test.assertEqual(enabled["connection_state"],"unverified")
                namespace=KnowledgeNamespaceAdmin(database,schema_version=19 if schema_version==19 else None,recovery_activation=recovery_activation).provision(tenant,project,classification="internal",
                    application_id=ident,service_principal=worker.user_id)
                knowledge=PostgresKnowledgeStore(roles["knowledge"])
                record=knowledge.publish(worker,project,namespace,"Fixture","Private source","application-lifecycle")
                test.assertEqual(knowledge.get(worker,project,namespace,record["knowledge_id"]),record)
                test.assertEqual(PostgresDiscovery(roles["ingest"]).applications(worker,project,service=True)["items"][0]["application_id"],ident)
                response=await client.put(route,headers=headers,json={"status":"disabled","expected_status":"enabled",
                    "expected_revision":str(enabled["revision"]),"consent":True})
                test.assertEqual(response.status_code,200,response.text)
                disabled=await call("GET",item,"admin",200)
                with test.assertRaises(AccessDenied):
                    knowledge.get(worker,project,namespace,record["knowledge_id"])
                test.assertEqual(PostgresDiscovery(roles["ingest"]).applications(worker,project,service=True)["items"],[])
                await call("PUT",item+"/status","admin",409,change(first,"enabled"))
                again=await call("PUT",item+"/status","admin",200,change(disabled,"enabled"))
                test.assertEqual(knowledge.get(worker,project,namespace,record["knowledge_id"]),record)
                await call("PUT",item+"/status","admin",409,change(enabled,"disabled"))
                test.assertEqual(await call("GET",item,"admin",200),again)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT operation FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND resource_id=%s ORDER BY seq""",(tenant,project,ident)).fetchall(),
            [("application.register",),("application.enabled",),("application.disabled",),("application.enabled",)])
    print("Native application admin: real TLS, browser console consent and origin boundary, revision CAS, private namespace revocation and audit rollback verified")
