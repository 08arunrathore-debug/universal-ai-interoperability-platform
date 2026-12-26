"""Real TLS read-only administration dashboard and live permission regression."""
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
from platform_core.native_health_monitor import Target, probe, SERVICES
from native_browser_fixture import enabled as browser_enabled, verify_dashboard_browser
from platform_core.context_store import Principal
from platform_core.native_management_dashboard_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_application_admin import PostgresApplicationAdministration
from platform_core.token_verifier import TokenVerifier


async def verify_management_dashboard(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"dashboard-fixture"
    project="dashboard-project"
    actor=Principal(tenant,"admin")
    worker=Principal(tenant,"worker")
    foreign=Principal(prefix+"dashboard-other","foreign")
    with database.transaction() as conn:
        for t in (tenant,foreign.tenant_id):
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(t,project))
        conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES (%s,%s,1,%s,%s,1)",
            (tenant,project,'{"*":["viewer","writer"]}','["human","service"]'))
        for p,clearance,kind,role in ((actor,2,"human","writer"),(worker,2,"service","writer"),
                (foreign,2,"human","writer"),(Principal(tenant,"viewer"),2,"human","viewer")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,%s,%s)",
                (p.tenant_id,p.user_id,clearance,kind))
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,%s)",
                (p.tenant_id,project,p.user_id,role))
    apps=PostgresApplicationAdministration(roles["application-admin"],frozenset((actor,)))
    first=apps.register(actor,project,"Private descriptor","codex","stdio")
    second=apps.register(actor,project,"Another descriptor","other","streamable-http")
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"management-dashboard":roles["management-dashboard"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    for sql in ("UPDATE uai_persistence.applications SET status='enabled'",
                "INSERT INTO uai_persistence.projects VALUES ('x','y')",
                "DELETE FROM uai_persistence.memberships","SELECT content FROM uai_persistence.context_revisions"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["management-dashboard"].transaction() as conn:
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
        db=conninfo_to_dict(role_dsns["management-dashboard"])
        audience="management-dashboard-fixture"
        snapshot={"inventory_version":2,"failure_threshold":2,"checked_at":int(time.time()),
            "services":{name:{"status":"denied" if name=="outbox" else "ready","latency_ms":1,
                "samples":2,"successful_samples":0 if name=="outbox" else 2,
                "consecutive_failures":2 if name=="outbox" else 0,"alert_active":name=="outbox"}
                for name in SERVICES}}
        snapshot_path=private("snapshot.json",json.dumps(snapshot))
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"management-dashboard":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("limited",actor),("worker",worker),("foreign",foreign),("viewer",Principal(tenant,"viewer")))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30,"monitor_snapshot":snapshot_path,"monitor_operators":["admin"]})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage dashboard.read"+(" membership.manage application.manage policy.manage dlp.manage dashboard.operations.read" if token!="limited" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/dashboard/projects/"+project
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status,response.text)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("management-dashboard",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                for route in ("/dashboard","/dashboard-assets/dashboard.js","/dashboard-assets/dashboard.css"):
                    response=await client.get(route)
                    test.assertEqual(response.status_code,200)
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                    test.assertEqual(response.headers["cache-control"],"no-store")
                test.assertEqual((await client.get("/dashboard",headers={"Host":"untrusted.example"})).status_code,403)
                test.assertEqual((await client.get("/dashboard",headers={"Origin":"https://untrusted.example"})).status_code,403)
                operations="/v1/dashboard/operations"
                test.assertEqual((await client.get(operations)).status_code,401)
                report=await call("GET",operations,"admin",200)
                test.assertEqual(report["monitored_services"],17)
                test.assertEqual(report["active_alerts"],1)
                test.assertEqual(report["services"]["outbox"]["consecutive_failures"],"2")
                await call("GET",operations,"foreign",404)
                await call("GET",operations,"limited",403)
                await call("POST",operations,"admin",405,{})
                test.assertEqual((await client.get(operations,headers={"Origin":"https://untrusted.example"})).status_code,403)
                snapshot["checked_at"]-=181
                private("snapshot.json",json.dumps(snapshot))
                stale=await call("GET",operations,"admin",200)
                test.assertTrue(stale["stale"])
                test.assertIsNone(stale["all_ready"])
                private("snapshot.json","{}")
                await call("GET",operations,"admin",503)
                snapshot["checked_at"]=int(time.time())
                private("snapshot.json",json.dumps(snapshot))
                test.assertEqual((await client.get("/v1/dashboard/projects")).status_code,401)
                test.assertEqual((await call("GET","/v1/dashboard/projects","admin",200))["items"],
                    [{"project_id":project,"role":"writer"}])
                await call("GET","/v1/dashboard/projects","unmapped",403)
                await call("GET","/v1/dashboard/projects","worker",404)
                for section in ("members","applications","policy","dlp"):
                    await call("GET",path+"/"+section,"limited",403)
                    await call("GET",path+"/"+section,"viewer",404)
                members=await call("GET",path+"/members?limit=1","admin",200)
                test.assertEqual(members["items"][0]["user_id"],"admin")
                test.assertEqual(members["next_cursor"],"admin")
                page=await call("GET",path+"/applications?limit=1","admin",200)
                test.assertEqual(len(page["items"]),1)
                test.assertNotIn("name",page["items"][0])
                next_page=await call("GET",path+"/applications?after="+page["next_cursor"],"admin",200)
                test.assertEqual({page["items"][0]["application_id"],next_page["items"][0]["application_id"]},
                    {first["application_id"],second["application_id"]})
                test.assertEqual((await call("GET",path+"/policy","admin",200))["classification"],1)
                test.assertFalse((await call("GET",path+"/dlp","admin",200))["personal_data"])
                test.assertEqual((await call("GET",path+"/applications","foreign",200))["items"],[])
                if browser_enabled():
                    await verify_dashboard_browser(root,str(client.base_url).rstrip("/"),project,first["application_id"])
                    if schema_version==18:
                        from native_browser_fixture import browser
                        async with browser(root,str(client.base_url).rstrip("/"),"/dashboard/operations") as ui:
                            await ui.fill("token","admin")
                            await ui.click("connect")
                            await ui.wait("document.querySelectorAll('#services tbody tr').length===17","readiness inventory")
                            await ui.wait("document.getElementById('summary').textContent.includes('1 active alerts')","alert count")
                            await ui.wait("!document.getElementById('token').value&&localStorage.length===0&&sessionStorage.length===0","operator token memory")
                            await ui.click("disconnect")
                            await ui.wait("document.getElementById('services').textContent===''","readiness disconnect")

                for method in ("POST","PUT","DELETE","PATCH"):
                    await call(method,path+"/policy","admin",405,{})
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.principal_suspensions VALUES (%s,%s,'dashboard-fixture','now')",
                        (tenant,actor.user_id))
                await call("GET",path+"/members","admin",404)
                await call("GET",operations,"admin",404)
    print("Native management dashboard: real TLS read-only inventory, scope separation, browser boundary and live suspension verified")

