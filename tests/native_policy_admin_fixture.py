"""Real TLS policy lifecycle, effective authorization and atomic audit."""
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
from platform_core.native_policy_admin_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_policy_admin import PostgresPolicyAdministration
from platform_core.postgres_persistence import PersistenceError
from platform_core.token_verifier import TokenVerifier


async def verify_policy_admin(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"policy-fixture"
    project="policy-project"
    actor=Principal(tenant,"admin")
    worker=Principal(tenant,"worker")
    low=Principal(tenant,"low")
    foreign=Principal(prefix+"policy-other","foreign")
    with database.transaction() as conn:
        for t,p in ((tenant,project),(tenant,"legacy"),(foreign.tenant_id,"foreign-project")):
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(t,p))
        conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES (%s,%s,1,%s,%s,1)",
            (tenant,project,'{"*":["viewer","writer"]}','["human","service"]'))
        for principal,clearance,kind in ((actor,2,"human"),(worker,2,"service"),
                (low,1,"human"),(foreign,2,"human"),(Principal(tenant,"viewer"),2,"human")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,%s,%s)",
                (principal.tenant_id,principal.user_id,clearance,kind))
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,%s)",
                (principal.tenant_id,project if principal!=foreign else "foreign-project",principal.user_id,
                 "viewer" if principal.user_id=="viewer" else "writer"))
        conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,'legacy',%s,'writer')",(tenant,actor.user_id))
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"policy-admin":roles["policy-admin"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    admin=PostgresPolicyAdministration(deployment.runtime_database("policy-admin"),frozenset((actor,)))
    narrowed={"classification":2,"permissions":{"project.read":["writer"],"context.read":["writer"]},
              "subject_types":["human"],"expected_revision":1}
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_policy-admin"')
    try:
        with test.assertRaises(PersistenceError):
            admin.restrict(actor,project,**narrowed)
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_policy-admin"')
    test.assertEqual(admin.get(actor,project)["revision"],1)
    for sql in ("DELETE FROM uai_persistence.project_access_policies",
                "UPDATE uai_persistence.principal_attributes SET clearance=3",
                "DELETE FROM uai_persistence.memberships","UPDATE uai_persistence.document_labels SET classification=0"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["policy-admin"].transaction() as conn:
                conn.execute(sql)
    context=PostgresContextStore(roles["context"])
    item=context.publish(actor,project,"Policy fixture","Pinned source")
    for principal in (worker,low):
        context.get(principal,project,item["context_id"])
    issuer="https://issuer.example"
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        db=conninfo_to_dict(role_dsns["policy-admin"])
        audience="policy-admin-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"policy-admin":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("console",actor),("limited",actor),("worker",worker),("foreign",foreign),("viewer",Principal(tenant,"viewer")))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage"+(" policy.manage" if token!="limited" else "")+(" policy.console.manage" if token=="console" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects/"+project+"/policy"
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status,response.text)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("policy-admin",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                before=await call("GET",path,"admin",200)
                test.assertEqual(before["revision"],1)
                await call("PUT",path,"limited",403,narrowed)
                await call("PUT",path,"unmapped",403,narrowed)
                await call("PUT",path,"worker",404,narrowed)
                await call("PUT",path,"viewer",404,narrowed)
                await call("PUT",path,"foreign",404,narrowed)
                await call("PUT",path,"admin",422,{**narrowed,"tenant_id":foreign.tenant_id})
                await call("PUT",path,"admin",404,{**narrowed,"classification":0})
                await call("PUT",path,"admin",404,{**narrowed,"classification":3})
                origin=f"https://127.0.0.1:{listener.getsockname()[1]}"
                headers={"Authorization":"Bearer console","Origin":origin}
                console="/v1/policy-console/projects/"+project
                for asset in ("/policy-console","/policy-console-assets/console.js","/policy-console-assets/console.css"):
                    response=await client.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                await call("GET",console+"/current","admin",403)
                current=await call("GET",console+"/current","console",200)
                test.assertEqual(current["current"]["revision"],"1")
                draft=narrowed|{"expected_revision":"1","expected_tenant":tenant}
                response=await client.post(console+"/preview",headers=headers,json=draft)
                test.assertEqual(response.status_code,200,response.text)
                test.assertEqual(response.json()["current"]["revision"],"1")
                test.assertEqual((await client.post(console+"/preview",headers=headers,json=draft|{"classification":0})).status_code,404)
                test.assertEqual((await call("GET",path,"admin",200))["revision"],1)
                confirm=draft|{"consent":True}
                test.assertEqual((await client.post(console+"/restrict",headers={"Authorization":"Bearer console"},json=confirm)).status_code,403)
                test.assertEqual((await client.post(console+"/restrict",headers=headers|{"Origin":"https://foreign.example"},json=confirm)).status_code,403)
                test.assertEqual((await client.post(console+"/restrict",headers=headers,json=confirm|{"consent":False})).status_code,422)
                test.assertEqual((await client.post(console+"/restrict",headers=headers,json=confirm|{"expected_tenant":foreign.tenant_id})).status_code,404)
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/policy-console",{"project":project,"payload":json.dumps(draft)},"console",console+"/restrict",denied_tokens=("admin",))
                else:
                    response=await client.post(console+"/restrict",headers=headers,json=confirm)
                test.assertEqual(response.status_code,200,response.text)
                test.assertEqual(response.json()["revision"],"2")
                after=await call("GET",path,"admin",200)
                test.assertEqual((await client.post(console+"/restrict",headers=headers,json=confirm)).status_code,409)
                test.assertEqual(after["revision"],2)
                test.assertEqual(await call("GET",path,"admin",200),after)
                await call("PUT",path,"admin",409,narrowed)
                for principal in (worker,low):
                    with test.assertRaises(AccessDenied):
                        context.get(principal,project,item["context_id"])
                with test.assertRaises(AccessDenied):
                    context.publish(actor,project,"Denied","Denied")
                test.assertEqual(context.get(actor,project,item["context_id"]),item)
                await call("PUT",path,"admin",404,{**narrowed,"expected_revision":2,"subject_types":["human","service"]})
                await call("PUT",path,"admin",404,{**narrowed,"expected_revision":2,"permissions":{"*":["writer"]}})
                same=await call("PUT",path,"admin",200,{**narrowed,"expected_revision":2})
                test.assertEqual(same,after)
                legacy="/v1/admin/projects/legacy/policy"
                test.assertFalse((await call("GET",legacy,"admin",200))["configured"])
                created=await call("PUT",legacy,"admin",200,{**narrowed,"expected_revision":0})
                test.assertEqual(created["revision"],1)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT resource_version FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND operation='policy.project_restrict'""",(tenant,project)).fetchall(),[(2,)])
    print("Native policy admin: real TLS, monotonic effective permissions, classification and subject revocation, CAS and atomic audit verified")
