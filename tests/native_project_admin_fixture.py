"""Real native project admin TLS and atomic audit with isolated test tenants."""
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
from platform_core.context_store import Principal
from platform_core.native_project_admin_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_project_admin import PostgresProjectAdministration
from platform_core.postgres_persistence import PersistenceError
from platform_core.token_verifier import TokenVerifier


async def verify_project_admin(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    actor=Principal(prefix+"admin-fixture","operator")
    other=Principal(prefix+"admin-other","operator")
    service=Principal(prefix+"admin-fixture","service")
    with database.transaction() as conn:
        for principal,kind in ((actor,"human"),(other,"human"),(service,"service")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,2,%s)",
                (principal.tenant_id,principal.user_id,kind))
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"project-admin":roles["project-admin"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    store=PostgresProjectAdministration(deployment.runtime_database("project-admin"),frozenset((actor,)))
    # A missing audit grant must roll back all provisioning writes; restore
    # the test-only grant before any listener begins serving.
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_project-admin"')
    try:
        with test.assertRaises(PersistenceError):
            store.create_project(actor,"rolled-back",1)
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_project-admin"')
    with database.transaction(read_only=True) as conn:
        test.assertIsNone(conn.execute("SELECT 1 FROM uai_persistence.projects WHERE tenant_id=%s AND project_id='rolled-back'",(actor.tenant_id,)).fetchone())
    with test.assertRaises(psycopg.errors.InsufficientPrivilege):
        with roles["project-admin"].transaction() as conn:
            conn.execute("UPDATE uai_persistence.principal_attributes SET clearance=3")
    with test.assertRaises(psycopg.errors.InsufficientPrivilege):
        with roles["project-admin"].transaction() as conn:
            conn.execute("DELETE FROM uai_persistence.memberships")
    issuer="https://issuer.example"
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        target=conninfo_to_dict(role_dsns["project-admin"])
        audience="project-admin-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"project-admin":{"role":target["user"],"password_file":private("db.secret",target["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("operator",actor),("console",actor),("limited",actor),("other",other),("service",service))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access"+(" project.manage" if token!="limited" else "")+(" project.console.manage" if token=="console" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects"
                async def call(method,url,subject,status,body=None):
                    result=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(result.status_code,status)
                    return result.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("project-admin",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                body={"project_id":"new-project","classification":1}
                await call("POST",path,"limited",403,body)
                await call("POST",path,"unmapped",403,body)
                await call("POST",path,"service",403,body)
                await call("POST",path,"operator",422,{**body,"tenant_id":prefix+"admin-other"})
                await call("POST",path,"operator",422,{**body,"classification":True})
                await call("POST",path,"operator",403,{**body,"classification":3})
                origin=f"https://127.0.0.1:{listener.getsockname()[1]}"
                headers={"Authorization":"Bearer console","Origin":origin}
                console="/v1/project-console"
                for asset in ("/project-console","/project-console-assets/console.js","/project-console-assets/console.css"):
                    response=await client.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertEqual(response.headers["cache-control"],"no-store")
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                await call("GET",console+"/capabilities","operator",403)
                reviewed=await call("GET",console+"/capabilities","console",200)
                test.assertEqual(reviewed["tenant_id"],actor.tenant_id)
                confirm=body|{"expected_tenant":reviewed["tenant_id"],"consent":True}
                route=console+"/projects"
                test.assertEqual((await client.post(route,headers={"Authorization":"Bearer console"},json=confirm)).status_code,403)
                test.assertEqual((await client.post(route,headers=headers|{"Origin":"https://untrusted.example"},json=confirm)).status_code,403)
                test.assertEqual((await client.post(route,headers=headers|{"Authorization":"Bearer operator"},json=confirm)).status_code,403)
                test.assertEqual((await client.post(route,headers=headers,json=confirm|{"consent":False})).status_code,422)
                test.assertEqual((await client.post(route,headers=headers,json=confirm|{"expected_tenant":other.tenant_id})).status_code,403)
                test.assertEqual((await call("GET",path,"operator",200))["items"],[])
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/project-console",{"project":body["project_id"],"target":str(body["classification"])},"console",route,201,denied_tokens=("operator",))
                else:
                    response=await client.post(route,headers=headers,json=confirm)
                test.assertEqual(response.status_code,201,response.text)
                result=response.json()
                test.assertEqual((await client.post(route,headers=headers,json=confirm)).status_code,409)
                test.assertEqual(result,{"project_id":"new-project","role":"writer","classification":1,"policy_revision":1})
                await call("POST",path,"operator",409,body)
                test.assertEqual((await call("GET",path,"other",200))["items"],[])
                await call("POST",path,"other",201,body)
                test.assertEqual((await call("GET",path,"operator",200))["items"],[{"project_id":"new-project","role":"writer"}])
                await call("POST",path+"/new-project/memberships","operator",404,{"user_id":"other","role":"writer"})
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.principal_suspensions VALUES (%s,%s,'fixture','now')",
                        (actor.tenant_id,actor.user_id))
                await call("POST",path,"operator",403,{**body,"project_id":"denied"})
    with database.transaction(read_only=True) as conn:
        for tenant in (actor.tenant_id,other.tenant_id):
            test.assertEqual(conn.execute("""SELECT actor_id,operation,resource_id FROM uai_persistence.audit_events
                WHERE tenant_id=%s AND project_id='new-project'""",(tenant,)).fetchall(),
                [("operator","project.create","new-project")])
            test.assertEqual(conn.execute("""SELECT subject_types FROM uai_persistence.project_access_policies
                WHERE tenant_id=%s AND project_id='new-project'""",(tenant,)).fetchone(),('["human"]',))
    print("Native project admin: real TLS, scoped human authority, minimal grants, atomic audit rollback and live suspension verified")
