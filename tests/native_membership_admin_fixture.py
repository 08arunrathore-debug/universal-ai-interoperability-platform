"""Real TLS membership lifecycle and native content authorization regression."""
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
from platform_core.native_membership_admin_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_membership_admin import PostgresMembershipAdministration
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_project_admin import PostgresProjectAdministration
from platform_core.token_verifier import TokenVerifier


async def verify_membership_admin(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"membership-fixture"
    project="membership-project"
    actor=Principal(tenant,"admin")
    target=Principal(tenant,"member")
    outsider=Principal(prefix+"membership-other","foreign")
    with database.transaction() as conn:
        for p,clearance,kind in ((actor,2,"human"),(target,2,"human"),
                (outsider,2,"human"),(Principal(tenant,"service"),2,"service"),
                (Principal(tenant,"high"),3,"human"),(Principal(tenant,"low"),0,"human"),
                (Principal(tenant,"nonmember-admin"),2,"human")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,%s,%s)",
                (p.tenant_id,p.user_id,clearance,kind))
    PostgresProjectAdministration(roles["project-admin"],frozenset((actor,))).create_project(actor,project,1)
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"membership-admin":roles["membership-admin"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    store=PostgresMembershipAdministration(deployment.runtime_database("membership-admin"),frozenset((actor,)))
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_membership-admin"')
    try:
        with test.assertRaises(PersistenceError):
            store.set_membership(actor,project,target.user_id,"viewer",expected_role=None,expected_revision=0)
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_membership-admin"')
    test.assertIsNone(store.get_membership(actor,project,target.user_id)["role"])
    for sql in ("INSERT INTO uai_persistence.projects VALUES ('x','y')",
                "UPDATE uai_persistence.project_access_policies SET classification=0",
                "UPDATE uai_persistence.principal_attributes SET clearance=3",
                "DELETE FROM uai_persistence.audit_events"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["membership-admin"].transaction() as conn:
                conn.execute(sql)
    context=PostgresContextStore(roles["context"])
    item=context.publish(actor,project,"Membership fixture","Pinned private source")
    issuer="https://issuer.example"
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        db=conninfo_to_dict(role_dsns["membership-admin"])
        audience="membership-admin-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"membership-admin":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("console",actor),("limited",actor),("foreign",outsider),
                                  ("nonmember",Principal(tenant,"nonmember-admin")))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage"+(" membership.manage" if token!="limited" else "")+(" membership.console.manage" if token=="console" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects/"+project+"/memberships"
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("membership-admin",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                body={"role":"viewer","expected_role":None,"expected_revision":0}
                await call("PUT",path+"/member","limited",403,body)
                await call("PUT",path+"/member","foreign",403,body)
                await call("PUT",path+"/member","nonmember",403,body)
                await call("PUT",path+"/member","unmapped",403,body)
                await call("PUT",path+"/admin","admin",403,body)
                await call("PUT",path+"/foreign","admin",403,body)
                await call("PUT",path+"/service","admin",403,body)
                await call("PUT",path+"/low","admin",403,body)
                await call("PUT",path+"/high","admin",403,body)
                await call("PUT",path+"/member","admin",422,{**body,"tenant_id":prefix+"membership-other"})
                await call("PUT",path+"/member","admin",422,{**body,"role":"admin"})
                with test.assertRaises(AccessDenied):
                    context.get(target,project,item["context_id"])
                origin=f"https://127.0.0.1:{listener.getsockname()[1]}"
                headers={"Authorization":"Bearer console","Origin":origin}
                route="/v1/membership-console/projects/"+project+"/memberships/member"
                for asset in ("/membership-console","/membership-console-assets/console.js","/membership-console-assets/console.css"):
                    response=await client.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                await call("GET",route,"admin",403)
                reviewed=await call("GET",route,"console",200)
                test.assertEqual(reviewed,{"tenant_id":tenant,"user_id":"member","role":None,"revision":"0"})
                confirm={"role":"viewer","expected_role":None,"expected_revision":reviewed["revision"],
                    "expected_tenant":tenant,"consent":True}
                test.assertEqual((await client.put(route,headers={"Authorization":"Bearer console"},json=confirm)).status_code,403)
                test.assertEqual((await client.put(route,headers=headers|{"Origin":"https://untrusted.example"},json=confirm)).status_code,403)
                test.assertEqual((await client.put(route,headers=headers,json=confirm|{"consent":False})).status_code,422)
                test.assertEqual((await client.put(route,headers=headers,json=confirm|{"expected_revision":0})).status_code,422)
                test.assertEqual((await client.put(route,headers=headers,json=confirm|{"expected_tenant":outsider.tenant_id})).status_code,403)
                test.assertEqual((await client.put(route.rsplit("/",1)[0]+"/admin",
                    headers=headers,json=confirm)).status_code,403)
                test.assertIsNone((await call("GET",path+"/member","admin",200))["role"])
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/membership-console",{"project":project,"user":"member","target":"viewer"},"console",route,denied_tokens=("admin",))
                else:
                    response=await client.put(route,headers=headers,json=confirm)
                test.assertEqual(response.status_code,200,response.text)
                first=await call("GET",path+"/member","admin",200)
                test.assertEqual(response.json()["revision"],str(first["revision"]))
                test.assertEqual((await client.put(route,headers=headers,json=confirm)).status_code,409)
                test.assertEqual(first["role"],"viewer")
                test.assertGreater(first["revision"],0)
                test.assertEqual(context.get(target,project,item["context_id"]),item)
                with test.assertRaises(AccessDenied):
                    context.publish(target,project,"Denied","Denied")
                await call("PUT",path+"/member","admin",409,body)
                writer=await call("PUT",path+"/member","admin",200,{"role":"writer",
                    "expected_role":"viewer","expected_revision":first["revision"]})
                context.publish(target,project,"Authorized","New revision")
                test.assertGreater(writer["revision"],first["revision"])
                page=await call("GET",path+"?limit=1","admin",200)
                test.assertEqual(page["items"][0]["user_id"],"admin")
                test.assertEqual(page["next_cursor"],"admin")
                test.assertEqual((await call("GET",path+"?after=admin","admin",200))["items"],[writer])
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.principal_suspensions VALUES (%s,%s,'fixture','now')",(tenant,target.user_id))
                response=await client.put(route,headers=headers,json={"role":None,"expected_role":"writer",
                    "expected_revision":str(writer["revision"]),"expected_tenant":tenant,"consent":True})
                test.assertEqual(response.status_code,200,response.text)
                revoked=await call("GET",path+"/member","admin",200)
                test.assertIsNone(revoked["role"])
                test.assertGreater(revoked["revision"],writer["revision"])
                test.assertEqual(await call("GET",path+"/member","admin",200),revoked)
                await call("PUT",path+"/member","admin",409,body)
                await call("PUT",path+"/member","admin",403,{"role":"viewer",
                    "expected_role":None,"expected_revision":revoked["revision"]})
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.principal_suspensions WHERE tenant_id=%s AND user_id=%s",(tenant,target.user_id))
                with test.assertRaises(AccessDenied):
                    context.get(target,project,item["context_id"])
                regrant=await call("PUT",path+"/member","admin",200,{"role":"viewer",
                    "expected_role":None,"expected_revision":revoked["revision"]})
                await call("PUT",path+"/member","admin",409,{"role":"writer",
                    "expected_role":"viewer","expected_revision":first["revision"]})
                test.assertEqual(await call("GET",path+"/member","admin",200),regrant)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT operation FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND resource_id=%s
            AND operation LIKE 'membership.%%' ORDER BY seq""",(tenant,project,target.user_id)).fetchall(),
            [("membership.viewer",),("membership.writer",),("membership.revoke",),("membership.viewer",)])
    print("Native membership admin: real TLS, role CAS and ABA denial, live read/write revocation, minimal grants and audit rollback verified")
