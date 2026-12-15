"""Real TLS two-person policy expansion with live PostgreSQL authorization."""
from dataclasses import replace
from datetime import timedelta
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
from platform_core.native_policy_expansion_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_policy_admin import PostgresPolicyAdministration
from platform_core.postgres_policy_expansion import PostgresPolicyExpansion, _now
from platform_core.postgres_persistence import PersistenceError
from platform_core.token_verifier import TokenVerifier


async def verify_policy_expansion(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"expansion-fixture"
    project="expansion-project"
    actor=Principal(tenant,"proposer")
    reviewer=Principal(tenant,"reviewer")
    other=Principal(tenant,"other")
    worker=Principal(tenant,"worker")
    foreign=Principal(prefix+"expansion-other","foreign")
    with database.transaction() as conn:
        for t,p in ((tenant,project),(foreign.tenant_id,project)):
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(t,p))
        conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES (%s,%s,2,%s,%s,1)",
            (tenant,project,'{"*":["writer"],"context.read":[]}','["human"]'))
        for p,kind,clearance in ((actor,"human",2),(reviewer,"human",2),(other,"human",2),
                (worker,"service",1),(foreign,"human",2)):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,%s,%s)",
                (p.tenant_id,p.user_id,clearance,kind))
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,'writer')",
                (p.tenant_id,project,p.user_id))
    context=PostgresContextStore(roles["context"])
    item=context.publish(actor,project,"Expansion fixture","Pinned source")
    with test.assertRaises(AccessDenied):
        context.get(worker,project,item["context_id"])
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"policy-expansion":roles["policy-expansion"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    administrators=frozenset((actor,reviewer,other))
    admin=PostgresPolicyExpansion(deployment.runtime_database("policy-expansion"),administrators)
    policy=PostgresPolicyAdministration(roles["policy-admin"],administrators)
    proposed={"classification":1,"permissions":{"project.read":["writer"],"context.read":["writer"]},
              "subject_types":["human","service"],"expected_revision":1}
    for sql in ("DELETE FROM uai_persistence.project_access_policies","DELETE FROM uai_persistence.audit_events",
                "UPDATE uai_persistence.principal_attributes SET clearance=3"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["policy-expansion"].transaction() as conn:
                conn.execute(sql)
    with patch("platform_core.postgres_policy_expansion._now",side_effect=lambda conn:_now(conn)-timedelta(minutes=11)):
        expired=admin.propose(actor,project,reviewer.user_id,**proposed)
    rollback=admin.propose(actor,project,reviewer.user_id,**proposed)
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_policy-expansion"')
    try:
        with test.assertRaises(PersistenceError):
            admin.approve(reviewer,project,rollback["proposal_id"],**proposed,binding=rollback["binding"],consent=True)
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_policy-expansion"')
    test.assertEqual(policy.get(actor,project)["revision"],1)
    issuer="https://issuer.example"
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        db=conninfo_to_dict(role_dsns["policy-expansion"])
        audience="policy-expansion-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"policy-expansion":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("console-proposer",actor),("console-reviewer",reviewer),("console-other",other),("limited",actor),("worker",worker),("foreign",foreign),("reviewer",reviewer),("other",other))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage"+(" policy.manage policy.expand.propose policy.expand.approve" if token!="limited" else " policy.manage")+(" policy-expansion.console.manage" if token.startswith("console-") else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects/"+project+"/policy-expansions"
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status,response.text)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                sample=await probe(Target("policy-expansion",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(sample.status,"ready")
                body=proposed|{"reviewer":reviewer.user_id}
                await call("POST",path,"limited",403,body)
                await call("POST",path,"unmapped",403,body)
                await call("POST",path,"worker",404,body)
                await call("POST",path,"admin",404,body|{"reviewer":actor.user_id})
                await call("POST",path,"admin",404,body|{"reviewer":foreign.user_id})
                proposal=await call("POST",path,"admin",201,body)
                test.assertEqual(policy.get(actor,project)["revision"],1)
                route=path+"/"+proposal["proposal_id"]
                request=proposed|{"binding":proposal["binding"]}
                await call("POST",route+"/approve","admin",404,request|{"consent":True})
                await call("POST",route+"/approve","other",404,request|{"consent":True})
                await call("POST",route+"/approve","reviewer",404,request|{"classification":0,"consent":True})
                await call("POST",route+"/approve","reviewer",422,request|{"consent":False})
                await call("POST",path+"/"+expired["proposal_id"]+"/approve","reviewer",409,
                    proposed|{"binding":expired["binding"],"consent":True})
                review=await call("POST",route+"/review","reviewer",200,request)
                test.assertEqual(review["proposed"],proposal["proposed"])
                test.assertEqual(review["current"],proposal["current"])
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.principal_suspensions VALUES (%s,%s,'fixture','now')",
                        (tenant,actor.user_id))
                await call("POST",route+"/approve","reviewer",404,request|{"consent":True})
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.principal_suspensions WHERE tenant_id=%s AND user_id=%s",
                        (tenant,actor.user_id))
                # A fresh restrictive revision invalidates all prior proposals.
                policy.restrict(actor,project,2,{"project.read":["writer"]},["human"],expected_revision=1)
                await call("POST",route+"/approve","reviewer",409,request|{"consent":True})
                body["expected_revision"]=2
                origin=f"https://127.0.0.1:{listener.getsockname()[1]}"
                console="/v1/policy-expansion-console/projects/"+project
                proposer_headers={"Authorization":"Bearer console-proposer","Origin":origin}
                reviewer_headers={"Authorization":"Bearer console-reviewer","Origin":origin}
                other_headers={"Authorization":"Bearer console-other","Origin":origin}
                for asset in ("/policy-expansion-console","/policy-expansion-console-assets/console.js","/policy-expansion-console-assets/console.css"):
                    response=await client.get(asset)
                    test.assertEqual(response.status_code,200)
                    test.assertIn("frame-ancestors 'none'",response.headers["content-security-policy"])
                draft=body|{"expected_revision":"2","expected_tenant":tenant}
                await call("GET",console+"/current","admin",403)
                response=await client.post(console+"/preview",headers=proposer_headers,json=draft)
                test.assertEqual(response.status_code,200,response.text)
                test.assertEqual(response.json()["current"]["revision"],"2")
                test.assertEqual(policy.get(actor,project)["revision"],2)
                test.assertEqual((await client.post(console+"/proposals",headers=proposer_headers,json=draft|{"consent":False})).status_code,422)
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/policy-expansion-console",{"project":project,"mode":"propose","payload":json.dumps(draft)},"console-proposer",console+"/proposals",201,denied_tokens=("admin",))
                else:
                    response=await client.post(console+"/proposals",headers=proposer_headers,json=draft|{"consent":True})
                test.assertEqual(response.status_code,201,response.text)
                fresh=response.json()
                package=fresh["transfer"]
                test.assertEqual(package["project"],project)
                test.assertEqual(package["proposal_id"],fresh["proposal_id"])
                test.assertEqual(package["body"]["expected_revision"],"2")
                test.assertEqual(policy.get(actor,project)["revision"],2)
                route=console+"/proposals/"+fresh["proposal_id"]
                request=package["body"]
                test.assertEqual((await client.post(route+"/review",headers=reviewer_headers,json=request)).status_code,200)
                test.assertEqual((await client.post(route+"/approve",headers=proposer_headers,json=request|{"consent":True})).status_code,404)
                test.assertEqual((await client.post(route+"/approve",headers=other_headers,json=request|{"consent":True})).status_code,404)
                test.assertEqual((await client.post(route+"/approve",headers=reviewer_headers,json=request|{"classification":0,"consent":True})).status_code,404)
                test.assertEqual((await client.post(route+"/approve",headers=reviewer_headers,json=request|{"consent":False})).status_code,422)
                test.assertEqual((await client.post(route+"/approve",headers={"Authorization":"Bearer console-reviewer"},json=request|{"consent":True})).status_code,403)
                if browser_enabled():
                    response=await confirm_in_browser(root,origin,"/policy-expansion-console",{"project":project,"mode":"approve","payload":json.dumps(package)},"console-reviewer",route+"/approve",denied_tokens=("console-proposer","console-other"))
                else:
                    response=await client.post(route+"/approve",headers=reviewer_headers,json=request|{"consent":True})
                test.assertEqual(response.status_code,200,response.text)
                test.assertEqual(response.json()["revision"],"3")
                test.assertEqual(context.get(worker,project,item["context_id"]),item)
                test.assertEqual((await client.post(route+"/approve",headers=reviewer_headers,json=request|{"consent":True})).status_code,409)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT actor_id,resource_id,resource_version FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND operation='policy.expansion_approve'""",
            (tenant,project)).fetchall(),[(reviewer.user_id,fresh["proposal_id"],3)])
    print("Native policy expansion: real TLS two-person review, expiry, tamper/replay denial, live authority, CAS and atomic audit verified")
