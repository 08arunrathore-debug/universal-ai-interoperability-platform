"""Real TLS document governance and live enforcement in existing native stores."""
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
from platform_core.content_policy import ContentRejected
from platform_core.context_store import AccessDenied, NotFound, Principal
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_knowledge_promotion import PostgresKnowledgePromotion
from platform_core.native_document_governance_service import load_config, prepare
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_document_store import PostgresArtifactStore, PostgresHandoffStore
from platform_core.postgres_document_governance import PostgresDocumentGovernance
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.token_verifier import TokenVerifier


async def verify_document_governance(test,database,dsn,roles,role_dsns,*,schema_version=18,recovery_activation=None):
    prefix="recovered-" if recovery_activation is not None else ""
    tenant=prefix+"governance-fixture"
    project="governance-project"
    actor=Principal(tenant,"admin")
    worker=Principal(tenant,"worker")
    low=Principal(tenant,"low")
    foreign=Principal(prefix+"governance-other","foreign")
    with database.transaction() as conn:
        for t in (tenant,foreign.tenant_id):
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(t,project))
        conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES (%s,%s,1,%s,%s,1)",
            (tenant,project,'{"*":["viewer","writer"]}','["human","service"]'))
        for p,clearance,kind,role in ((actor,2,"human","writer"),(worker,2,"service","writer"),
                (low,1,"human","writer"),(foreign,2,"human","writer"),
                (Principal(tenant,"viewer"),2,"human","viewer")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,%s,%s)",
                (p.tenant_id,p.user_id,clearance,kind))
            conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,%s)",
                (p.tenant_id,project,p.user_id,role))
    contexts=PostgresContextStore(roles["context"])
    artifacts=PostgresArtifactStore(roles["document"])
    handoffs=PostgresHandoffStore(roles["document"])
    tasks=PostgresTaskIntentStore(roles["intent"])
    item=contexts.publish(actor,project,"Governance source","Version one")
    cid=item["context_id"]
    contexts.publish(actor,project,"Governance source","Version two",context_id=cid,expected_version=1)
    artifact=artifacts.publish(actor,project,"Fixture artifact",b"Safe synthetic content")
    aid=artifact["artifact_id"]
    refs=[{"context_id":cid,"version":1}]
    handoff=handoffs.create(actor,project,"Pinned source","Inspect source",refs)
    hid=handoff["handoff_id"]
    independent=handoffs.create(actor,project,"Independent handoff","Inspect metadata",[])
    task=tasks.submit(low,project,"agent","Inspect pinned source","governance-task",["text.generate"],refs)
    # Clearly synthetic payment-card test vector; no real personal data.
    sample="Test card 4111 1111 1111 1111"
    old_artifact=artifacts.publish(actor,project,"DLP fixture",sample.encode())
    historical=contexts.publish(actor,project,"Governance historical fixture",sample)
    repaired=contexts.publish(actor,project,"Governance clean fixture","Safe revision")
    contexts.publish(actor,project,"Governance clean fixture",sample,context_id=repaired["context_id"],expected_version=1)
    admin_ns=KnowledgeNamespaceAdmin(database,schema_version=19 if schema_version==19 else None,recovery_activation=recovery_activation)
    namespace=admin_ns.provision(tenant,project,classification="internal")
    admin_ns.set_grant(tenant,project,namespace,actor.user_id,"writer",expected_revision=0)
    knowledge=PostgresKnowledgeStore(roles["knowledge"])
    unified=PostgresKnowledgePromotion(roles["promotion"])
    safe=knowledge.publish(actor,project,namespace,"Historical knowledge","Safe first revision","dlp-safe")
    kid=safe["knowledge_id"]
    knowledge.publish(actor,project,namespace,"Historical knowledge",sample,"dlp-unsafe",
                      knowledge_id=kid,expected_version=1)
    clean=knowledge.publish(actor,project,namespace,"Historical knowledge","Safe separate entry","dlp-clean")
    recover=knowledge.publish(actor,project,namespace,"Historical knowledge",sample,"dlp-recover-1")
    recovered=knowledge.publish(actor,project,namespace,"Historical knowledge","Safe latest","dlp-recover-2",
                                knowledge_id=recover["knowledge_id"],expected_version=1)
    test.assertEqual(contexts.get(actor,project,historical["context_id"]),historical)
    test.assertEqual(knowledge.get(actor,project,namespace,kid)["content"],sample)
    contexts.get(low,project,cid,version=1)
    artifacts.get(low,project,aid)
    handoffs.get(low,project,hid)
    tasks.get(low,project,task["task_id"])
    params=conninfo_to_dict(dsn)
    deployment=NativeDeployment(NativeEndpoint(params["host"],int(params["port"])),{"document-governance":roles["document-governance"]},schema_version=schema_version,recovery_activation=recovery_activation)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    admin=PostgresDocumentGovernance(deployment.runtime_database("document-governance"),frozenset((actor,)))
    with database.transaction() as conn:
        conn.execute('REVOKE INSERT ON uai_persistence.audit_events FROM "uai_ci_document-governance"')
    try:
        with test.assertRaises(PersistenceError):
            admin.restrict_label(actor,project,"context",cid,2,expected_revision=0)
        with test.assertRaises(PersistenceError):
            admin.enable_dlp(actor,project,True,expected_revision=0)
    finally:
        with database.transaction() as conn:
            conn.execute('GRANT INSERT ON uai_persistence.audit_events TO "uai_ci_document-governance"')
    test.assertFalse(admin.get_label(actor,project,"context",cid)["configured"])
    test.assertFalse(admin.get_dlp(actor,project)["configured"])
    for sql in ("DELETE FROM uai_persistence.document_labels",
                "UPDATE uai_persistence.principal_attributes SET clearance=3",
                "UPDATE uai_persistence.project_access_policies SET classification=0",
                "DELETE FROM uai_persistence.artifacts"):
        with test.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["document-governance"].transaction() as conn:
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
        db=conninfo_to_dict(role_dsns["document-governance"])
        audience="document-governance-fixture"
        cfg=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,
            **({"recovery_activation":recovery_activation} if recovery_activation is not None else {}),"port":listener.getsockname()[1],
            "database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"document-governance":{"role":db["user"],"password_file":private("db.secret",db["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":subject,"tenant":p.tenant_id,"user":p.user_id}
                for subject,p in (("admin",actor),("limited",actor),("api-only",actor),("worker",worker),("foreign",foreign),("viewer",Principal(tenant,"viewer")))],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"audit_path":private("audit.sqlite",""),
            "monitor_interval":30})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            if token=="browser-expired":
                return httpx.Response(200,stream=_Stream({"active":False}))
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":token,"aud":audience,
                "scope":"platform.access project.manage"+(" policy.manage document.policy.manage dlp.manage" if token!="limited" else " policy.manage")+(" document.console.manage dlp.console.manage" if token!="api-only" else ""),
                "token_type":"Bearer","exp":time.time()+120}))
        cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(cfg)
        async with _serve(server,listener):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{listener.getsockname()[1]}",
                    verify=tls,trust_env=False,timeout=10) as client:
                path="/v1/admin/projects/"+project
                async def call(method,url,subject,status,body=None):
                    response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                        **({} if body is None else {"json":body}))
                    test.assertEqual(response.status_code,status,response.text)
                    return response.json()
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                health_sample=await probe(Target("document-governance",listener.getsockname()[1],root/"ca.pem"))
                test.assertEqual(health_sample.status,"ready")
                label=path+"/document-labels/context/"+cid
                body={"classification":2,"expected_revision":0}
                test.assertEqual((await call("GET",label,"admin",200))["revision"],0)
                for subject,code in (("limited",403),("unmapped",403),("worker",404),("viewer",404),("foreign",404)):
                    await call("PUT",label,subject,code,body)
                await call("PUT",label,"admin",422,body|{"classification":True})
                await call("PUT",label,"admin",404,body|{"classification":3})
                console="/v1/document-console/projects/"+project+"/labels/context/"+cid
                headers={"Authorization":"Bearer admin","Origin":str(client.base_url).rstrip("/")}
                for page_path in ("/document-console","/dlp-console"):
                    page=await client.get(page_path)
                    test.assertEqual(page.status_code,200)
                    test.assertEqual(page.headers["cache-control"],"no-store")
                draft={"classification":2}
                test.assertEqual((await client.post(console+"/review",headers=headers|{"Authorization":"Bearer api-only"},json=draft)).status_code,403)
                test.assertEqual((await client.post(console+"/review",headers=headers|{"Origin":"https://invalid.example"},json=draft)).status_code,403)
                test.assertEqual((await client.post(console+"/review",headers=headers,json={"classification":3})).status_code,404)
                response=await client.post(console+"/review",headers=headers,json=draft)
                test.assertEqual(response.status_code,200,response.text)
                preview=response.json()
                test.assertEqual(preview["current"]["revision"],"0")
                test.assertEqual(preview["proposed"]["classification"],2)
                confirmation=preview["confirmation"]|{"consent":True}
                for invalid,status in ((confirmation|{"consent":False},422),
                    (confirmation|{"expected_tenant":foreign.tenant_id},404),
                    (confirmation|{"expected_revision":0},422)):
                    test.assertEqual((await client.post(console+"/confirm",headers=headers,json=invalid)).status_code,status)
                test.assertEqual((await call("GET",label,"admin",200))["revision"],0)
                if browser_enabled():
                    response=await confirm_in_browser(root,str(client.base_url).rstrip("/"),"/document-console",{"project":project,"ident":cid,"kind":"context","classification":"2"},"admin",console+"/confirm",denied_tokens=("api-only","foreign","browser-expired"))
                else:
                    response=await client.post(console+"/confirm",headers=headers,json=confirmation)
                test.assertEqual(response.status_code,200,response.text)
                test.assertEqual(response.json()["revision"],"1")
                test.assertEqual((await client.post(console+"/confirm",headers=headers,json=confirmation)).status_code,409)
                result=await call("GET",label,"admin",200)
                test.assertEqual(result["revision"],1)
                await call("PUT",label,"admin",409,body)
                await call("PUT",label,"admin",404,{"classification":1,"expected_revision":1})
                test.assertEqual(await call("PUT",label,"admin",200,body|{"expected_revision":1}),result)
                for version in (1,2):
                    with test.assertRaises(AccessDenied):
                        contexts.get(low,project,cid,version=version)
                test.assertNotIn(cid,[x["context_id"] for x in contexts.list_latest(low,project)])
                with test.assertRaises(AccessDenied):
                    handoffs.get(low,project,hid)
                with test.assertRaises(AccessDenied):
                    tasks.get(low,project,task["task_id"])
                test.assertEqual(contexts.get(actor,project,cid,version=1),item)
                for kind,ident in (("artifact",aid),("handoff",independent["handoff_id"])):
                    route=path+"/document-labels/"+kind+"/"+ident
                    test.assertEqual((await call("PUT",route,"admin",200,body))["revision"],1)
                with test.assertRaises(AccessDenied):
                    artifacts.get(low,project,aid)
                with test.assertRaises(AccessDenied):
                    handoffs.get(low,project,independent["handoff_id"])
                dlp=path+"/dlp-policy"
                test.assertFalse((await call("GET",dlp,"admin",200))["personal_data"])
                await call("PUT",dlp,"limited",403,{"personal_data":True,"expected_revision":0})
                await call("PUT",dlp,"admin",422,{"personal_data":False,"expected_revision":0})
                dlp_console="/v1/dlp-console/projects/"+project+"/dlp-policy"
                test.assertEqual((await client.get(dlp_console+"/review",headers=headers|{"Authorization":"Bearer api-only"})).status_code,403)
                preview=(await client.get(dlp_console+"/review",headers=headers)).json()
                test.assertFalse(preview["current"]["personal_data"])
                test.assertTrue(preview["can_confirm"])
                confirmation=preview["confirmation"]|{"consent":True}
                for invalid,status in ((confirmation|{"personal_data":False},422),
                    (confirmation|{"consent":False},422),(confirmation|{"expected_revision":"01"},422)):
                    test.assertEqual((await client.post(dlp_console+"/confirm",headers=headers,json=invalid)).status_code,status)
                test.assertFalse((await call("GET",dlp,"admin",200))["personal_data"])
                if browser_enabled():
                    response=await confirm_in_browser(root,str(client.base_url).rstrip("/"),"/dlp-console",{"project":project},"admin",dlp_console+"/confirm",denied_tokens=("api-only",))
                else:
                    response=await client.post(dlp_console+"/confirm",headers=headers,json=confirmation)
                test.assertEqual(response.status_code,200,response.text)
                test.assertEqual(response.json()["revision"],"1")
                test.assertFalse((await client.get(dlp_console+"/review",headers=headers)).json()["can_confirm"])
                test.assertEqual((await client.post(dlp_console+"/confirm",headers=headers,json=confirmation)).status_code,409)
                enabled=await call("GET",dlp,"admin",200)
                test.assertEqual(enabled,{"personal_data":True,"revision":1,"configured":True})
                await call("PUT",dlp,"admin",409,{"personal_data":True,"expected_revision":0})
                await call("PUT",dlp,"admin",422,{"personal_data":False,"expected_revision":1})
                test.assertEqual(await call("PUT",dlp,"admin",200,{"personal_data":True,"expected_revision":1}),enabled)
                with test.assertRaises(ContentRejected):
                    contexts.publish(actor,project,"DLP fixture",sample)
                with test.assertRaises(ContentRejected):
                    artifacts.get(actor,project,old_artifact["artifact_id"])
                with test.assertRaises(ContentRejected):
                    handoffs.create(actor,project,"DLP fixture",sample,[])
                # Direct historical reads and matching metadata are denied;
                # an unsafe latest revision never falls back to safe history.
                for ident in (historical["context_id"],repaired["context_id"]):
                    with test.assertRaises(NotFound):
                        contexts.get(actor,project,ident)
                test.assertEqual(contexts.get(actor,project,repaired["context_id"],version=1),repaired)
                for items in (contexts.list_latest(actor,project),
                              contexts.search(actor,project,"Governance"),
                              contexts.list_latest_page(actor,project)["items"],
                              contexts.search_page(actor,project,"Governance")["items"]):
                    ids={x["context_id"] for x in items}
                    test.assertNotIn(historical["context_id"],ids)
                    test.assertNotIn(repaired["context_id"],ids)
                    test.assertIn(cid,ids)
                for reader in (knowledge,unified):
                    with test.assertRaises(NotFound):
                        reader.get(actor,project,namespace,kid)
                    with test.assertRaises(NotFound):
                        reader.get(actor,project,namespace,recover["knowledge_id"],version=1)
                    test.assertEqual(reader.get(actor,project,namespace,kid,version=1),safe)
                    test.assertEqual(reader.get(actor,project,namespace,recover["knowledge_id"]),recovered)
                    history=reader.history(actor,project,namespace,kid)
                    test.assertEqual([x["version"] for x in history["items"]],[1])
                    history=reader.history(actor,project,namespace,recover["knowledge_id"])
                    test.assertEqual([x["version"] for x in history["items"]],[2])
                    for page in (reader.browse(actor,project,namespace,limit=1),
                                 reader.search(actor,project,namespace,"Historical",limit=1)):
                        test.assertEqual(len(page["items"]),1)
                        test.assertNotEqual(page["items"][0]["knowledge_id"],kid)
                        test.assertIsNotNone(page["next_cursor"])
                    for page in (reader.browse(actor,project,namespace),
                                 reader.search(actor,project,namespace,"Historical")):
                        test.assertEqual({x["knowledge_id"] for x in page["items"]},
                                         {clean["knowledge_id"],recovered["knowledge_id"]})
                with database.transaction(read_only=True) as conn:
                    test.assertEqual(conn.execute("""SELECT content FROM uai_persistence.context_revisions
                        WHERE tenant_id=%s AND project_id=%s AND context_id=%s AND version=1""",
                        (tenant,project,historical["context_id"])).fetchone(),(sample,))
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT operation,count(*) FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND operation LIKE 'policy.%%'
            GROUP BY operation ORDER BY operation""",(tenant,project)).fetchall(),
            [("policy.dlp_enable",1),("policy.document_restrict.artifact",1),
             ("policy.document_restrict.context",1),("policy.document_restrict.handoff",1)])
    print("Native document governance: real TLS classification CAS, pinned-source inheritance, DLP activation and atomic rollback verified")
