"""Required supervised MCP SDK exchange over real TLS and PostgreSQL."""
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
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from psycopg.conninfo import conninfo_to_dict

from native_mcp_tls_fixture import _certificates, _listener, _serve, _Stream
from platform_core.context_store import ContextStore, Principal
from platform_core.native_mcp_service import load_config, prepare
from platform_core.native_health_monitor import Target, probe
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.token_verifier import TokenVerifier
from platform_core.workload_identity import WorkloadRegistry


async def verify_supervised_mcp(test,database,dsn,role_dsns,writer,*,schema_version=18):
    project="native-supervised-mcp"
    worker=Principal("t","supervised-mcp-worker")
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(worker.user_id,))
        for actor in (writer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,actor.user_id))
        conn.execute("INSERT INTO uai_persistence.applications VALUES ('t',%s,'supervised-app','Fixture','codex','streamable-http','enabled',%s,'now')",(project,writer.user_id))
    namespace=KnowledgeNamespaceAdmin(database,schema_version=19 if schema_version==19 else None).provision("t",project,classification="internal",
        application_id="supervised-app",service_principal=worker.user_id)
    params=conninfo_to_dict(dsn)
    issuer="https://issuer.example"
    scopes="mcp project.read context.read context.write handoff.read handoff.write knowledge.read knowledge.write knowledge.ingest knowledge.organization.read"
    with tempfile.TemporaryDirectory() as tmp,_listener() as hs,_listener() as ws:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        ca=private("db-ca.pem",Path(params["sslrootcert"]).read_text())
        specs={}
        for name in ("context","document","knowledge","promotion","semantic","organization","ingest"):
            target=conninfo_to_dict(role_dsns[name])
            specs[name]={"role":target["user"],"password_file":private(name+".secret",target["password"])}
        audit=private("worker.sqlite","")
        registry=WorkloadRegistry(ContextStore(audit))
        fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())).hexdigest()
        registry.provision(fingerprint,"spiffe://fixture.example/native-tls","t",worker.user_id)
        def config(sock,service):
            port=sock.getsockname()[1]
            resource=f"https://127.0.0.1:{port}/mcp"
            label="worker" if service else "human"
            actors={"worker":worker,"human":writer} if service else {"human":writer}
            obj={"version":1,"schema_version":schema_version,"port":port,"database":params["dbname"],"host":params["host"],
                "db_port":int(params["port"]),"db_ca":ca,"roles":{k:v for k,v in specs.items() if service or k!="ingest"},
                "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
                "client_secret_file":private(label+".secret","fixture"),"audience":resource,
                "identities":[{"subject":subject,"tenant":actor.tenant_id,"user":actor.user_id} for subject,actor in actors.items()],
                "certificate":str(root/"server.pem"),"key":str(root/"server.key"),
                "audit_path":audit if service else private("human.sqlite",""),"monitor_interval":30,
                "embedding":{"model":"fixture:tag","digest":"a"*64}}
            if service:
                obj["client_ca"]=str(root/"ca.pem")
            cfg=load_config(private(label+".json",json.dumps(obj)),worker=service)
            def introspect(request):
                subject=parse_qs(request.content.decode()).get("token",[""])[0]
                return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":subject,
                    "aud":resource,"scope":scopes,"token_type":"Bearer","exp":time.time()+120}))
            return replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            human=prepare(config(hs,False),worker=False)
            service=prepare(config(ws,True),worker=True)
        def client(sock,subject,cert=None):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            if cert:
                tls.load_cert_chain(root/(cert+".pem"),root/(cert+".key"))
            return httpx.AsyncClient(base_url=f"https://127.0.0.1:{sock.getsockname()[1]}",verify=tls,
                trust_env=False,timeout=15,headers={"Authorization":"Bearer "+subject})
        async def call(session,name,args):
            result=await session.call_tool(name,args)
            test.assertFalse(result.isError,result.content)
            return result.structuredContent
        async with _serve(human,hs),_serve(service,ws):
            hp=Target("mcp-human",hs.getsockname()[1],root/"ca.pem")
            wp=Target("mcp-worker",ws.getsockname()[1],root/"ca.pem",root/"client.pem",root/"client.key")
            test.assertEqual((await probe(hp)).status,"ready")
            test.assertEqual((await probe(wp)).status,"ready")
            async with client(hs,"human") as h,client(ws,"worker","client") as w:
                test.assertEqual((await h.get("/readyz")).json(),{"status":"ready"})
                test.assertEqual((await w.get("/readyz")).json(),{"status":"ready"})
                test.assertEqual((await h.get("/readyz",headers={"Host":"wrong.example"})).status_code,403)
                meta=await w.get("/.well-known/oauth-protected-resource/mcp")
                test.assertEqual(meta.json()["resource"],str(w.base_url).rstrip("/")+"/mcp")
                async with streamable_http_client(str(h.base_url).rstrip("/")+"/mcp",http_client=h) as (hr,hw,_), \
                        streamable_http_client(str(w.base_url).rstrip("/")+"/mcp",http_client=w) as (wr,ww,_):
                    async with ClientSession(hr,hw) as human_sdk,ClientSession(wr,ww) as worker_sdk:
                        await human_sdk.initialize()
                        await worker_sdk.initialize()
                        ht={tool.name for tool in (await human_sdk.list_tools()).tools}
                        wt={tool.name for tool in (await worker_sdk.list_tools()).tools}
                        test.assertNotIn("knowledge_ingest",ht)
                        test.assertTrue({"knowledge_ingest","knowledge_semantic_search","knowledge_org_get"}<=wt)
                        first=await call(human_sdk,"context_publish",{"project_id":project,"summary":"Supervised MCP","content":"Pinned fixture source"})
                        cid=first["context_id"]
                        await call(human_sdk,"context_publish",{"project_id":project,"context_id":cid,
                            "expected_version":1,"summary":"New version","content":"New fixture source"})
                        pinned=await call(worker_sdk,"context_get",{"project_id":project,"context_id":cid,"version":1})
                        test.assertEqual(pinned["content"],"Pinned fixture source")
                        item=await call(worker_sdk,"knowledge_ingest",{"project_id":project,"namespace_id":namespace,
                            "kind":"context","source_id":cid,"source_version":1,"request_key":"supervised-ingest","consent":True})
                        denied=await human_sdk.call_tool("knowledge_get",{"project_id":project,"namespace_id":namespace,"knowledge_id":item["knowledge_id"]})
                        test.assertTrue(denied.isError)
                registry.set_enabled(fingerprint,False)
                test.assertEqual((await w.get("/readyz")).status_code,401)
                test.assertEqual((await probe(wp)).status,"denied")
                test.assertEqual((await probe(hp)).status,"ready")
            async with client(ws,"worker","unregistered") as unknown:
                test.assertEqual((await unknown.get("/readyz")).status_code,401)
            async with client(ws,"worker") as anonymous:
                with test.assertRaises(httpx.HTTPError):
                    await anonymous.get("/readyz")
    print("Native supervised MCP: real TLS SDK sessions, pinned context, private ingestion, role separation and certificate readiness verified")
