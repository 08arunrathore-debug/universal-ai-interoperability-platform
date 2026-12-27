"""Real supervised TLS, PostgreSQL and Vault; connector effects are mocked."""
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
from psycopg.conninfo import conninfo_to_dict

from native_mcp_tls_fixture import _certificates, _listener, _serve, _Stream
from vault_live_fixture import temporary_vault
from native_browser_fixture import enabled as browser_enabled, verify_action_review_browser, verify_action_recovery_browser
from platform_core.context_store import ContextStore, Conflict
from platform_core.postgres_persistence import PersistenceError
from platform_core.native_action_service import load_config, load_broker_config, prepare
from platform_core.postgres_credential_broker import ConnectorCredentialAdmin, _connector
from platform_core.postgres_approved_actions import _time as action_time
from platform_core.token_verifier import TokenVerifier
from platform_core.workload_identity import WorkloadRegistry


async def verify_supervised_action(test,database,dsn,role_dsns,writer,reviewer,worker,*,schema_version=18,recovery_activation=None):
    project="native-supervised-action" if recovery_activation is None else "v19-recovered-supervised-action"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,reviewer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,actor.user_id))
    async with temporary_vault(test,token_ttl="60s",token_max_ttl="120s",secret_id_ttl="180s") as (_,role,session,provider):
        admin=ConnectorCredentialAdmin(database,{"vault":provider},schema_version=19 if schema_version==19 else None,
            recovery_activation=recovery_activation)
        if recovery_activation is not None:
            for invalid in (None,"0"*64):
                with test.assertRaises(PersistenceError):
                    ConnectorCredentialAdmin(database,{"vault":provider},schema_version=19,
                        recovery_activation=invalid).provision("t",project,"forbidden","github.create",
                            "github","owner/repo","vault","uaip/github",material_version=1)
            with test.assertRaises(PersistenceError):
                admin.provision("t","v19-after-release","forbidden","github.create",
                    "github","owner/repo","vault","uaip/github",material_version=1)
            with test.assertRaises(PersistenceError):
                admin.rotate("t","v19-after-release","github",reference="uaip/github",
                    material_version=1,enabled=False,expected_revision=1)
        descriptor=admin.provision("t",project,"github","github.create","github","owner/repo",
            "vault","uaip/github",material_version=1)
        params=conninfo_to_dict(dsn)
        issuer="https://issuer.example"
        scopes="platform.access action.read action.submit action.approve action.execute action.credential.use action.manage"
        with tempfile.TemporaryDirectory() as directory,_listener() as human_socket,_listener() as worker_socket:
            root=Path(directory)
            _certificates(root)
            def private(name,data):
                path=root/name
                path.write_text(data)
                path.chmod(0o600)
                return str(path)
            db_ca=private("db-ca.pem",Path(params["sslrootcert"]).read_text())
            target=conninfo_to_dict(role_dsns["broker"])
            specs={"broker":{"role":target["user"],"password_file":private("broker.secret",target["password"])}}
            audit=private("worker.sqlite","")
            registry=WorkloadRegistry(ContextStore(audit))
            fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())).hexdigest()
            registry.provision(fingerprint,"spiffe://fixture.example/native-tls","t",worker.user_id)
            def config(sock,service):
                audience="action-worker" if service else "action-human"
                actors={"worker":worker,"reviewer":reviewer} if service else {"writer":writer,"reviewer":reviewer}
                obj={"version":1,"schema_version":schema_version,"port":sock.getsockname()[1],"database":params["dbname"],"host":params["host"],
                    "db_port":int(params["port"]),"db_ca":db_ca,"roles":specs,"issuer":issuer,
                    "introspection_endpoint":issuer+"/introspect","client_id":"fixture",
                    "client_secret_file":private(audience+".secret","fixture"),"audience":audience,
                    "identities":[{"subject":subject,"tenant":actor.tenant_id,"user":actor.user_id}
                        for subject,actor in actors.items()],"certificate":str(root/"server.pem"),
                    "key":str(root/"server.key"),"audit_path":audit if service else private("human.sqlite",""),
                    "monitor_interval":30}
                if recovery_activation is not None:
                    obj["recovery_activation"]=recovery_activation
                broker={"version":1,"prefix":"uaip","bindings":[{"tenant":"t","project":project,
                    "kind":"github.create",**{key:descriptor[key] for key in ("binding_id","connector","destination","config_digest")}}]}
                if service:
                    obj["client_ca"]=str(root/"ca.pem")
                    ca="".join(ssl.DER_cert_to_PEM_cert(value) for value in session._ssl_context.get_ca_certs(binary_form=True))
                    broker["vault"]={"origin":session.origin,"mount":"secret","auth_mount":"approle",
                        "ca":private("vault-ca.pem",ca),"role_file":private("vault-role.secret",role),
                        "secret_file":private("vault-secret.secret",session._secret_id),"allowed_networks":["127.0.0.1/32"]}
                cfg=load_config(private(audience+".json",json.dumps(obj)),worker=service)
                def introspect(request):
                    subject=parse_qs(request.content.decode()).get("token",[""])[0]
                    return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":subject,
                        "aud":audience,"scope":scopes,"token_type":"Bearer","exp":time.time()+120}))
                cfg=replace(cfg,verifier=TokenVerifier(cfg.verifier.config,transport=httpx.MockTransport(introspect)))
                return cfg,load_broker_config(private(audience+"-broker.json",json.dumps(broker)),worker=service)
            hcfg,hbroker=config(human_socket,False)
            wcfg,wbroker=config(worker_socket,True)
            with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
                human=prepare(hcfg,hbroker,worker=False)
                service=prepare(wcfg,wbroker,worker=True)
            effects=[]
            def endpoint(request):
                test.assertEqual(str(request.url),"https://api.github.com/repos/owner/repo/issues")
                test.assertEqual(request.headers["authorization"],"Bearer fixture-connector-token-version-one")
                effects.append(json.loads(request.content))
                return httpx.Response(201,json={"number":37})
            def mock_connector(kind,destination,token,transport=None):
                return _connector(kind,destination,token,transport=httpx.MockTransport(endpoint))
            def client(sock,cert=False):
                context=ssl.create_default_context(cafile=str(root/"ca.pem"))
                if cert:
                    context.load_cert_chain(root/"client.pem",root/"client.key")
                return httpx.AsyncClient(verify=context,trust_env=False,timeout=15,
                    base_url=f"https://127.0.0.1:{sock.getsockname()[1]}")
            path="/v1/projects/"+project+"/actions"
            async with _serve(human,human_socket),_serve(service,worker_socket):
                async with client(human_socket) as h,client(worker_socket,True) as w:
                    async def call(client,method,url,subject,status,body=None):
                        response=await client.request(method,url,headers={"Authorization":"Bearer "+subject},
                            **({} if body is None else {"json":body}))
                        test.assertEqual(response.status_code,status)
                        test.assertNotIn("fixture-connector-token-version-one",response.text)
                        return response.json()
                    test.assertEqual((await h.get("/readyz")).json(),{"status":"ready"})
                    test.assertEqual((await w.get("/readyz")).json(),{"status":"ready"})
                    action=await call(h,"POST",path,"writer",201,{"kind":"github.create","request_key":"supervised-action",
                        "payload":{"operation":"create_issue","title":"Synthetic fixture","body":"No external effect"}})
                    item=path+"/"+action["action_id"]
                    inventory="/v1/action-review/projects/"+project+"/actions"
                    listed=await call(h,"GET",inventory+"?limit=1","reviewer",200)
                    test.assertEqual(listed,{"items":[{"action_id":action["action_id"],
                        "kind":action["kind"],"created_at":action["created_at"],"status":"approval"}],"next_cursor":None})
                    test.assertEqual(await call(h,"GET",path,"reviewer",200),listed)
                    await call(w,"GET",inventory,"worker",404)
                    await call(w,"GET",path,"worker",405)
                    test.assertEqual((await h.get(inventory,headers={"Origin":"https://untrusted.example"})).status_code,403)
                    test.assertEqual((await h.get(inventory)).status_code,401)
                    preview=await call(h,"POST",item+"/preview","reviewer",200,{"worker":worker.user_id})
                    run={"approval_binding":preview["approval_binding"]}
                    decision={**run,"worker":worker.user_id,"approved":True}
                    with patch("platform_core.postgres_credential_broker._connector",side_effect=mock_connector):
                        await call(w,"POST",item+"/run","worker",404,run)
                        test.assertEqual(effects,[])
                        test.assertIsNone(wbroker.providers["vault"]._session._grant)
                        await call(w,"POST",item+"/decision","worker",404,decision)
                        await call(h,"POST",item+"/decision","writer",404,decision)
                        test.assertEqual((await w.get("/action-review",headers={"Authorization":"Bearer worker"})).status_code,404)
                        if browser_enabled():
                            await verify_action_review_browser(root,str(h.base_url).rstrip("/"),project,
                                action["action_id"],worker.user_id,preview["approval_binding"])
                        else:
                            await call(h,"POST",item+"/decision","reviewer",200,decision)
                        await call(h,"POST",item+"/run","reviewer",404,run)
                        await call(w,"POST",item+"/run","reviewer",403,run)
                        result=await call(w,"POST",item+"/run","worker",200,run)
                        test.assertEqual(result["result"]["number"],37)
                        test.assertEqual(len(effects),1)
                        test.assertIsNotNone(wbroker.providers["vault"]._session._grant)
                        await call(w,"POST",item+"/run","worker",409,run)
                        test.assertEqual(len(effects),1)
                    state=await call(h,"GET",item,"reviewer",200)
                    test.assertEqual(state["status"],"completed")
                    finished=await call(h,"GET",inventory,"reviewer",200)
                    test.assertEqual(finished["items"],[{**listed["items"][0],"status":"completed"}])
                    test.assertNotIn("result",str(finished))
                    test.assertEqual((await call(h,"GET",inventory+"?after="+action["action_id"],"reviewer",200)),
                        {"items":[],"next_cursor":None})
                    # A second synthetic claim is interrupted before any provider use.
                    # Move only the action clock in this fixture to avoid a real 60-second wait.
                    uncertain=await call(h,"POST",path,"writer",201,{"kind":"github.create","request_key":"uncertain-action",
                        "payload":{"operation":"create_issue","title":"Uncertain fixture","body":"Never dispatched"}})
                    uncertain_item=path+"/"+uncertain["action_id"]
                    binding=(await call(h,"POST",uncertain_item+"/preview","reviewer",200,{"worker":worker.user_id}))["approval_binding"]
                    with patch("platform_core.postgres_approved_actions._time",side_effect=lambda conn:action_time(conn)-61):
                        await call(h,"POST",uncertain_item+"/decision","reviewer",200,
                                   {"worker":worker.user_id,"approval_binding":binding,"approved":True})
                        with patch("platform_core.postgres_credential_broker.PostgresBrokeredActions._invoke",
                                   side_effect=RuntimeError("synthetic interrupted effect")):
                            await call(w,"POST",uncertain_item+"/run","worker",503,{"approval_binding":binding})
                    recovery="/v1/action-recovery/projects/"+project+"/actions/"+uncertain["action_id"]
                    origin=str(h.base_url).rstrip("/")
                    test.assertEqual((await w.get("/action-recovery")).status_code,404)
                    await call(w,"POST",recovery+"/preview","worker",404,{"operation":"recover"})
                    test.assertEqual((await h.post(recovery+"/preview",headers={"Authorization":"Bearer reviewer"},
                                                  json={"operation":"recover"})).status_code,403)
                    async def recovery_call(suffix,body,status):
                        response=await h.post(recovery+suffix,headers={"Authorization":"Bearer reviewer","Origin":origin},json=body)
                        test.assertEqual(response.status_code,status,response.text)
                        return response.json()
                    if browser_enabled():
                        await verify_action_recovery_browser(root,origin,project,uncertain["action_id"])
                    else:
                        for body in ({"operation":"recover"},{"operation":"reconcile","finding":"reported_not_applied",
                                                               "evidence":"Synthetic operator observation"}):
                            reviewed=await recovery_call("/preview",body,200)
                            confirmation=body|{"review_digest":reviewed["review_digest"],"consent":True}
                            result=await recovery_call("/confirm",confirmation,200)
                            test.assertEqual(result["status"],"unknown")
                            test.assertFalse(result["provider_verified"])
                            test.assertFalse(result["dispatch_enabled"])
                            await recovery_call("/confirm",confirmation,409)
                    state=await call(h,"GET",uncertain_item,"reviewer",200)
                    test.assertEqual(state["status"],"unknown")
                    test.assertEqual(state["reconciliation"]["finding"],"reported_not_applied")
                    test.assertFalse(state["reconciliation"]["provider_verified"])
                    await call(w,"POST",uncertain_item+"/run","worker",409,{"approval_binding":binding})
                    test.assertEqual(len(effects),1)
                    registry.set_enabled(fingerprint,False)
                    test.assertEqual((await w.get("/readyz")).status_code,401)
                    await call(w,"GET",item,"worker",401)
                async with client(worker_socket) as anonymous:
                    with test.assertRaises(httpx.HTTPError):
                        await anonymous.get("/readyz")
            with database.transaction(read_only=True) as conn:
                test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.connector_credential_uses WHERE tenant_id='t' AND project_id=%s",(project,)).fetchone()[0],1)
        if recovery_activation is not None:
            rotated=admin.rotate("t",project,"github",reference="uaip/github",material_version=2,
                enabled=True,expected_revision=1)
            test.assertEqual(rotated["revision"],2)
            test.assertNotEqual(rotated["config_digest"],descriptor["config_digest"])
            with test.assertRaises(Conflict):
                admin.rotate("t",project,"github",reference="uaip/github",material_version=2,
                    enabled=True,expected_revision=1)
            disabled=admin.rotate("t",project,"github",reference="uaip/github",material_version=2,
                enabled=False,expected_revision=2)
            test.assertEqual((disabled["revision"],disabled["enabled"]),(3,0))
    print("Native supervised action: real TLS, PostgreSQL, Vault AppRole/KV, independent approval, mock fixed connector and replay denial verified")
