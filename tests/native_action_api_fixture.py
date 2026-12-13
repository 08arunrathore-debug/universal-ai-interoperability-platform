"""Disposable authenticated brokered action HTTP acceptance; no live business effects."""
import json
from pathlib import Path
import tempfile
import time

import httpx

from platform_core.context_store import ContextStore
from platform_core.credential_broker import CredentialMaterial
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.postgres_action_api import create_postgres_action_app
from platform_core.postgres_approved_actions import HandlerBinding
from platform_core.postgres_credential_broker import ConnectorCredentialAdmin, brokered_binding
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import WorkloadRegistry, VerifiedPeer


async def verify_native_action_api(test,database,roles,writer,reviewer,worker):
    project="native-action-api"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,reviewer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",
                         (project,actor.user_id))

    class Provider:
        calls=0
        version=1
        def validate_reference(self,reference):
            if reference!="uaip/action-fixture":
                raise ValueError("invalid fixture reference")
        async def read(self,reference):
            self.calls+=1
            return CredentialMaterial("synthetic-action-api-credential",self.version)

    provider=Provider()
    providers={"fixture":provider}
    admin=ConnectorCredentialAdmin(database,providers)
    descriptor=admin.provision("t",project,"github","github.create","github","owner/repo",
        "fixture","uaip/action-fixture",material_version=1)
    effects=[]
    def endpoint(request):
        test.assertEqual(str(request.url),"https://api.github.com/repos/owner/repo/issues")
        test.assertEqual(request.headers["authorization"],"Bearer synthetic-action-api-credential")
        effects.append(json.loads(request.content))
        if effects[-1]["title"]=="Lost acknowledgement":
            raise httpx.ReadError("fixture lost acknowledgement")
        return httpx.Response(201,json={"number":17})
    handlers={("t",project,"github.create"):brokered_binding(descriptor,transport=httpx.MockTransport(endpoint))}
    issuer="https://issuer.example"
    scopes="platform.access action.read action.submit action.approve action.execute action.credential.use action.manage"
    claims={"active":True,"iss":issuer,"sub":"writer","aud":"action-api","scope":scopes,
            "token_type":"Bearer","exp":time.time()+3600}

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield json.dumps(claims).encode()

    verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
        client_secret="fixture",issuer=issuer,audience="action-api",required_scope="platform.access"),
        transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))

    with tempfile.TemporaryDirectory() as tmp:
        audit=ContextStore(Path(tmp)/"audit.sqlite")
        registry=WorkloadRegistry(audit)
        uri="spiffe://fixture.example/action-worker"
        registry.provision("f"*64,uri,"t",worker.user_id)
        peer=VerifiedPeer("f"*64,(uri,),time.time()-60,time.time()+3600)
        mappings={(issuer,"writer"):writer,(issuer,"reviewer"):reviewer,(issuer,"worker"):worker}
        db=roles["broker"]
        class Unsafe:
            def validate(self,payload): pass
            async def execute(self,payload): return {}
        with test.assertRaises(ValueError):
            create_postgres_action_app(db,{("t",project,"unsafe"):HandlerBinding("fixture","a"*64,Unsafe())},
                                       providers,NativeHumanBindings(mappings),verifier,audit_store=audit)
        human=create_postgres_action_app(db,handlers,providers,NativeHumanBindings(mappings),verifier,audit_store=audit)
        service=create_postgres_action_app(db,handlers,providers,NativeServiceBindings(mappings),verifier,
                                           audit_store=audit,workloads=registry)
        async def adapter(scope,receive,send):
            await service({**scope,"uaip.verified_peer":peer},receive,send)
        headers={"Authorization":"Bearer fixture"}
        root="/v1/projects/"+project+"/actions"
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=human),base_url="https://human.example") as h, \
                httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),base_url="https://workload.example") as w, \
                httpx.AsyncClient(transport=httpx.ASGITransport(app=service),base_url="https://workload.example") as bare:
            async def call(client,method,path,status,body=None):
                response=await client.request(method,path,headers=headers,**({} if body is None else {"json":body}))
                test.assertEqual(response.status_code,status,f"{method} {path}: {response.status_code}")
                test.assertEqual(response.headers.get("cache-control"),"no-store")
                test.assertNotIn("synthetic-action-api-credential",response.text)
                test.assertNotIn("uaip/action-fixture",response.text)
                return response.json()
            body={"kind":"github.create","payload":{"operation":"create_issue","title":"Reviewed fixture","body":"Synthetic body"},
                  "request_key":"native-action-api"}
            claims["scope"]="platform.access action.submit"
            await call(h,"POST",root,403,body)
            claims["scope"]=scopes
            await call(h,"POST",root,422,{**body,"destination":"attacker.example"})
            await call(h,"POST",root,422,{**body,"credential":"not-allowed"})
            action=await call(h,"POST",root,201,body)
            test.assertEqual(await call(h,"POST",root,201,body),action)
            path=root+"/"+action["action_id"]
            await call(h,"POST",path+"/preview",404,{"worker":worker.user_id})
            claims["sub"]="reviewer"
            preview=await call(h,"POST",path+"/preview",200,{"worker":worker.user_id})
            test.assertEqual(preview["action"]["payload"],body["payload"])
            test.assertEqual(preview["action"]["destination"],"owner/repo")
            run={"approval_binding":preview["approval_binding"]}
            decision={**run,"worker":worker.user_id,"approved":True}
            claims["sub"]="worker"
            await call(w,"POST",path+"/run",404,run)
            test.assertEqual(provider.calls,0)
            await call(h,"GET",path,403)
            await call(bare,"POST",path+"/run",401,run)
            await call(w,"POST",path+"/decision",404,decision)
            claims["sub"]="reviewer"
            await call(h,"POST",path+"/decision",422,{**decision,"approved":"true"})
            await call(h,"POST",path+"/decision",409,{**decision,"approval_binding":"wrong"})
            await call(h,"POST",path+"/decision",200,decision)
            await call(h,"POST",path+"/run",404,run)
            claims["sub"]="worker"
            claims["scope"]="platform.access action.execute action.read"
            await call(w,"POST",path+"/run",403,run)
            claims["scope"]=scopes
            test.assertEqual(provider.calls,0)
            result=await call(w,"POST",path+"/run",200,run)
            expected={"number":17,"operation":"create_issue","repository":"owner/repo",
                      "url":"https://github.com/owner/repo/issues/17","trust_level":"untrusted"}
            test.assertEqual(result["result"],expected)
            test.assertEqual(result["trust_level"],"untrusted")
            test.assertEqual(result["status"],"completed")
            await call(w,"POST",path+"/run",409,run)
            test.assertEqual(provider.calls,1)
            test.assertEqual(len(effects),1)
            claims["sub"]="reviewer"
            await call(w,"GET",path,403)
            persisted=await call(h,"GET",path,200)
            test.assertEqual(persisted["result"],expected)
            test.assertEqual(persisted["trust_level"],"untrusted")
            test.assertEqual(persisted["status"],"completed")
            await call(h,"POST",path+"/recover",409,{"consent":True})
            await call(h,"POST",path+"/reconcile",409,{"consent":True,"finding":"reported_applied","evidence":"fixture"})

            # Lost connector acknowledgement must not permit replay.
            claims["sub"]="writer"
            lost=await call(h,"POST",root,201,{**body,"request_key":"native-lost",
                "payload":{**body["payload"],"title":"Lost acknowledgement"}})
            lost_path=root+"/"+lost["action_id"]
            claims["sub"]="reviewer"
            preview=await call(h,"POST",lost_path+"/preview",200,{"worker":worker.user_id})
            run={"approval_binding":preview["approval_binding"]}
            await call(h,"POST",lost_path+"/decision",200,{**run,"worker":worker.user_id,"approved":True})
            claims["sub"]="worker"
            await call(w,"POST",lost_path+"/run",503,run)
            await call(w,"POST",lost_path+"/run",409,run)
            test.assertEqual(len(effects),2)
            test.assertEqual(provider.calls,2)

            # Rotation between approval and execution fences stale handler bindings.
            claims["sub"]="writer"
            stale=await call(h,"POST",root,201,{**body,"request_key":"native-stale"})
            stale_path=root+"/"+stale["action_id"]
            claims["sub"]="reviewer"
            preview=await call(h,"POST",stale_path+"/preview",200,{"worker":worker.user_id})
            run={"approval_binding":preview["approval_binding"]}
            await call(h,"POST",stale_path+"/decision",200,{**run,"worker":worker.user_id,"approved":True})
            admin.rotate("t",project,"github",reference="uaip/action-fixture",material_version=2,
                         enabled=True,expected_revision=1)
            claims["sub"]="worker"
            await call(w,"POST",stale_path+"/run",404,run)
            test.assertEqual(provider.calls,2)
            test.assertEqual(len(effects),2)
            registry.set_enabled("f"*64,False)
            await call(w,"GET",path,401)
    with roles["broker"].transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.connector_credential_uses WHERE tenant_id='t' AND project_id=%s",(project,)).fetchone()[0],2)
    print("Native brokered action HTTP: approved fixed connector, credential isolation, no replay and rotation verified")
