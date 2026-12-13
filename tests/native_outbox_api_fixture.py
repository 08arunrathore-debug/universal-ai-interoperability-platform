"""Required real TLS and disposable PostgreSQL delivery acceptance."""
import asyncio
import hashlib
import json
from pathlib import Path
import ssl
import tempfile
import time
from urllib.parse import parse_qs

import httpx

from native_mcp_tls_fixture import _certificates, _listener, _serve
from platform_core.context_store import ContextStore, Conflict, Principal
from platform_core.native_event_consumer import NativeEventInbox, consume_once
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.postgres_outbox_api import create_postgres_outbox_app
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import WorkloadRegistry
from platform_core.workload_server import tls_config


async def verify_native_outbox_api(test,database,roles,writer,worker):
    project="native-delivery-api"
    other=Principal("t","native-delivery-worker")
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,worker,other):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",
                         (project,actor.user_id))
        conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(other.user_id,))
    intents=PostgresTaskIntentStore(roles["intent"])
    task=intents.submit(writer,project,"agent","Synthetic delivery objective","native-delivery",
                        ["text.generate"],[],max_tokens=32)

    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        audit=ContextStore(root/"audit.sqlite")
        registry=WorkloadRegistry(audit)
        def enroll(name,actor,uri):
            fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/(name+".pem")).read_text())).hexdigest()
            registry.provision(fingerprint,uri,"t",actor.user_id)
            return fingerprint
        fingerprint=enroll("client",worker,"spiffe://fixture.example/native-tls")
        enroll("unregistered",other,"spiffe://fixture.example/unregistered")
        port=listener.getsockname()[1]
        origin=f"https://127.0.0.1:{port}"
        issuer="https://issuer.example"
        subjects={"first":"worker","second":"other","limited":"worker","human":"human"}
        class Stream(httpx.AsyncByteStream):
            def __init__(self,claims): self.claims=claims
            async def __aiter__(self): yield json.dumps(self.claims).encode()
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            claims={"active":token in subjects,"iss":issuer,"sub":subjects.get(token,"unknown"),
                "aud":origin,"scope":"platform.access task.outbox.deliver"+("" if token=="limited" else " task.read"),
                "token_type":"Bearer","exp":time.time()+3600}
            return httpx.Response(200,stream=Stream(claims))
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience=origin,required_scope="platform.access"),
            transport=httpx.MockTransport(introspect))
        mappings={(issuer,"worker"):worker,(issuer,"other"):other,(issuer,"human"):writer}
        with test.assertRaises(ValueError):
            create_postgres_outbox_app(roles["outbox"],NativeHumanBindings(mappings),verifier,
                                      audit_store=audit,workloads=registry)
        app=create_postgres_outbox_app(roles["outbox"],NativeServiceBindings(mappings),verifier,
                                       audit_store=audit,workloads=registry)
        config=tls_config(app,certificate=root/"server.pem",key=root/"server.key",client_ca=root/"ca.pem",port=port)
        def client(name,token):
            tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
            tls.load_cert_chain(root/(name+".pem"),root/(name+".key"))
            return httpx.AsyncClient(base_url=origin,verify=tls,trust_env=False,timeout=10,
                                     headers={"Authorization":"Bearer "+token})
        path="/v1/projects/"+project+"/execution-events"
        inbox_path=root/"consumer.sqlite"
        inbox=NativeEventInbox(inbox_path,"t",project)
        async with _serve(config,listener):
            async with client("client","first") as first,client("unregistered","second") as second:
                async def claim(http,**kwargs):
                    return await http.post(path+"/claim",**kwargs)
                async def finish(http,delivery,ack=True):
                    return await http.post(path+"/"+delivery["event"]["event_id"]+"/finish",
                        json={"token":delivery["token"],"acknowledged":ack})
                test.assertEqual((await claim(first,headers={"Authorization":"Bearer limited"})).status_code,403)
                test.assertEqual((await claim(first,headers={"Authorization":"Bearer human"})).status_code,403)
                # Two independent TLS clients compete for the single event.
                responses=await asyncio.gather(claim(first),claim(second))
                winners=[(http,response.json()["delivery"]) for http,response in zip((first,second),responses)
                         if response.status_code==200 and response.json()["delivery"] is not None]
                test.assertEqual(len(winners),1)
                for response in responses:
                    test.assertIn(response.status_code,(200,409))
                    test.assertEqual(response.headers.get("cache-control"),"no-store")
                owner,delivery=winners[0]
                alternate=second if owner is first else first
                event=delivery["event"]
                test.assertEqual(event["task_id"],task["task_id"])
                test.assertEqual(set(event),{"tenant_id","project_id","event_id","task_id","kind","created_at"})
                test.assertEqual((await finish(alternate,delivery)).status_code,409)
                test.assertEqual((await finish(owner,delivery,"true")).status_code,422)
                test.assertTrue(await asyncio.to_thread(inbox.accept,event))
                # Simulate consumer commit followed by crash/lost acknowledgement.
                reopened=NativeEventInbox(inbox_path,"t",project)
                test.assertFalse(reopened.accept(event))
                with test.assertRaises(Conflict):
                    reopened.accept({**event,"kind":"intent.approved"})
                with test.assertRaises(ValueError):
                    reopened.accept({**event,"result":"not metadata"})
                with test.assertRaises(ValueError):
                    NativeEventInbox(inbox_path,"t","other-project")
                # Actual database-clock expiry; no fake clock or direct lease edits.
                await asyncio.sleep(31)
                test.assertEqual((await finish(owner,delivery)).status_code,409)
                response=await claim(alternate)
                test.assertEqual(response.status_code,200)
                again=response.json()["delivery"]
                test.assertEqual(again["event"],event)
                test.assertEqual(again["attempt"],2)
                test.assertNotEqual(again["token"],delivery["token"])
                test.assertFalse(reopened.accept(again["event"]))
                test.assertEqual((await finish(alternate,again,False)).json(),{"status":"deferred"})
                test.assertIsNone((await claim(owner)).json()["delivery"])
                await asyncio.sleep(4.1)
                result=await consume_once(owner,reopened)
                test.assertEqual(result,{"event_id":event["event_id"],"inserted":False})
                test.assertIsNone(await consume_once(alternate,reopened))
                # A new event commits before ack via the actual consumer helper.
                fresh=intents.submit(writer,project,"agent","Another synthetic event","native-fresh",
                                      ["text.generate"],[],max_tokens=32)
                result=await consume_once(owner,reopened)
                test.assertTrue(result["inserted"])
                test.assertIsNone(await consume_once(alternate,reopened))
                registry.set_enabled(fingerprint,False)
                test.assertEqual((await claim(first)).status_code,401)
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(inbox_path)) as conn:
            rows=conn.execute("SELECT event_json FROM native_event_inbox").fetchall()
            test.assertEqual(len(rows),2)
            test.assertEqual({json.loads(row[0])["task_id"] for row in rows},{task["task_id"],fresh["task_id"]})
        with roles["outbox"].transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.outbox_receipts WHERE tenant_id='t' AND project_id=%s AND status='acknowledged'",(project,)).fetchone()[0],2)
    print("Native distributed event pull: real mTLS, competing workers, expiry, deferral, durable deduplication and acknowledgement verified")
