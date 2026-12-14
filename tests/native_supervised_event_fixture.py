"""Actual supervised outbox and one-shot consumer, disposable TLS/PostgreSQL."""
from dataclasses import replace
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import tempfile
import time
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
from psycopg.conninfo import conninfo_to_dict

from native_mcp_tls_fixture import _certificates, _listener, _serve, _Stream
from platform_core.context_store import ContextStore, Principal
from platform_core.event_delivery import DeliveryUnavailable
from platform_core.native_outbox_service import load_config, prepare
from platform_core.native_event_consumer_service import load_config as load_consumer, run_once
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.token_verifier import TokenVerifier
from platform_core.workload_identity import WorkloadRegistry


async def verify_supervised_events(test,database,dsn,roles,role_dsns,writer,*,schema_version=18):
    project="native-supervised-events"
    worker=Principal("t","supervised-event-worker")
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(worker.user_id,))
        for actor in (writer,worker):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,actor.user_id))
    intents=PostgresTaskIntentStore(roles["intent"])
    task=intents.submit(writer,project,"agent","Synthetic supervised event","supervised-event",
                        ["text.generate"],[],max_tokens=32)
    params=conninfo_to_dict(dsn)
    with tempfile.TemporaryDirectory() as tmp,_listener() as listener:
        root=Path(tmp)
        _certificates(root)
        def private(name,value):
            p=root/name
            p.write_text(value)
            p.chmod(0o600)
            return str(p)
        audit=private("audit.sqlite","")
        registry=WorkloadRegistry(ContextStore(audit))
        fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())).hexdigest()
        registry.provision(fingerprint,"spiffe://fixture.example/native-tls","t",worker.user_id)
        port=listener.getsockname()[1]
        origin=f"https://127.0.0.1:{port}"
        issuer="https://issuer.example"
        target=conninfo_to_dict(role_dsns["outbox"])
        config=load_config(private("service.json",json.dumps({"version":1,"schema_version":schema_version,"port":port,"database":params["dbname"],
            "host":params["host"],"db_port":int(params["port"]),"db_ca":private("db-ca.pem",Path(params["sslrootcert"]).read_text()),
            "roles":{"outbox":{"role":target["user"],"password_file":private("outbox.secret",target["password"])}},
            "issuer":issuer,"introspection_endpoint":issuer+"/introspect","client_id":"fixture",
            "client_secret_file":private("oauth.secret","fixture"),"audience":origin,
            "identities":[{"subject":"worker","tenant":"t","user":worker.user_id}],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"client_ca":str(root/"ca.pem"),
            "audit_path":audit,"monitor_interval":5})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,"sub":"worker","aud":origin,
                "scope":"platform.access task.outbox.deliver"+(" task.read" if token=="valid" else ""),
                "token_type":"Bearer","exp":time.time()+60}))
        config=replace(config,verifier=TokenVerifier(config.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(config)
        inbox=private("consumer.sqlite","")
        token_file=private("access.secret","valid")
        consumer=load_consumer(private("consumer.json",json.dumps({"version":1,"origin":origin,"tenant":"t",
            "project":project,"inbox":inbox,"ca":str(root/"ca.pem"),"certificate":str(root/"client.pem"),
            "key":str(root/"client.key"),"token_file":token_file})))
        test.assertEqual(server.ssl.verify_mode,ssl.CERT_REQUIRED)
        test.assertEqual(server.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
        tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
        tls.load_cert_chain(root/"client.pem",root/"client.key")
        async with _serve(server,listener):
            async with httpx.AsyncClient(base_url=origin,verify=tls,trust_env=False,timeout=10) as client:
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                path="/v1/projects/"+project+"/execution-events/claim"
                test.assertEqual((await client.post(path,headers={"Authorization":"Bearer limited"})).status_code,403)
                test.assertEqual((await client.post("/v1/projects/"+project+"/tasks",headers={"Authorization":"Bearer valid"},json={})).status_code,404)
                result=await run_once(consumer)
                test.assertTrue(result["inserted"])
                test.assertIsNone(await run_once(consumer))
                with closing(sqlite3.connect(inbox)) as conn:
                    event=json.loads(conn.execute("SELECT event_json FROM native_event_inbox").fetchone()[0])
                    test.assertEqual(event["task_id"],task["task_id"])
                    test.assertEqual(event["event_id"],result["event_id"])
                    test.assertEqual(set(event),{"tenant_id","project_id","task_id","event_id","kind","created_at"})
                with roles["outbox"].transaction(read_only=True) as conn:
                    test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.outbox_receipts WHERE tenant_id='t' AND project_id=%s AND status='acknowledged'",(project,)).fetchone()[0],1)
                registry.set_enabled(fingerprint,False)
                test.assertEqual((await client.get("/readyz")).status_code,401)
                with test.assertRaises(DeliveryUnavailable):
                    await run_once(consumer)
    print("Native supervised events: real mTLS outbox, one-shot durable consumer, acknowledgement and revoked certificate denial verified")
