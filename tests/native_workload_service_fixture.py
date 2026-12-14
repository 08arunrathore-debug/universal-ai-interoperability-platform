"""Supervised workload launcher over real mTLS and verified PostgreSQL."""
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
from platform_core.context_store import ContextStore
from platform_core.native_workload_service import load_config, prepare
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.token_verifier import TokenVerifier
from platform_core.workload_identity import WorkloadRegistry


async def verify_supervised_workload(test,database,dsn,role_dsns,*,schema_version=18):
    # Independent fixture: the preceding MCP scenario deliberately revokes
    # its service membership. Never restore or reuse that revoked identity.
    project="native-supervised-workload"
    worker="supervised-knowledge-service"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(worker,))
        conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,worker))
    admin=KnowledgeNamespaceAdmin(database,schema_version=19 if schema_version==19 else None)
    namespace=admin.provision("t",project,classification="internal")
    admin.set_grant("t",project,namespace,worker,"writer",expected_revision=0)
    params=conninfo_to_dict(dsn)
    with tempfile.TemporaryDirectory() as directory, _listener() as listener:
        root=Path(directory)
        _certificates(root)
        def private(name,data):
            path=root/name
            path.write_text(data)
            path.chmod(0o600)
            return str(path)
        db_ca=private("db-ca.pem",Path(params["sslrootcert"]).read_text())
        roles={}
        for name in ("knowledge","promotion","ingest"):
            target=conninfo_to_dict(role_dsns[name])
            roles[name]={"role":target["user"],"password_file":private(name+".secret",target["password"])}
        audit_path=private("audit.sqlite","")
        registry=WorkloadRegistry(ContextStore(audit_path))
        fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())).hexdigest()
        registry.provision(fingerprint,"spiffe://fixture.example/native-tls","t",worker)
        issuer="https://issuer.example"
        port=listener.getsockname()[1]
        audience="supervised-workload"
        config=load_config(private("config.json",json.dumps({
            "version":1,"schema_version":schema_version,"port":port,"database":params["dbname"],"host":params["host"],"db_port":int(params["port"]),
            "db_ca":db_ca,"roles":roles,"issuer":issuer,"introspection_endpoint":issuer+"/introspect",
            "client_id":"fixture","client_secret_file":private("oauth.secret","fixture"),"audience":audience,
            "identities":[{"subject":"worker","tenant":"t","user":worker},
                          {"subject":"other","tenant":"t","user":"writer"}],
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),"client_ca":str(root/"ca.pem"),
            "audit_path":audit_path,"monitor_interval":5})))
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            return httpx.Response(200,stream=_Stream({"active":True,"iss":issuer,
                "sub":"other" if token=="mismatch" else "worker","aud":audience,
                "scope":"platform.access knowledge.read","token_type":"Bearer","exp":time.time()+60}))
        config=replace(config,verifier=TokenVerifier(config.verifier.config,transport=httpx.MockTransport(introspect)))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server=prepare(config)
        test.assertEqual(server.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
        test.assertEqual(server.ssl.verify_mode,ssl.CERT_REQUIRED)
        def client(cert):
            context=ssl.create_default_context(cafile=str(root/"ca.pem"))
            if cert:
                context.load_cert_chain(root/(cert+".pem"),root/(cert+".key"))
            return httpx.AsyncClient(verify=context,trust_env=False,timeout=10,
                base_url=f"https://127.0.0.1:{port}")
        path=f"/v1/projects/{project}/knowledge"
        async with _serve(server,listener):
            async with client("client") as valid:
                test.assertEqual((await valid.get("/readyz")).json(),{"status":"ready"})
                test.assertEqual((await valid.get(path)).status_code,401)
                test.assertEqual((await valid.get(path,headers={"Authorization":"Bearer mismatch"})).status_code,403)
                response=await valid.get(path,headers={"Authorization":"Bearer valid"})
                test.assertEqual(response.status_code,200)
                test.assertEqual(response.json()["items"],[{"namespace_id":namespace,
                    "kind":"shared","classification":"internal"}])
                # Independently verify native membership revocation, even with
                # valid OAuth and certificate credentials.
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id=%s AND user_id=%s",(project,worker))
                test.assertEqual((await valid.get(path,headers={"Authorization":"Bearer valid"})).status_code,404)
                registry.set_enabled(fingerprint,False)
                test.assertEqual((await valid.get("/readyz")).status_code,401)
                test.assertEqual((await valid.get(path,headers={"Authorization":"Bearer valid"})).status_code,401)
                registry.set_enabled(fingerprint,True)
            async with client("unregistered") as unregistered:
                test.assertEqual((await unregistered.get("/readyz",headers={"X-Client-Cert":fingerprint})).status_code,401)
            async with client(None) as anonymous:
                with test.assertRaises(httpx.HTTPError):
                    await anonymous.get("/readyz")
    print("Native supervised workload: real mTLS, guarded PostgreSQL, OAuth principal binding and readiness certificate revocation verified")
