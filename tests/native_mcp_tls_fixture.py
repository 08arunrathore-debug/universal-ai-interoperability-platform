"""Disposable native MCP network acceptance; no external IdP or paid provider."""
import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import parse_qs

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from platform_core.context_store import ContextStore, Principal
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_remote_mcp import create_native_remote_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import WorkloadRegistry
from platform_core.workload_server import tls_config


def _certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=30)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=native-mcp-test-ca", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    for name, extension in (
        ("server", "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1"),
        ("client", "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://fixture.example/native-tls"),
        ("unregistered", "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://fixture.example/unregistered"),
    ):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN="+name,
                "-keyout", name+".key", "-out", name+".csr")
        (root/(name+".ext")).write_text("basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"+extension+"\n")
        openssl("x509", "-req", "-days", "1", "-in", name+".csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial", "-extfile", name+".ext", "-out", name+".pem")
    for file in root.iterdir():
        file.chmod(0o600)


def _listener():
    listener=socket.socket()
    try:
        listener.bind(("127.0.0.1",0))
        listener.listen(64)
        return listener
    except OSError:
        listener.close()
        raise


@asynccontextmanager
async def _serve(config, listener):
    server=uvicorn.Server(config)
    task=asyncio.create_task(server.serve(sockets=[listener]))
    try:
        for _ in range(250):
            if server.started:
                break
            if task.done():
                task.result()
                raise RuntimeError("TLS fixture server stopped during startup")
            await asyncio.sleep(.02)
        if not server.started:
            raise RuntimeError("TLS fixture server startup timed out")
        yield
    finally:
        server.should_exit=True
        await asyncio.wait_for(task,10)


class _Stream(httpx.AsyncByteStream):
    def __init__(self, claims):
        self.body=json.dumps(claims).encode()

    async def __aiter__(self):
        yield self.body


async def verify_native_network_tls(test,database,roles,writer):
    project="native-network-tls"
    service=Principal("t","native-tls-service")
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,service):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",(project,actor.user_id))
        conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(service.user_id,))
        conn.execute("INSERT INTO uai_persistence.applications VALUES ('t',%s,'native-tls-app','TLS fixture','codex','streamable-http','enabled','writer','now')",(project,))
    admin=KnowledgeNamespaceAdmin(database)
    shared=admin.provision("t",project,classification="internal")
    private=admin.provision("t",project,classification="internal",
                            application_id="native-tls-app",service_principal=service.user_id)
    for actor in (writer,service):
        admin.set_grant("t",project,shared,actor.user_id,"writer",expected_revision=0)

    with tempfile.TemporaryDirectory() as directory, _listener() as human_socket, _listener() as workload_socket:
        root=Path(directory)
        _certificates(root)
        audit_path=root/"audit.sqlite"
        audit_path.touch(mode=0o600)
        audit=ContextStore(audit_path)
        registry=WorkloadRegistry(audit)
        uri="spiffe://fixture.example/native-tls"
        fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert((root/"client.pem").read_text())).hexdigest()
        registry.provision(fingerprint,uri,"t",service.user_id)
        issuer="https://issuer.example"
        human_port=human_socket.getsockname()[1]
        workload_port=workload_socket.getsockname()[1]
        human_url=f"https://127.0.0.1:{human_port}/mcp"
        workload_url=f"https://127.0.0.1:{workload_port}/mcp"
        scopes="mcp project.read context.read context.write handoff.read handoff.write knowledge.read knowledge.write"
        tokens={
            "fixture-human":("human-sub",human_url,scopes),
            "fixture-service":("service-sub",workload_url,scopes),
            "fixture-mismatch":("human-sub",workload_url,scopes),
            "fixture-limited":("service-sub",workload_url,"mcp context.read"),
            "fixture-service-human-audience":("service-sub",human_url,scopes),
        }

        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            match=tokens.get(token)
            claims={"active":False} if match is None else {
                "active":True,"iss":issuer,"sub":match[0],"aud":match[1],
                "scope":match[2],"token_type":"Bearer","exp":time.time()+60}
            return httpx.Response(200,stream=_Stream(claims))

        def verifier(resource):
            return TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
                client_id="fixture",client_secret="fixture",issuer=issuer,
                audience=resource,required_scope="mcp"),transport=httpx.MockTransport(introspect))

        mappings={(issuer,"human-sub"):writer,(issuer,"service-sub"):service}
        targets=tuple(roles[name] for name in ("context","document","knowledge","promotion"))
        human=create_native_remote_app(*targets,NativeHumanBindings(mappings),verifier(human_url),
            audit_store=audit,resource_url=human_url,issuer_url=issuer,
            allowed_hosts=[f"127.0.0.1:{human_port}"],allowed_origins=[])
        workload=create_native_remote_app(*targets,NativeServiceBindings(mappings),verifier(workload_url),
            audit_store=audit,resource_url=workload_url,issuer_url=issuer,
            allowed_hosts=[f"127.0.0.1:{workload_port}"],allowed_origins=[],workloads=registry)

        human_config=uvicorn.Config(human,host="127.0.0.1",port=human_port,http="h11",
            proxy_headers=False,access_log=False,log_level="warning",ssl_certfile=str(root/"server.pem"),
            ssl_keyfile=str(root/"server.key"),ssl_keyfile_password="")
        human_config.load()
        human_config.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
        workload_config=tls_config(workload,certificate=root/"server.pem",key=root/"server.key",
                                    client_ca=root/"ca.pem",port=workload_port)
        test.assertEqual(workload_config.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)

        def client_context(certificate=None):
            context=ssl.create_default_context(cafile=str(root/"ca.pem"))
            if certificate is not None:
                context.load_cert_chain(root/(certificate+".pem"),root/(certificate+".key"))
            return context

        def client(token,context):
            return httpx.AsyncClient(verify=context,trust_env=False,timeout=10,
                headers={"Authorization":"Bearer "+token})

        async def call(session,name,args):
            result=await session.call_tool(name,args)
            test.assertFalse(result.isError,result.content)
            return result.structuredContent

        async with _serve(human_config,human_socket),_serve(workload_config,workload_socket):
            async with client("fixture-human",client_context()) as human_http, \
                    client("fixture-service",client_context("client")) as workload_http:
                metadata=await workload_http.get(workload_url.replace("/mcp","/.well-known/oauth-protected-resource/mcp"))
                test.assertEqual(metadata.status_code,200)
                test.assertEqual(metadata.json()["resource"],workload_url)
                async with streamable_http_client(human_url,http_client=human_http) as (hr,hw,_), \
                        streamable_http_client(workload_url,http_client=workload_http) as (sr,sw,_):
                    async with ClientSession(hr,hw) as human_session, ClientSession(sr,sw) as service_session:
                        await human_session.initialize()
                        await service_session.initialize()
                        first=await call(human_session,"context_publish",{"project_id":project,
                            "summary":"TLS context","content":"pinned network revision"})
                        cid=first["context_id"]
                        await call(human_session,"context_publish",{"project_id":project,"context_id":cid,
                            "expected_version":1,"summary":"TLS context","content":"new network revision"})
                        pinned=await call(service_session,"context_get",{"project_id":project,"context_id":cid,"version":1})
                        test.assertEqual(pinned["content"],"pinned network revision")
                        handoff=await call(service_session,"handoff_create",{"project_id":project,
                            "summary":"TLS handoff","instructions":"Review the pinned revision",
                            "context_refs":[{"context_id":cid,"version":1}]})
                        read=await call(human_session,"handoff_get",{"project_id":project,"handoff_id":handoff["handoff_id"]})
                        test.assertEqual(read["context_refs"],[{"context_id":cid,"version":1}])
                        item=await call(service_session,"knowledge_publish",{"project_id":project,"namespace_id":private,
                            "title":"TLS private","content":"private network body","request_key":"native-tls-private"})
                        denied=await human_session.call_tool("knowledge_get",{"project_id":project,"namespace_id":private,
                            "knowledge_id":item["knowledge_id"]})
                        test.assertTrue(denied.isError)
                        shared_item=await call(service_session,"knowledge_publish",{"project_id":project,"namespace_id":shared,
                            "title":"TLS shared","content":"shared network body","request_key":"native-tls-shared"})
                        read=await call(human_session,"knowledge_get",{"project_id":project,"namespace_id":shared,
                            "knowledge_id":shared_item["knowledge_id"]})
                        test.assertEqual(read["content"],"shared network body")
                        with database.transaction() as conn:
                            conn.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id=%s AND user_id=%s",(project,service.user_id))
                        denied=await service_session.call_tool("context_get",{"project_id":project,"context_id":cid})
                        test.assertTrue(denied.isError)

                request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"context_publish","arguments":{}}}
                accept={"Accept":"application/json, text/event-stream"}
                for token,status in (("fixture-mismatch",403),("fixture-human",401),("unknown",401)):
                    response=await workload_http.post(workload_url,json=request,
                        headers={**accept,"Authorization":"Bearer "+token})
                    test.assertEqual(response.status_code,status)
                response=await workload_http.post(workload_url,json=request,
                    headers={**accept,"Authorization":"Bearer fixture-limited"})
                test.assertEqual(response.status_code,403)
                test.assertIn("context.write",response.headers["www-authenticate"])
                response=await human_http.post(human_url,json=request,
                    headers={**accept,"Authorization":"Bearer fixture-service-human-audience"})
                test.assertEqual(response.status_code,403)
                registry.set_enabled(fingerprint,False)
                response=await workload_http.post(workload_url,json=request,headers=accept)
                test.assertEqual(response.status_code,401)
            async with client("fixture-service",client_context("unregistered")) as unregistered:
                response=await unregistered.post(workload_url,json=request,headers=accept)
                test.assertEqual(response.status_code,401)
            async with client("fixture-service",client_context()) as no_certificate:
                with test.assertRaises(httpx.HTTPError):
                    await no_certificate.post(workload_url,json=request,headers={**accept,
                        "X-Client-Cert":fingerprint,"X-SSL-Client-Verify":"SUCCESS"})
            old=client_context("client")
            old.maximum_version=ssl.TLSVersion.TLSv1_2
            async with client("fixture-service",old) as obsolete:
                with test.assertRaises(httpx.HTTPError):
                    await obsolete.get(workload_url)
            async with client("fixture-human",ssl.create_default_context()) as untrusted:
                with test.assertRaises(httpx.HTTPError):
                    await untrusted.get(human_url)

    print("Native MCP real loopback TLS 1.3: separate human/workload SDK sessions, pinned exchange, OAuth and certificate denial, live revocation verified")
