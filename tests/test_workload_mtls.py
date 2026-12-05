import asyncio
import hashlib
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from urllib.parse import parse_qs

import httpx
import uvicorn

from platform_core.context_store import AccessDenied,ContextStore
from platform_core.enterprise_sso import build_app,load_settings
from platform_core.identity_map import IdentityMap
from platform_core.workload_identity import VerifiedPeer,WorkloadRegistry
from platform_core.workload_server import tls_config


class Stream(httpx.AsyncByteStream):
    def __init__(self,value): self.body=json.dumps(value).encode()
    async def __aiter__(self): yield self.body


@unittest.skipUnless(shutil.which('openssl'),'real mTLS test requires openssl')
class WorkloadMTLSTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup); self.root=Path(temporary.name)
        def openssl(*args):
            subprocess.run(['openssl',*args],cwd=self.root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=uaip-test-ca',
                '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout','ca.key','-out','ca.pem')
        for name,extension in [('server','extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1'),
                               ('client','extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://test.example/workload/worker')]:
            openssl('req','-newkey','rsa:2048','-nodes','-subj','/CN='+name,'-keyout',name+'.key','-out',name+'.csr')
            (self.root/(name+'.ext')).write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n'+extension+'\n')
            openssl('x509','-req','-days','1','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
                    '-extfile',name+'.ext','-out',name+'.pem')
        for file in self.root.iterdir(): file.chmod(0o600)
        database=self.root/'hub.sqlite'; database.touch(mode=0o600)
        self.store=ContextStore(database); identities=IdentityMap(self.store)
        self.store.provision_project('tenant','project'); self.store.set_membership('tenant','project','worker','writer')
        identities.provision('https://issuer.example','worker-subject','tenant','worker')
        identities.provision('https://issuer.example','other-subject','tenant','other')
        self.registry=WorkloadRegistry(self.store)
        der=ssl.PEM_cert_to_DER_cert((self.root/'client.pem').read_text())
        self.fingerprint=hashlib.sha256(der).hexdigest(); self.uri='spiffe://test.example/workload/worker'
        self.registry.provision(self.fingerprint,self.uri,'tenant','worker')
        config=self.root/'config.json'; config.touch(mode=0o600)
        config.write_text(json.dumps({'database_path':str(database),'resource_origin':'https://hub.example',
            'issuer':'https://issuer.example','audience':'hub','introspection_endpoint':'https://issuer.example/introspect',
            'client_id':'hub','client_secret_env':'UAIP_SSO_SECRET'}))
        settings=load_settings(config,environ={'UAIP_SSO_SECRET':'fixture-introspection-secret'})
        def introspect(request):
            token=parse_qs(request.content.decode()).get('token',[''])[0]
            return httpx.Response(200,stream=Stream({'active':True,'iss':'https://issuer.example',
                'sub':'other-subject' if token=='wrong-principal' else 'worker-subject','aud':'hub',
                'scope':'platform.access project.read','token_type':'Bearer','exp':time.time()+60}))
        self.settings=settings; self.transport=httpx.MockTransport(introspect)
        self.app=build_app(settings,transport=httpx.MockTransport(introspect),require_workloads=True)

    def context(self,certificate=True):
        context=ssl.create_default_context(cafile=str(self.root/'ca.pem'))
        if certificate: context.load_cert_chain(self.root/'client.pem',self.root/'client.key')
        return context

    async def test_real_tls_chain_oauth_binding_revocation_and_no_header_bypass(self):
        listener=socket.socket(); listener.bind(('127.0.0.1',0)); listener.listen(64)
        port=listener.getsockname()[1]
        config=tls_config(self.app,certificate=self.root/'server.pem',key=self.root/'server.key',client_ca=self.root/'ca.pem',port=port)
        self.assertEqual(config.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
        server=uvicorn.Server(config); task=asyncio.create_task(server.serve(sockets=[listener]))
        try:
            for _ in range(150):
                if server.started: break
                if task.done(): task.result()
                await asyncio.sleep(.02)
            self.assertTrue(server.started)
            async with httpx.AsyncClient(verify=self.context(),base_url=f'https://127.0.0.1:{port}',trust_env=False,timeout=5) as client:
                headers={'Authorization':'Bearer valid-workload-token'}
                self.assertEqual((await client.get('/v1/projects',headers=headers)).status_code,200)
                self.assertEqual((await client.get('/v1/projects',headers={'Authorization':'Bearer wrong-principal'})).status_code,403)
                self.registry.set_enabled(self.fingerprint,False)
                self.assertEqual((await client.get('/v1/projects',headers=headers)).status_code,401)
            loop=asyncio.get_running_loop(); previous=loop.get_exception_handler()
            def expected_handshake_failure(loop,context):
                error=context.get('exception')
                if isinstance(error,ssl.SSLError) and 'PEER_DID_NOT_RETURN_A_CERTIFICATE' in str(error): return
                if previous: previous(loop,context)
                else: loop.default_exception_handler(context)
            loop.set_exception_handler(expected_handshake_failure)
            async with httpx.AsyncClient(verify=self.context(False),base_url=f'https://127.0.0.1:{port}',trust_env=False,timeout=5) as client:
                with self.assertRaises(httpx.HTTPError): await client.get('/v1/projects')
            await asyncio.sleep(.02); loop.set_exception_handler(previous)
            self.registry.set_enabled(self.fingerprint,True)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),base_url='https://hub.example') as client:
                response=await client.get('/v1/projects',headers={'Authorization':'Bearer valid-workload-token',
                    'X-Client-Cert':(self.root/'client.pem').read_text().replace('\n',' '),'X-SSL-Client-Verify':'SUCCESS'})
                self.assertEqual(response.status_code,401)
        finally:
            if 'previous' in locals(): asyncio.get_running_loop().set_exception_handler(previous)
            server.should_exit=True
            await asyncio.wait_for(task,5); listener.close()

    async def test_registered_workload_cannot_use_the_bearer_only_listener(self):
        app=build_app(self.settings,transport=self.transport)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://hub.example') as client:
            response=await client.get('/v1/projects',headers={'Authorization':'Bearer valid-workload-token'})
            self.assertEqual(response.status_code,403)

    def test_registry_rejects_expired_wrong_uri_and_ambiguous_sans(self):
        now=time.time()
        for peer in (VerifiedPeer(self.fingerprint,(self.uri,),now-20,now-1),
                     VerifiedPeer(self.fingerprint,('spiffe://test.example/other',),now-1,now+20),
                     VerifiedPeer(self.fingerprint,(self.uri,self.uri),now-1,now+20)):
            with self.assertRaises(AccessDenied): self.registry.resolve(peer)
