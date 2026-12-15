import asyncio
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from platform_core.egress import EgressDenied, EgressTransport


class EgressTests(unittest.IsolatedAsyncioTestCase):
    async def test_mixed_dns_metadata_and_embedded_addresses_denied(self):
        for addresses in [('8.8.8.8','169.254.169.254'), ('127.0.0.1',), ('::ffff:8.8.8.8',), ('2002:7f00:1::',), ()]:
            inner=AsyncMock(spec=httpx.AsyncBaseTransport)
            transport=EgressTransport('https://sink.example/only',resolver=AsyncMock(return_value=addresses),inner=inner)
            async with httpx.AsyncClient(transport=transport) as client:
                with self.assertRaises(EgressDenied): await client.post('https://sink.example/only',content='private')
            inner.handle_async_request.assert_not_called()

    async def test_exact_url_pinned_ip_host_and_tls_name(self):
        resolver=AsyncMock(return_value=('8.8.8.8',))
        calls=[]
        def receive(request):
            calls.append(request)
            self.assertEqual(request.url.host,'8.8.8.8')
            self.assertEqual(request.headers['host'],'sink.example:8443')
            self.assertEqual(request.extensions['sni_hostname'],'sink.example')
            return httpx.Response(200,json={'ok':True})
        transport=EgressTransport('https://sink.example:8443/only',resolver=resolver,inner=httpx.MockTransport(receive))
        async with httpx.AsyncClient(transport=transport,follow_redirects=False) as client:
            self.assertEqual((await client.post('https://sink.example:8443/only')).status_code,200)
            for url in ('https://sink.example:8443/other','https://elsewhere.example:8443/only','https://sink.example:8443/only?x=1'):
                with self.assertRaises(EgressDenied): await client.post(url)
        self.assertEqual(len(calls),1); resolver.assert_awaited_once()

    async def test_explicit_exact_query_remains_pinned(self):
        url="https://sink.example/only?group_by=project&group_by=line"
        with self.assertRaises(ValueError):
            EgressTransport(url)
        calls=[]
        def receive(request):
            calls.append(request)
            self.assertEqual(request.url.host,"8.8.8.8")
            self.assertEqual(request.url.params.get_list("group_by"),["project","line"])
            self.assertEqual(request.extensions["sni_hostname"],"sink.example")
            return httpx.Response(200)
        transport=EgressTransport(url,exact_query=True,resolver=AsyncMock(return_value=("8.8.8.8",)),
            inner=httpx.MockTransport(receive))
        async with httpx.AsyncClient(transport=transport) as client:
            self.assertEqual((await client.get(url)).status_code,200)
            for changed in (url+"&extra=1",url.replace("line","other"),"https://sink.example/only"):
                with self.assertRaises(EgressDenied):
                    await client.get(changed)
        self.assertEqual(len(calls),1)

    async def test_explicit_private_network_does_not_allow_metadata(self):
        for address,accepted in [('10.1.2.3',True),('8.8.8.8',False),('169.254.169.254',False)]:
            transport=EgressTransport('https://vault.example/secret',allowed_networks=['10.0.0.0/8'],
                resolver=AsyncMock(return_value=(address,)),inner=httpx.MockTransport(lambda request:httpx.Response(200)))
            async with httpx.AsyncClient(transport=transport) as client:
                if accepted: self.assertEqual((await client.get('https://vault.example/secret')).status_code,200)
                else:
                    with self.assertRaises(EgressDenied): await client.get('https://vault.example/secret')
        for url in ('http://localhost/x','http://10.1.2.3/x','https://u:p@sink.example/x'):
            with self.assertRaises(ValueError): EgressTransport(url,allow_loopback_http=True)

    @unittest.skipUnless(shutil.which('openssl'),'TLS test requires openssl')
    async def test_real_tls_preserves_hostname_verification_and_ignores_proxy(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                '-subj','/CN=sink.example','-addext','subjectAltName=DNS:sink.example',
                '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,digitalSignature,keyEncipherment',
                '-keyout',str(root/'key.pem'),'-out',str(root/'cert.pem')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(root/'cert.pem',root/'key.pem')
            received=[]
            async def serve(reader,writer):
                try:
                    received.append(await reader.readuntil(b'\r\n\r\n'))
                    writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK')
                    await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()
            server=await asyncio.start_server(serve,'127.0.0.1',0,ssl=server_context)
            port=server.sockets[0].getsockname()[1]
            try:
                context=ssl.create_default_context(cafile=str(root/'cert.pem'))
                context.minimum_version=ssl.TLSVersion.TLSv1_2
                for host,accepted in [('sink.example',True),('wrong.example',False)]:
                    url=f'https://{host}:{port}/only'
                    transport=EgressTransport(url,allowed_networks=['127.0.0.1/32'],
                        resolver=AsyncMock(return_value=('127.0.0.1',)),
                        ssl_context=context)
                    with patch.dict('os.environ',{'HTTPS_PROXY':'http://127.0.0.1:1'}):
                        async with httpx.AsyncClient(transport=transport,trust_env=False,timeout=3) as client:
                            if accepted: self.assertEqual((await client.get(url)).text,'OK')
                            else:
                                with self.assertRaises(httpx.ConnectError): await client.get(url)
                self.assertEqual(len(received),1)
                self.assertIn(f'Host: sink.example:{port}'.encode(),received[0])
            finally:
                server.close(); await server.wait_closed()
