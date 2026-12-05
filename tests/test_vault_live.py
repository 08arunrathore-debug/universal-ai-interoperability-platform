"""Opt-in temporary real Vault TLS/AppRole integration; no user Vault is contacted."""
import asyncio
import os
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
import unittest

import httpx
from platform_core.credential_broker import CredentialUnavailable
from platform_core.vault_provider import VaultKVProvider
from platform_core.vault_session import VaultAppRoleSession


@unittest.skipUnless(os.environ.get('UAIP_RUN_VAULT_TESTS')=='1','requires explicit local Vault binary; opt in')
class LiveVaultTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_tls_approle_renewal_kv_rotation_and_revocation(self):
        binary=Path(os.environ['UAIP_VAULT_BINARY'])
        if not binary.is_absolute() or not binary.is_file(): self.fail('absolute operator-provided Vault binary required')
        with tempfile.TemporaryDirectory(prefix='uaip-real-vault-') as directory:
            root=Path(directory); certificates=root/'tls'; certificates.mkdir(mode=0o700)
            listener=socket.socket(); listener.bind(('127.0.0.1',0)); port=listener.getsockname()[1]; listener.close()
            token='uaip-fixture-'+secrets.token_hex(24)
            process=await asyncio.create_subprocess_exec(str(binary),'server','-dev','-dev-tls',
                '-dev-tls-cert-dir='+str(certificates),'-dev-listen-address=127.0.0.1:'+str(port),
                '-dev-root-token-id='+token,env={'PATH':'/usr/bin:/bin','HOME':directory},
                stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
            try:
                ca=certificates/'vault-ca.pem'
                for _ in range(200):
                    if ca.exists(): break
                    if process.returncode is not None: self.fail('temporary Vault failed to start')
                    await asyncio.sleep(.05)
                self.assertTrue(ca.exists(),'temporary Vault TLS CA was not created')
                context=ssl.create_default_context(cafile=str(ca)); context.minimum_version=ssl.TLSVersion.TLSv1_2
                origin=f'https://127.0.0.1:{port}'
                async with httpx.AsyncClient(base_url=origin,verify=context,trust_env=False,timeout=3,
                                             headers={'X-Vault-Token':token}) as admin:
                    for _ in range(200):
                        try:
                            if (await admin.get('/v1/sys/health')).status_code==200: break
                        except httpx.HTTPError: pass
                        await asyncio.sleep(.05)
                    else: self.fail('temporary Vault did not become healthy')
                    async def write(path,value):
                        response=await admin.post('/v1/'+path,json=value)
                        self.assertIn(response.status_code,(200,204),'temporary Vault setup failed')
                        return response.json() if response.status_code==200 else None
                    await write('sys/auth/approle',{'type':'approle'})
                    await write('sys/policies/acl/uaip',{'policy':'path "secret/data/uaip/*" { capabilities = ["read"] }'})
                    await write('auth/approle/role/uaip',{'token_policies':['uaip'],'token_ttl':'8s','token_max_ttl':'24s','secret_id_ttl':'60s'})
                    role=(await admin.get('/v1/auth/approle/role/uaip/role-id')).json()['data']['role_id']
                    secret=(await write('auth/approle/role/uaip/secret-id',{}))['data']['secret_id']
                    await write('secret/data/uaip/github',{'data':{'token':'fixture-connector-token-version-one'}})
                    session=VaultAppRoleSession(origin,role,secret,allowed_networks=['127.0.0.1/32'],ssl_context=context)
                    provider=VaultKVProvider(origin,'secret',session=session,allowed_networks=['127.0.0.1/32'],ssl_context=context)
                    first=await provider.read('uaip/github'); grant=session._grant
                    self.assertEqual((first.secret,first.version),('fixture-connector-token-version-one',1))
                    await asyncio.sleep(6.2)
                    await write('secret/data/uaip/github',{'data':{'token':'fixture-connector-token-version-two'}})
                    second=await provider.read('uaip/github')
                    self.assertEqual((second.secret,second.version),('fixture-connector-token-version-two',2))
                    self.assertGreater(session._grant.generation,grant.generation)
                    await write('auth/token/revoke',{'token':session._grant.token})
                    with self.assertRaises(CredentialUnavailable): await provider.read('uaip/github')
                    replacement=(await write('auth/approle/role/uaip/secret-id',{}))['data']['secret_id']
                    session.replace_credentials(role,replacement)
                    self.assertEqual((await provider.read('uaip/github')).version,2)
                    with self.assertRaises(CredentialUnavailable): await provider.read('uaip/missing')
            finally:
                if process.returncode is None:
                    process.terminate()
                    try: await asyncio.wait_for(process.wait(),5)
                    except TimeoutError: process.kill(); await process.wait()
