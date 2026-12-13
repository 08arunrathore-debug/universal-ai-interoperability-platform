"""Opt-in temporary real Vault TLS/AppRole integration; no user Vault is contacted."""
import asyncio
import os
import unittest

from platform_core.credential_broker import CredentialUnavailable
from vault_live_fixture import temporary_vault


@unittest.skipUnless(os.environ.get('UAIP_RUN_VAULT_TESTS')=='1','requires explicit local Vault binary; opt in')
class LiveVaultTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_tls_approle_renewal_kv_rotation_and_revocation(self):
        async with temporary_vault(self) as (write,role,session,provider):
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
