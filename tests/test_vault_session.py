import asyncio
import json
import unittest
from unittest.mock import patch

import httpx
from platform_core.credential_broker import CredentialUnavailable
from platform_core.vault_provider import VaultKVProvider
from platform_core.vault_session import VaultAppRoleSession


class VaultSessionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.calls=[]; self.callback=None; self.fail=False; self.ttl=100; self.renewable=True
        def serve(request):
            self.calls.append(request)
            if self.callback: self.callback(request)
            if self.fail: return httpx.Response(403,json={'errors':['fixture-secret-error']})
            if request.url.path.endswith('/login') or request.url.path.endswith('/renew-self'):
                return httpx.Response(200,json={'auth':{'client_token':'fixture-vault-session-token',
                    'lease_duration':self.ttl,'renewable':self.renewable}})
            return httpx.Response(200,json={'data':{'data':{'token':'fixture-connector-secret'},
                'metadata':{'version':1,'destroyed':False,'deletion_time':''}}})
        self.transport=httpx.MockTransport(serve)
        self.session=VaultAppRoleSession('https://vault.example','fixture-role-identity','fixture-secret-identity',transport=self.transport)
        self.provider=VaultKVProvider('https://vault.example','secret',session=self.session,transport=self.transport)

    async def test_single_flight_login_renewal_and_expired_reauthentication(self):
        grants=await asyncio.gather(*(self.session.acquire() for _ in range(8)))
        self.assertEqual(len(self.calls),1)
        first=grants[0]; self.assertTrue(all(grant==first for grant in grants))
        with patch('platform_core.vault_session.time.monotonic',return_value=first.expires_at-20):
            second=await self.session.acquire()
        self.assertEqual(self.calls[-1].url.path,'/v1/auth/token/renew-self')
        self.assertEqual(self.calls[-1].headers['x-vault-token'],'fixture-vault-session-token')
        self.assertFalse(self.session.valid(first))
        with patch('platform_core.vault_session.time.monotonic',return_value=second.expires_at+1):
            await self.session.acquire()
        self.assertTrue(self.calls[-1].url.path.endswith('/login'))
        self.assertNotIn('fixture-vault-session-token',repr(first))
        self.assertNotIn('fixture-secret-identity',repr(self.session))

    async def test_rotation_during_login_or_secret_read_fails_closed(self):
        self.callback=lambda request:self.session.replace_credentials('rotated-role-identity','rotated-secret-identity')
        with self.assertRaises(CredentialUnavailable): await self.session.acquire()
        self.callback=None
        await self.session.acquire()
        self.callback=lambda request:self.session.replace_credentials('rotated-role-identity','rotated-secret-identity')
        with self.assertRaises(CredentialUnavailable): await self.provider.read('uaip/github')
        with self.assertRaises(ValueError): self.provider.replace_token('fixture-static-vault-token')
        with self.assertRaises(ValueError): VaultKVProvider('https://other.example','secret',session=self.session)

    async def test_failed_renewal_invalidates_cache_without_credential_disclosure(self):
        grant=await self.session.acquire(); self.fail=True
        with patch('platform_core.vault_session.time.monotonic',return_value=grant.expires_at-20):
            with self.assertRaises(CredentialUnavailable) as error: await self.session.acquire()
        self.assertFalse(self.session.valid(grant)); self.assertNotIn('fixture-secret',str(error.exception))
        self.assertEqual(len(self.calls),2)

    async def test_bad_lifetimes_nonrenewable_and_expired_read(self):
        for ttl in (True,0,-1,2592001):
            self.ttl=ttl
            with self.assertRaises(CredentialUnavailable): await self.session.acquire()
        self.ttl=100; self.renewable=False
        grant=await self.session.acquire()
        with patch('platform_core.vault_session.time.monotonic',return_value=grant.expires_at-20): await self.session.acquire()
        self.assertTrue(self.calls[-1].url.path.endswith('/login'))
        await self.provider.read('uaip/github')
        grant=self.session._grant
        def expire(request):
            self.session._grant=None; self.session._generation+=1
        self.callback=expire
        with self.assertRaises(CredentialUnavailable): await self.provider.read('uaip/github')
