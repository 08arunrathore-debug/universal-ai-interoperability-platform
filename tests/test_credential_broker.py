import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx

from platform_core.approved_actions import ApprovedActions
from platform_core.connectors import GitHubConnector
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.credential_broker import ActionExecution,BrokeredConnector,CredentialBroker,CredentialUnavailable
from platform_core.vault_provider import VaultKVProvider


class BrokerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'broker.sqlite')
        self.store.provision_project('tenant','project'); self.store.set_membership('tenant','project','user','writer')
        self.user=Principal('tenant','user'); self.version=1; self.vault_calls=[]; self.effects=[]; self.callback=None
        def vault(request):
            self.vault_calls.append(request)
            if self.callback: self.callback()
            return httpx.Response(200,json={'data':{'data':{'token':'fixture-github-secret-version-'+str(self.version)},
                'metadata':{'version':self.version,'destroyed':False,'deletion_time':''}}})
        def github(request):
            self.effects.append(request)
            return httpx.Response(201,json={'number':len(self.effects)})
        self.provider=VaultKVProvider('https://vault.example','secret','fixture-vault-access-token',transport=httpx.MockTransport(vault))
        self.broker=CredentialBroker(self.store,{'vault':self.provider})
        self.broker.provision('tenant','project','github','github.create','vault','uaip/github')
        self.handler=BrokeredConnector(self.broker,'github',GitHubConnector.validate,
            lambda token:GitHubConnector('owner/repo',token,transport=httpx.MockTransport(github)))
        self.actions=ApprovedActions(self.store,{('tenant','project','github.create'):self.handler})

    def submit(self,key='request'):
        return self.actions.submit(self.user,'project','github.create',{'operation':'create_issue','title':'Reviewed','body':'Details'},key)

    async def run_action(self,key='request'):
        action=self.submit(key); self.actions.decide(self.user,'project',action['action_id'],True,expected_revision=1)
        return await self.actions.run(self.user,'project',action['action_id'],expected_revision=2)

    async def test_approved_action_only_fetches_fresh_vault_version_without_persistence(self):
        action=self.submit()
        with self.assertRaises(Conflict): await self.actions.run(self.user,'project',action['action_id'],expected_revision=1)
        self.assertEqual(self.vault_calls,[])
        first=await self.run_action(); self.version=2; second=await self.run_action('second')
        self.assertEqual((first['status'],second['status']),('completed','completed'))
        self.assertEqual([request.headers['authorization'] for request in self.effects],
                         ['Bearer fixture-github-secret-version-1','Bearer fixture-github-secret-version-2'])
        self.assertTrue(all(str(request.url)=='https://vault.example/v1/secret/data/uaip/github' for request in self.vault_calls))
        self.assertNotIn('fixture-vault-access-token',repr(self.provider))
        contents=Path(self.store.path).read_bytes()
        self.assertNotIn(b'fixture-github-secret',contents); self.assertNotIn(b'fixture-vault-access-token',contents)

    async def test_rotation_during_fetch_fails_before_external_effect(self):
        self.callback=lambda:self.broker.rotate('tenant','project','github',reference='uaip/rotated',enabled=False,expected_revision=1)
        with self.assertRaises(AccessDenied): await self.run_action()
        self.assertEqual(self.effects,[])
        action=self.submit(); self.assertEqual(action['status'],'unknown')
        with self.assertRaises(Conflict):
            self.broker.rotate('tenant','project','github',reference='uaip/rotated',enabled=True,expected_revision=1)

    async def test_queued_forged_context_and_stale_authorization_are_denied(self):
        action=self.submit(); execution=ActionExecution(self.user,'project',action['action_id'],1,action['payload_hash'])
        with self.assertRaises(AccessDenied): await self.broker.acquire(execution,'github')
        self.assertEqual(self.vault_calls,[])
        self.actions.decide(self.user,'project',action['action_id'],True,expected_revision=1)
        self.store.set_membership('tenant','project','user',None)
        with self.assertRaises(AccessDenied): await self.actions.run(self.user,'project',action['action_id'],expected_revision=2)
        self.assertEqual(self.effects,[])

    async def test_vault_rejects_bad_versions_redirects_paths_and_token_rotation(self):
        for body in ({'data':{'data':{'token':'fixture-secret-token'},'metadata':{'version':True,'destroyed':False}}},
                     {'data':{'data':{'token':'fixture-secret-token'},'metadata':{'version':1,'destroyed':True}}}):
            provider=VaultKVProvider('https://vault.example','secret','fixture-vault-access-token',
                transport=httpx.MockTransport(lambda request:httpx.Response(200,json=body)))
            with self.assertRaises(CredentialUnavailable): await provider.read('uaip/github')
        for reference in ('elsewhere/github','uaip/../github','uaip/%2e%2e/github'):
            with self.assertRaises((CredentialUnavailable,ValueError)): await self.provider.read(reference)
        self.callback=lambda:self.provider.replace_token('rotated-vault-access-token')
        with self.assertRaises(CredentialUnavailable): await self.provider.read('uaip/github')

    async def test_underlying_credential_expiry_and_delayed_revalidation_are_denied(self):
        import time
        from types import SimpleNamespace
        from unittest.mock import AsyncMock,Mock
        from platform_core.credential_broker import CredentialMaterial,CredentialLease
        self.provider.read=AsyncMock(return_value=CredentialMaterial('fixture-expired-connector-token',1,time.monotonic()-1))
        with self.assertRaises(AccessDenied): await self.run_action()
        self.assertEqual(self.effects,[])
        for deadline in (True,float('inf'),float('nan')):
            with self.assertRaises(ValueError): CredentialMaterial('fixture-connector-token',1,deadline)
        material=CredentialMaterial('fixture-connector-token',1)
        lease=CredentialLease(material,'github',1,20)
        execution=ActionExecution(self.user,'project','delayed',3,'a'*64)
        clock=Mock(side_effect=[10,40])
        with patch('platform_core.credential_broker.time',SimpleNamespace(monotonic=clock)):
            with self.assertRaises(AccessDenied): await self.broker.revalidate(execution,lease)
        self.assertEqual(clock.call_count,2)

    async def test_json_escaped_credential_echo_is_rejected_before_persistence(self):
        from unittest.mock import AsyncMock
        from platform_core.credential_broker import CredentialMaterial
        secret='fixture-private-"quoted\\credential'
        self.provider.read=AsyncMock(return_value=CredentialMaterial(secret,1))
        class Echo:
            def validate(self,payload): pass
            async def execute(self,payload): return {'text':secret}
        self.handler.factory=lambda token:Echo()
        with self.assertRaises(CredentialUnavailable): await self.run_action('escaped-echo')
        self.assertNotIn(secret.encode(),Path(self.store.path).read_bytes())
        self.assertNotIn(json.dumps(secret)[1:-1].encode(),Path(self.store.path).read_bytes())
