import json
from pathlib import Path
import tempfile
import time
import unittest
from urllib.parse import parse_qs

import httpx
from platform_core.approved_actions import ApprovedActions
from platform_core.connectors import GitHubConnector
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.credential_broker import ActionExecution,BrokeredConnector,CredentialBroker,CredentialMaterial,CredentialUnavailable
from platform_core.oauth_exchange import ExchangeTarget,OAuthExchangeProvider,SubjectCredential


class OAuthExchangeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'hub.sqlite')
        self.store.provision_project('tenant','project'); self.store.set_membership('tenant','project','user','writer')
        self.user=Principal('tenant','user'); self.calls=[]; self.effects=[]; self.callback=None; self.response_changes={}
        self.subject=SubjectCredential(self.user,CredentialMaterial('fixture-private-subject-token',1,time.monotonic()+120))
        async def source(principal,reference):
            self.assertEqual(principal,self.user); self.assertEqual(reference,'subject-reference')
            return self.subject
        def exchange(request):
            self.calls.append(request)
            if self.callback: self.callback()
            return httpx.Response(200,json={'access_token':'fixture-exchanged-access-token',
                'issued_token_type':'urn:ietf:params:oauth:token-type:access_token','token_type':'Bearer',
                'expires_in':60,'scope':'issues.write',**self.response_changes})
        self.provider=OAuthExchangeProvider('https://issuer.example/exchange','worker','fixture-client-private-secret',
            {'github':ExchangeTarget('https://api.github.com',('issues.write',),'subject-reference')},
            source,transport=httpx.MockTransport(exchange))
        self.broker=CredentialBroker(self.store,{'exchange':self.provider})
        self.broker.provision('tenant','project','github','github.create','exchange','github')
        def github(request): self.effects.append(request); return httpx.Response(201,json={'number':1})
        handler=BrokeredConnector(self.broker,'github',GitHubConnector.validate,
            lambda token:GitHubConnector('owner/repo',token,transport=httpx.MockTransport(github)))
        self.actions=ApprovedActions(self.store,{('tenant','project','github.create'):handler})

    def submit(self,key):
        return self.actions.submit(self.user,'project','github.create',{'operation':'create_issue','title':'Reviewed','body':'Details'},key)

    async def run_action(self,key):
        action=self.submit(key); self.actions.decide(self.user,'project',action['action_id'],True,expected_revision=1)
        return await self.actions.run(self.user,'project',action['action_id'],expected_revision=2)

    async def test_approval_bound_exchange_fixed_destination_scope_and_no_persistence(self):
        action=self.submit('one')
        with self.assertRaises(Conflict): await self.actions.run(self.user,'project',action['action_id'],expected_revision=1)
        self.assertEqual(self.calls,[])
        self.assertEqual((await self.run_action('one'))['status'],'completed')
        body=parse_qs(self.calls[0].content.decode())
        self.assertEqual(body['audience'],['https://api.github.com']); self.assertEqual(body['scope'],['issues.write'])
        self.assertEqual(body['subject_token'],['fixture-private-subject-token'])
        self.assertEqual(body['grant_type'],['urn:ietf:params:oauth:grant-type:token-exchange'])
        self.assertEqual(self.effects[0].headers['authorization'],'Bearer fixture-exchanged-access-token')
        contents=Path(self.store.path).read_bytes()
        for secret in (b'fixture-private-subject-token',b'fixture-exchanged-access-token',b'fixture-client-private-secret'):
            self.assertNotIn(secret,contents)
        with self.assertRaises(AccessDenied): await self.provider.read('github')

    async def test_wrong_subject_or_expired_source_prevents_exchange(self):
        for index,subject in enumerate((SubjectCredential(Principal('other','user'),self.subject.material),
            SubjectCredential(self.user,CredentialMaterial('fixture-private-subject-token',1,time.monotonic()-1)))):
            self.subject=subject
            with self.assertRaises(CredentialUnavailable): await self.run_action(str(index))
        self.assertEqual(self.calls,[]); self.assertEqual(self.effects,[])

    async def test_unsafe_responses_and_rotation_never_reach_connector(self):
        for index,changes in enumerate(({'expires_in':0},{'expires_in':True},{'scope':'issues.write admin'},
            {'scope':'issues.write issues.write'},{'token_type':'N_A'},
            {'issued_token_type':'urn:ietf:params:oauth:token-type:refresh_token'}, {'refresh_token':'fixture-refresh-token'})):
            self.response_changes=changes
            with self.assertRaises(CredentialUnavailable): await self.run_action('bad-'+str(index))
        self.response_changes={}; self.callback=lambda:self.provider.replace_client_secret('rotated-client-private-secret')
        with self.assertRaises(CredentialUnavailable): await self.run_action('rotation')
        self.assertEqual(self.effects,[])

    async def test_binding_rotation_during_exchange_fences_minted_token(self):
        self.callback=lambda:self.broker.rotate('tenant','project','github',reference='github',enabled=False,expected_revision=1)
        with self.assertRaises(AccessDenied): await self.run_action('rotated-binding')
        self.assertEqual(len(self.calls),1); self.assertEqual(self.effects,[])

    async def test_introspected_subject_source_rechecks_mapping_and_claim_expiry(self):
        from platform_core.identity_map import IdentityMap,IdentityNotMapped
        from platform_core.oauth_exchange import VerifiedSubjectSource
        from platform_core.token_verifier import IntrospectionConfig,TokenVerifier
        identities=IdentityMap(self.store); identities.provision('https://issuer.example','subject','tenant','user')
        claims={'active':True,'iss':'https://issuer.example','sub':'subject','aud':'hub','scope':'platform.access',
                'token_type':'Bearer','exp':time.time()+20}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self): yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint='https://issuer.example/introspect',client_id='hub',
            client_secret='fixture-private-client-secret',issuer='https://issuer.example',audience='hub',required_scope='platform.access'),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        async def resolver(principal,reference): return self.subject.material
        source=VerifiedSubjectSource(verifier,identities,resolver)
        subject=await source(self.user,'subject-reference')
        self.assertLessEqual(subject.material.expires_at,time.monotonic()+20)
        with self.assertRaises(AccessDenied): await source(Principal('other','user'),'subject-reference')
        identities.revoke('https://issuer.example','subject')
        with self.assertRaises(IdentityNotMapped): await source(self.user,'subject-reference')
