import json
import os
from pathlib import Path
import tempfile
import time
import unittest

import httpx

from platform_core.context_store import ContextStore
from platform_core.enterprise_sso import ConfigurationError, build_app, load_settings
from platform_core.identity_map import IdentityMap


class Stream(httpx.AsyncByteStream):
    def __init__(self,value): self.body=json.dumps(value).encode()
    async def __aiter__(self): yield self.body


class EnterpriseSSOTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name); self.database=self.root/'hub.sqlite'; self.database.touch(mode=0o600)
        self.store=ContextStore(self.database); self.identities=IdentityMap(self.store)
        self.store.provision_project('enterprise','project'); self.store.set_membership('enterprise','project','user','writer')
        self.identities.provision('https://issuer.example/realms/company','subject','enterprise','user')
        self.value={'database_path':str(self.database),'resource_origin':'https://hub.example',
            'issuer':'https://issuer.example/realms/company','audience':'enterprise-hub',
            'introspection_endpoint':'https://issuer.example/realms/company/introspect','client_id':'hub-resource',
            'client_secret_env':'UAIP_SSO_CLIENT_SECRET'}
        self.path=self.root/'enterprise.json'; self.path.touch(mode=0o600)
        self.environment={'UAIP_SSO_CLIENT_SECRET':'fixture-private-client-secret'}

    def settings(self,value=None):
        self.path.write_text(json.dumps(self.value if value is None else value))
        return load_settings(self.path,environ=self.environment)

    async def test_real_configuration_path_authenticates_maps_and_revokes(self):
        active=True; calls=[]
        def introspect(request):
            calls.append(request)
            return httpx.Response(200,stream=Stream({'active':active,'iss':self.value['issuer'],'sub':'subject',
                'aud':'enterprise-hub','token_type':'Bearer','scope':'platform.access project.read','exp':time.time()+60}))
        settings=self.settings(); self.assertNotIn(self.environment['UAIP_SSO_CLIENT_SECRET'],repr(settings))
        app=build_app(settings,transport=httpx.MockTransport(introspect))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://hub.example') as client:
            headers={'Authorization':'Bearer fixture-access-token'}
            response=await client.get('/v1/projects',headers=headers)
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()['items'],[{'project_id':'project','role':'writer'}])
            self.identities.revoke(self.value['issuer'],'subject')
            self.assertEqual((await client.get('/v1/projects',headers=headers)).status_code,403)
            self.assertEqual((await client.get('/setup',headers={'Host':'attacker.invalid'})).status_code,400)
        self.assertEqual(len(calls),2)
        self.assertNotIn('fixture-access-token',self.path.read_text())

    def test_configuration_rejects_insecure_urls_unknown_fields_and_implicit_secrets(self):
        for change in ({'issuer':'http://issuer.example'}, {'introspection_endpoint':'http://127.0.0.1/introspect'},
                       {'resource_origin':'https://hub.example/path'}, {'client_secret':'literal-secret'},
                       {'client_secret_env':'HOME'}, {'port':True}, {'enable_local_models':'yes'}):
            with self.subTest(change=change), self.assertRaises(ConfigurationError): self.settings({**self.value,**change})
        self.path.write_text(json.dumps(self.value))
        with self.assertRaises(ConfigurationError): load_settings(self.path,environ={})
        self.path.write_text('{"issuer":"x","issuer":"y"}')
        with self.assertRaises(ConfigurationError): load_settings(self.path,environ=self.environment)

    def test_files_must_be_existing_private_regular_files_and_schema_explicit(self):
        self.settings(); self.path.chmod(0o644)
        with self.assertRaises(ConfigurationError): load_settings(self.path,environ=self.environment)
        self.path.chmod(0o600); self.database.chmod(0o644)
        with self.assertRaises(ConfigurationError): load_settings(self.path,environ=self.environment)
        self.database.chmod(0o600)
        other=self.root/'uninitialized.sqlite'; other.touch(mode=0o600)
        settings=self.settings({**self.value,'database_path':str(other)})
        with self.assertRaises(ConfigurationError): build_app(settings)
        self.assertEqual(other.stat().st_size,0)

    async def test_mounted_lifecycle_profile_fences_an_already_issued_token(self):
        environment={**self.environment,'UAIP_SCIM_SECRET':'private-scim-integration-fixture-123456'}
        value={**self.value,'deprovision_tenant':'enterprise','deprovision_secret_env':'UAIP_SCIM_SECRET'}
        self.path.write_text(json.dumps(value))
        settings=load_settings(self.path,environ=environment)
        def introspect(request):
            return httpx.Response(200,stream=Stream({'active':True,'iss':self.value['issuer'],'sub':'subject',
                'aud':'enterprise-hub','token_type':'Bearer','scope':'platform.access project.read','exp':time.time()+60}))
        app=build_app(settings,transport=httpx.MockTransport(introspect))
        self.assertNotIn(environment['UAIP_SCIM_SECRET'],repr(settings))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://hub.example') as client:
            token={'Authorization':'Bearer already-issued-token'}
            self.assertEqual((await client.get('/v1/projects',headers=token)).status_code,200)
            response=await client.patch('/identity-lifecycle/scim/v2/Users/subject',
                headers={'Authorization':'Bearer '+environment['UAIP_SCIM_SECRET'],'X-Request-ID':'enterprise-departure'},
                json={'schemas':['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
                      'Operations':[{'op':'replace','value':{'active':False}}]})
            self.assertEqual(response.status_code,200); self.assertFalse(response.json()['active'])
            self.assertEqual((await client.get('/v1/projects',headers=token)).status_code,403)
