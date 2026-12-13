"""Integrated local control-plane acceptance with explicit fixture model/effects."""
import base64
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

from platform_core.access_policy import AccessPolicy
from platform_core.agent_registry import AgentRegistry
from platform_core.approved_actions import ApprovedActions
from platform_core.connectors import GitHubConnector
from platform_core.content_policy import ContentRejected, check_content
from platform_core.context_store import AccessDenied,ContextStore,Principal
from platform_core.credential_broker import CredentialBroker,BrokeredConnector
from platform_core.deprovisioning import Deprovisioner
from platform_core.dlp_policy import ProjectDLP
from platform_core.identity_map import IdentityMap
from platform_core.model_gateway import LocalModelTarget,ModelRegistry,ModelGateway
from platform_core.provenance import ProvenanceRegistry,AttestedHandler,canonical,descriptor_hash,agent_descriptor,tool_descriptor
from platform_core.recovery import backup,restore
from platform_core.task_runner import LocalTaskRunner
from platform_core.task_store import TaskStore
from platform_core.vault_provider import VaultKVProvider
from platform_core.vault_session import VaultAppRoleSession


class Phase3LocalAcceptance(unittest.IsolatedAsyncioTestCase):
    async def test_reviewed_workflow_revocation_and_quarantined_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); database=root/'hub.sqlite'; database.touch(mode=0o600)
            store=ContextStore(database); store.provision_project('tenant','project')
            store.set_membership('tenant','project','worker','writer'); worker=Principal('tenant','worker')
            identities=IdentityMap(store); identities.provision('https://issuer.example','subject','tenant','worker')
            policy=AccessPolicy(store)
            policy.set_subject('tenant','worker',clearance='confidential',subject_type='human')
            policy.set_project('tenant','project',classification='confidential',permissions={'*':['writer']},
                               subject_types=['human'],expected_revision=0)
            ProjectDLP(store).configure('tenant','project',personal_data=True,expected_revision=0)
            with self.assertRaises(ContentRejected): store.publish(worker,'project','Rejected','123-45-6789')
            models=ModelRegistry(store); target=LocalModelTarget('local:latest','a'*64)
            models.provision('tenant','project','model',target)
            key=Ed25519PrivateKey.generate()
            provenance=ProvenanceRegistry(store,{'local-release':key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)})
            def admit(kind,subject,descriptor):
                now=int(time.time())
                statement={'schema':'uaip.provenance.v1','tenant_id':'tenant','project_id':'project','kind':kind,
                    'subject_id':subject,'descriptor_hash':descriptor_hash(descriptor),'source':'https://source.example/fixture',
                    'artifact_digest':'a'*64,'issued_at':now-1,'expires_at':now+300,'key_id':'local-release'}
                provenance.admit({'statement':statement,'signature':base64.b64encode(key.sign(canonical(statement))).decode()})
            agents=AgentRegistry(models,provenance=provenance); agents.provision('tenant','project','planner','model',['plan'])
            admit('agent','planner',agent_descriptor({'capabilities':['plan']},target))
            tasks=TaskStore(agents)
            class Model:
                async def complete(self,*args): return {'text':'Reviewed issue plan','usage':None}
            task=tasks.submit(worker,'project','planner','Prepare an issue plan','plan',['plan'],[])
            identifier=task['envelope']['task_id']; tasks.decide(worker,'project',identifier,True,expected_revision=1)
            # A valid random UUID can contain a Luhn-valid numeric substring.
            # Reproduce the intermittent DLP failure deterministically.
            collision=UUID('44a7d1d1-7cf5-4017-9436-6984e3b44cfd')
            clean=UUID('abcdefab-cdef-4abc-8def-abcdefabcdef')
            with self.assertRaisesRegex(ContentRejected,'payment-card'):
                check_content(str(collision),personal_data=True)
            check_content(str(clean),personal_data=True)
            with patch('platform_core.model_gateway.uuid4',side_effect=[collision,clean]) as identifiers:
                result=await LocalTaskRunner(tasks,ModelGateway(models,client=Model())).run(worker,'project',identifier,expected_revision=2)
            self.assertEqual(identifiers.call_count,2)
            self.assertEqual(result['envelope']['status'],'completed',result['result'])
            self.assertEqual(result['result']['completion_id'],str(clean))
            def vault(request):
                if request.url.path.endswith('/login'):
                    return httpx.Response(200,json={'auth':{'client_token':'fixture-private-vault-token','lease_duration':100,'renewable':True}})
                return httpx.Response(200,json={'data':{'data':{'token':'fixture-private-connector-token'},
                    'metadata':{'version':1,'destroyed':False,'deletion_time':''}}})
            session=VaultAppRoleSession('https://vault.example','fixture-private-role-id','fixture-private-secret-id',transport=httpx.MockTransport(vault))
            provider=VaultKVProvider('https://vault.example','secret',session=session,transport=httpx.MockTransport(vault))
            broker=CredentialBroker(store,{'vault':provider})
            broker.provision('tenant','project','issue','github.create','vault','uaip/github')
            effects=[]
            def github(request): effects.append(request); return httpx.Response(201,json={'number':7})
            handler=BrokeredConnector(broker,'issue',GitHubConnector.validate,
                lambda token:GitHubConnector('owner/repo',token,transport=httpx.MockTransport(github)))
            configuration=lambda:{'repository':'owner/repo','binding':'issue','kind':'github.create'}
            admit('tool','issue',tool_descriptor(handler,configuration()))
            actions=ApprovedActions(store,{('tenant','project','github.create'):
                AttestedHandler(provenance,'tenant','project','issue',handler,configuration)})
            action=actions.submit(worker,'project','github.create',{'operation':'create_issue','title':'Reviewed',
                'body':result['result']['text']},'issue')
            self.assertEqual(effects,[])
            actions.decide(worker,'project',action['action_id'],True,expected_revision=1)
            self.assertEqual((await actions.run(worker,'project',action['action_id'],expected_revision=2))['status'],'completed')
            self.assertEqual(len(effects),1)
            for secret in (b'fixture-private-vault-token',b'fixture-private-connector-token',b'fixture-private-secret-id'):
                self.assertNotIn(secret,database.read_bytes())
            Deprovisioner(identities,issuer='https://issuer.example',tenant_id='tenant').disable('subject',event_id='departure')
            with self.assertRaises(AccessDenied): tasks.list(worker,'project')
            sealed=root/'backup.enc'; restored=root/'recovered.sqlite'
            backup(database,sealed,b'k'*32); restore(sealed,restored,b'k'*32)
            recovered=ContextStore(restored)
            with self.assertRaises(AccessDenied): recovered.publish(worker,'project','Denied','Old principal')
            with recovered._connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM provenance_statements').fetchone()[0],0)
                self.assertEqual(db.execute('SELECT enabled FROM credential_bindings').fetchone()[0],0)
