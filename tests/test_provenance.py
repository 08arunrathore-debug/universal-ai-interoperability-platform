import base64
import copy
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

from platform_core.agent_registry import AgentRegistry
from platform_core.approved_actions import ApprovedActions
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.model_gateway import LocalModelTarget,ModelRegistry
from platform_core.provenance import (AttestedHandler,ProvenanceRegistry,agent_descriptor,
    canonical,descriptor_hash,tool_descriptor)


class FixtureHandler:
    def __init__(self): self.route='fixed'; self.calls=[]
    def validate(self,payload): pass
    async def execute(self,payload): self.calls.append(payload); return {'ok':True}


class ProvenanceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'hub.sqlite')
        self.store.provision_project('tenant','project'); self.store.provision_project('other','project')
        self.store.set_membership('tenant','project','worker','writer'); self.worker=Principal('tenant','worker')
        self.private=Ed25519PrivateKey.generate()
        self.registry=ProvenanceRegistry(self.store,{'release':self.private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)})
        self.models=ModelRegistry(self.store); self.target=LocalModelTarget('local:latest','a'*64)
        self.models.provision('tenant','project','model',self.target)
        self.agents=AgentRegistry(self.models,provenance=self.registry)
        self.agents.provision('tenant','project','agent','model',['plan'])
        self.descriptor=agent_descriptor({'capabilities':['plan']},self.target)

    def signed(self,descriptor,*,kind='agent',subject='agent',**overrides):
        now=int(time.time())
        statement={'schema':'uaip.provenance.v1','tenant_id':'tenant','project_id':'project','kind':kind,
            'subject_id':subject,'descriptor_hash':descriptor_hash(descriptor),'source':'https://source.example/release/1',
            'artifact_digest':'a'*64,'issued_at':now-1,'expires_at':now+300,'key_id':'release',**overrides}
        return {'statement':statement,'signature':base64.b64encode(self.private.sign(canonical(statement))).decode()}

    def resolve(self):
        with self.store._connect() as db:
            return self.agents.resolve(db,self.worker,'project','agent',['plan'],write=True)

    async def test_agent_requires_current_signed_descriptor_and_live_trust(self):
        with self.assertRaises(AccessDenied): self.resolve()
        envelope=self.signed(self.descriptor); self.registry.admit(envelope)
        self.assertEqual(self.resolve()['agent_id'],'agent')
        with self.store._connect() as db:
            db.execute("UPDATE model_deployments SET digest=? WHERE tenant_id='tenant'",('b'*64,))
        with self.assertRaises(AccessDenied): self.resolve()
        with self.store._connect() as db:
            db.execute("UPDATE model_deployments SET digest=? WHERE tenant_id='tenant'",('a'*64,))
        self.registry.revoke_key('release')
        with self.assertRaises(AccessDenied): self.resolve()
        with self.assertRaises(AccessDenied): self.registry.admit(envelope)

    async def test_tampering_expiry_wrong_scope_and_untrusted_key_rejected(self):
        envelope=self.signed(self.descriptor)
        changed=copy.deepcopy(envelope); changed['statement']['tenant_id']='other'
        for item in (changed,self.signed(self.descriptor,expires_at=int(time.time())-1),
                     self.signed(self.descriptor,key_id='untrusted')):
            with self.assertRaises(AccessDenied): self.registry.admit(item)
        self.registry.admit(self.signed(self.descriptor,tenant_id='other'))
        with self.assertRaises(AccessDenied): self.resolve()
        self.registry.admit(envelope)
        with patch('platform_core.provenance.time.time',return_value=envelope['statement']['expires_at']):
            with self.assertRaises(AccessDenied): self.resolve()

    async def test_renewal_cannot_roll_back_and_audit_failure_rolls_back(self):
        first=self.signed(self.descriptor,issued_at=int(time.time())-10)
        self.registry.admit(first); self.registry.admit(first)
        second=self.signed(self.descriptor)
        self.registry.admit(second)
        with self.assertRaises(Conflict): self.registry.admit(first)
        with patch.object(self.store,'_audit',side_effect=RuntimeError('audit unavailable')):
            with self.assertRaises(RuntimeError): self.registry.revoke_key('release')
        self.resolve()

    async def test_approved_tool_checks_configuration_and_revocation_before_effect(self):
        handler=FixtureHandler(); configuration=lambda:{'route':handler.route}
        descriptor=tool_descriptor(handler,configuration())
        self.registry.admit(self.signed(descriptor,kind='tool',subject='tool'))
        wrapper=AttestedHandler(self.registry,'tenant','project','tool',handler,configuration)
        actions=ApprovedActions(self.store,{('tenant','project','tool'):wrapper})
        action=actions.submit(self.worker,'project','tool',{'message':'READY'},'one')
        actions.decide(self.worker,'project',action['action_id'],True,expected_revision=1)
        handler.route='changed'
        with self.assertRaises(AccessDenied): await actions.run(self.worker,'project',action['action_id'],expected_revision=2)
        self.assertEqual(handler.calls,[])
        handler.route='fixed'
        result=await actions.run(self.worker,'project',action['action_id'],expected_revision=2)
        self.assertEqual(result['status'],'completed'); self.assertEqual(len(handler.calls),1)
        next_action=actions.submit(self.worker,'project','tool',{'message':'NEXT'},'two')
        actions.decide(self.worker,'project',next_action['action_id'],True,expected_revision=1)
        self.registry.revoke_key('release')
        with self.assertRaises(AccessDenied): await actions.run(self.worker,'project',next_action['action_id'],expected_revision=2)
        self.assertEqual(len(handler.calls),1)

    async def test_revocation_during_inference_fences_result(self):
        from platform_core.model_gateway import ModelGateway
        from platform_core.task_store import TaskStore
        from platform_core.task_runner import LocalTaskRunner
        self.registry.admit(self.signed(self.descriptor))
        tasks=TaskStore(self.agents); registry=self.registry
        class Client:
            async def complete(self,*args):
                registry.revoke_key('release')
                return {'text':'Late result','usage':None}
        task=tasks.submit(self.worker,'project','agent','Plan','one',['plan'],[])
        identifier=task['envelope']['task_id']
        tasks.decide(self.worker,'project',identifier,True,expected_revision=1)
        result=await LocalTaskRunner(tasks,ModelGateway(self.models,client=Client())).run(
            self.worker,'project',identifier,expected_revision=2)
        self.assertEqual(result['result'],{'error_code':'authorization_revoked'})
