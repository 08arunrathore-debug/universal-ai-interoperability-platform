import asyncio
from pathlib import Path
import tempfile
import unittest

from platform_core.access_policy import AccessPolicy
from platform_core.approved_actions import ApprovedActions
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.model_gateway import LocalModelTarget,ModelGateway,ModelRegistry
from platform_core.agent_registry import AgentRegistry
from platform_core.task_store import TaskStore
from platform_core.task_runner import LocalTaskRunner


class PolicyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'policy.sqlite')
        self.store.provision_project('tenant','project'); self.store.set_membership('tenant','project','writer','writer')
        self.store.set_membership('tenant','project','viewer','viewer')
        self.writer,self.viewer=Principal('tenant','writer'),Principal('tenant','viewer')
        self.context=self.store.publish(self.writer,'project','Internal','Protected content')
        self.policy=AccessPolicy(self.store)

    def configure(self,permissions=None,revision=0):
        self.policy.set_project('tenant','project',classification='confidential',
            permissions={'*':['viewer','writer']} if permissions is None else permissions,
            subject_types=['human'],expected_revision=revision)

    def test_clearance_subject_type_and_existing_role_are_all_required(self):
        self.configure()
        with self.assertRaises(AccessDenied): self.store.get(self.writer,'project',self.context['context_id'])
        self.policy.set_subject('tenant','writer',clearance='internal',subject_type='human')
        with self.assertRaises(AccessDenied): self.store.get(self.writer,'project',self.context['context_id'])
        self.policy.set_subject('tenant','writer',clearance='restricted',subject_type='service')
        with self.assertRaises(AccessDenied): self.store.get(self.writer,'project',self.context['context_id'])
        self.policy.set_subject('tenant','writer',clearance='confidential',subject_type='human')
        self.assertEqual(self.store.get(self.writer,'project',self.context['context_id'])['content'],'Protected content')
        self.policy.set_subject('tenant','viewer',clearance='restricted',subject_type='human')
        with self.assertRaises(AccessDenied): self.store.publish(self.viewer,'project','No elevation','Denied')

    def test_exact_operation_override_default_deny_and_compare_and_set(self):
        self.policy.set_subject('tenant','writer',clearance='confidential',subject_type='human')
        self.configure({'context.read':['writer']})
        self.store.get(self.writer,'project',self.context['context_id'])
        with self.assertRaises(AccessDenied): self.store.publish(self.writer,'project','Denied','Write')
        with self.assertRaises(Conflict): self.configure(revision=0)
        self.configure({'*':['writer'],'context.read':[]},revision=1)
        with self.assertRaises(AccessDenied): self.store.get(self.writer,'project',self.context['context_id'])
        self.store.publish(self.writer,'project','Allowed','Write')

    async def test_task_execution_permission_revocation_fences_late_generation(self):
        self.policy.set_subject('tenant','writer',clearance='confidential',subject_type='human'); self.configure()
        models=ModelRegistry(self.store); models.provision('tenant','project','local',LocalModelTarget('local:latest','a'*64))
        agents=AgentRegistry(models); agents.provision('tenant','project','planner','local',['plan']); tasks=TaskStore(agents)
        policy=self.policy
        class Client:
            async def complete(self,*args):
                policy.set_project('tenant','project',classification='confidential',
                    permissions={'*':['writer'],'task.execute':[]},subject_types=['human'],expected_revision=1)
                return {'text':'Late result','usage':None}
        runner=LocalTaskRunner(tasks,ModelGateway(models,client=Client()))
        task=tasks.submit(self.writer,'project','planner','Plan','task',['plan'],[]); identifier=task['envelope']['task_id']
        tasks.decide(self.writer,'project',identifier,True,expected_revision=1)
        result=await runner.run(self.writer,'project',identifier,expected_revision=2)
        self.assertEqual(result['envelope']['status'],'failed')
        self.assertEqual(result['result'],{'error_code':'authorization_revoked'})

    def test_project_and_tenant_boundaries_cannot_be_overridden_by_attributes(self):
        self.configure(); self.policy.set_subject('tenant','outsider',clearance='restricted',subject_type='human')
        with self.assertRaises(AccessDenied): self.store.get(Principal('tenant','outsider'),'project',self.context['context_id'])
        self.store.provision_project('other','project'); self.store.set_membership('other','project','writer','writer')
        self.policy.set_subject('other','writer',clearance='restricted',subject_type='human')
        self.assertEqual(self.store.list_latest(Principal('other','writer'),'project'),[])

    def test_rehire_does_not_restore_old_clearance_attributes(self):
        from platform_core.identity_map import IdentityMap
        from platform_core.deprovisioning import Deprovisioner
        identities=IdentityMap(self.store); identities.provision('https://issuer.example','subject','tenant','writer')
        self.policy.set_subject('tenant','writer',clearance='restricted',subject_type='human'); self.configure()
        lifecycle=Deprovisioner(identities,issuer='https://issuer.example',tenant_id='tenant')
        lifecycle.disable('subject',event_id='departure'); lifecycle.restore_user('writer')
        identities.restore('https://issuer.example','subject','tenant','writer')
        self.store.set_membership('tenant','project','writer','writer')
        with self.assertRaises(AccessDenied): self.store.get(self.writer,'project',self.context['context_id'])
        self.policy.set_subject('tenant','writer',clearance='confidential',subject_type='human')
        self.store.get(self.writer,'project',self.context['context_id'])
