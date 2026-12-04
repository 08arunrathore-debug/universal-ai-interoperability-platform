import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx

from platform_core.approved_actions import ApprovedActions
from platform_core.context_store import AccessDenied,ContextStore,Principal
from platform_core.deprovisioning import Deprovisioner
from platform_core.identity_map import IdentityMap,IdentityNotMapped
from platform_core.model_gateway import LocalModelTarget,ModelRegistry
from platform_core.agent_registry import AgentRegistry
from platform_core.project_admin import ProjectAdministration
from platform_core.scim_deprovisioning import create_scim_deprovisioning_app
from platform_core.task_store import TaskStore


class Handler:
    def validate(self,payload): pass
    async def execute(self,payload): return {'text':'result'}


class DeprovisioningTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'hub.sqlite'); self.identities=IdentityMap(self.store)
        for tenant in ('tenant','other'):
            self.store.provision_project(tenant,'project'); self.store.set_membership(tenant,'project','user','writer')
            self.identities.provision('https://issuer.example',tenant+'-subject',tenant,'user')
        self.identities.provision('https://other-issuer.example','alias','tenant','user')
        self.user=Principal('tenant','user'); self.admin=ProjectAdministration(self.store)
        self.admin.provision_administrator('tenant','user')
        models=ModelRegistry(self.store); models.provision('tenant','project','local',LocalModelTarget('local:latest','a'*64))
        agents=AgentRegistry(models); agents.provision('tenant','project','planner','local',['plan'])
        self.tasks=TaskStore(agents); self.actions=ApprovedActions(self.store,{('tenant','project','fixture'):Handler()})
        self.lifecycle=Deprovisioner(self.identities,issuer='https://issuer.example',tenant_id='tenant')

    def task(self,key,run=False):
        task=self.tasks.submit(self.user,'project','planner','Plan',key,['plan'],[])
        if run:
            self.tasks.decide(self.user,'project',task['envelope']['task_id'],True,expected_revision=1)
            return self.tasks.claim(self.user,'project',task['envelope']['task_id'],expected_revision=2)
        return task

    async def test_atomic_suspension_fences_aliases_memberships_tasks_actions_and_late_results(self):
        waiting=self.task('waiting'); running=self.task('running',True)
        action=self.actions.submit(self.user,'project','fixture',{},'action')
        result=self.lifecycle.disable('tenant-subject',event_id='event')
        self.assertEqual(result,{'aliases_revoked':2,'memberships_revoked':1,'tasks_fenced':2,'actions_fenced':1})
        self.assertEqual(self.lifecycle.disable('tenant-subject',event_id='event'),result)
        with self.assertRaises(IdentityNotMapped): self.identities.resolve('https://other-issuer.example','alias')
        self.assertEqual(self.identities.resolve('https://issuer.example','other-subject'),Principal('other','user'))
        with self.assertRaises(AccessDenied): self.admin.capabilities(self.user)
        with self.assertRaises(AccessDenied): self.store.set_membership('tenant','project','user','writer')
        with self.assertRaises(AccessDenied): self.identities.restore('https://issuer.example','tenant-subject','tenant','user')
        self.assertFalse(self.tasks.finish(self.user,'project',running['envelope']['task_id'],running['claim_token'],result={'text':'late'}))
        with self.store._connect() as db:
            states={row['task_id']:row['state'] for row in db.execute('SELECT task_id,state FROM task_costs')}
            self.assertEqual(states[waiting['envelope']['task_id']],'released')
            self.assertEqual(states[running['envelope']['task_id']],'unknown')
            self.assertEqual(db.execute('SELECT status FROM approved_actions WHERE action_id=?',(action['action_id'],)).fetchone()[0],'cancelled')
            self.assertEqual(db.execute("SELECT COUNT(*) FROM task_outbox WHERE status='cancelled'").fetchone()[0],2)
        # A cached principal remains blocked even if stale integration code
        # manages to reinsert a membership outside the public administration path.
        with self.store._connect() as db:
            db.execute("INSERT INTO memberships VALUES ('tenant','project','user','writer')")
        with self.assertRaises(AccessDenied): self.store.publish(self.user,'project','Denied','Cached principal')
        with self.store._connect() as db:
            db.execute("DELETE FROM memberships WHERE tenant_id='tenant' AND user_id='user'")
        self.assertTrue(self.lifecycle.restore_user('user'))
        self.assertFalse(self.lifecycle.get('tenant-subject')['active'])
        with self.assertRaises(AccessDenied): self.tasks.get(self.user,'project',waiting['envelope']['task_id'])

    async def test_running_action_deprovisioning_cannot_publish_or_resume_after_restore(self):
        action=self.actions.submit(self.user,'project','fixture',{},'action'); identifier=action['action_id']
        self.actions.decide(self.user,'project',identifier,True,expected_revision=1)
        async def execute(payload):
            self.lifecycle.disable('tenant-subject',event_id='while-running')
            self.lifecycle.restore_user('user')
            self.store.set_membership('tenant','project','user','writer')
            return {'text':'late'}
        self.actions.handlers[('tenant','project','fixture')].execute=execute
        result=await self.actions.run(self.user,'project',identifier,expected_revision=2)
        self.assertEqual((result['status'],result['result']),('unknown',None))

    def test_audit_failure_rolls_back_entire_suspension(self):
        task=self.task('rollback')
        with patch.object(self.store,'_audit',side_effect=RuntimeError('audit unavailable')):
            with self.assertRaises(RuntimeError): self.lifecycle.disable('tenant-subject',event_id='rollback')
        self.assertEqual(self.identities.resolve('https://issuer.example','tenant-subject'),self.user)
        self.assertEqual(self.tasks.get(self.user,'project',task['envelope']['task_id'])['envelope']['status'],'approval')
        self.assertTrue(self.admin.capabilities(self.user)['can_manage_projects'])

    async def test_scim_profile_authenticates_and_only_disables(self):
        credential='private-integration-fixture-token-123456'
        app=create_scim_deprovisioning_app(self.lifecycle,credential)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://scim.example') as client:
            path='/scim/v2/Users/tenant-subject'; headers={'Authorization':'Bearer '+credential}
            self.assertEqual((await client.get(path)).status_code,401)
            payload={'schemas':['urn:ietf:params:scim:api:messages:2.0:PatchOp'],'Operations':[{'op':'replace','path':'active','value':True}]}
            self.assertEqual((await client.patch(path,headers=headers,json=payload)).status_code,400)
            payload['Operations'][0]['value']=False
            response=await client.patch(path,headers=headers,json=payload)
            self.assertEqual(response.status_code,200); self.assertIs(response.json()['active'],False)
            self.assertFalse((await client.get(path,headers=headers)).json()['active'])
            self.assertEqual((await client.get('/scim/v2/Users/other-subject',headers=headers)).status_code,404)
