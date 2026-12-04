import asyncio
from pathlib import Path
import tempfile
import unittest

from platform_core.approved_actions import ApprovedActions
from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal


class Handler:
    def __init__(self): self.calls = 0; self.callback = None
    def validate(self, payload):
        if set(payload) != {'text'} or not isinstance(payload['text'],str):
            raise ValueError('invalid payload')
    async def execute(self,payload):
        self.calls += 1
        if self.callback: await self.callback()
        return {'output':payload['text']}


class ActionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / 'actions.sqlite')
        self.store.provision_project('tenant','project')
        self.store.set_membership('tenant','project','writer','writer')
        self.store.set_membership('tenant','project','viewer','viewer')
        self.writer, self.viewer = Principal('tenant','writer'), Principal('tenant','viewer')
        self.handler = Handler()
        self.actions = ApprovedActions(self.store,{('tenant','project','test'):self.handler})

    def submit(self):
        return self.actions.submit(self.writer,'project','test',{'text':'READY'},'request')

    def approve(self, action):
        return self.actions.decide(self.writer,'project',action['action_id'],True,expected_revision=1)

    async def test_payload_bound_approval_and_exactly_once_claim(self):
        action = self.submit(); identifier = action['action_id']
        self.assertEqual(self.submit(),action)
        with self.assertRaises(Conflict):
            self.actions.submit(self.writer,'project','test',{'text':'changed'},'request')
        with self.assertRaises(Conflict):
            await self.actions.run(self.writer,'project',identifier,expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.actions.decide(self.viewer,'project',identifier,True,expected_revision=1)
        self.approve(action)
        result = await self.actions.run(self.writer,'project',identifier,expected_revision=2)
        self.assertEqual(result['result'],{'output':'READY'})
        self.assertEqual(result['status'],'completed')
        with self.assertRaises(Conflict):
            await self.actions.run(self.writer,'project',identifier,expected_revision=4)
        self.assertEqual(self.handler.calls,1)

    async def test_revocation_and_recovery_fence_late_results(self):
        action = self.submit(); self.approve(action); identifier = action['action_id']
        async def recover():
            self.actions.recover(self.writer,'project',identifier,expected_revision=3)
        self.handler.callback = recover
        result = await self.actions.run(self.writer,'project',identifier,expected_revision=2)
        self.assertEqual((result['status'],result['result']),('unknown',None))

    async def test_interruption_is_unknown_and_not_retried(self):
        action = self.submit(); self.approve(action); identifier = action['action_id']
        async def interrupt(): raise asyncio.CancelledError()
        self.handler.callback = interrupt
        with self.assertRaises(asyncio.CancelledError):
            await self.actions.run(self.writer,'project',identifier,expected_revision=2)
        self.assertEqual(self.actions.get(self.writer,'project',identifier)['status'],'unknown')
        with self.assertRaises(Conflict):
            await self.actions.run(self.writer,'project',identifier,expected_revision=4)

    def test_other_project_has_no_handler_and_payload_is_copied(self):
        self.store.provision_project('tenant','other')
        self.store.set_membership('tenant','other','writer','writer')
        with self.assertRaises(ValueError):
            self.actions.submit(self.writer,'other','test',{'text':'READY'},'request')
        payload = {'text':'READY'}
        action = self.actions.submit(self.writer,'project','test',payload,'request')
        payload['text']='changed'
        self.assertEqual(self.actions.get(self.writer,'project',action['action_id'])['payload']['text'],'READY')
