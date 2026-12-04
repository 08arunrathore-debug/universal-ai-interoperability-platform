from pathlib import Path
import hashlib
import hmac
import json
import tempfile
import time
import unittest

import httpx

from platform_core.approved_actions import ApprovedActions
from platform_core.connectors import ConnectorUnavailable, GitHubConnector, N8nConnector
from platform_core.context_store import Conflict, ContextStore, Principal
from platform_core.agent_registry import AgentRegistry
from platform_core.model_gateway import LocalModelTarget, ModelRegistry
from platform_core.n8n_inbound import create_n8n_inbound_app
from platform_core.task_store import TaskStore


class ConnectorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name)/'connectors.sqlite')
        self.store.provision_project('tenant','project')
        self.store.set_membership('tenant','project','worker','writer')
        self.worker = Principal('tenant','worker')
        models = ModelRegistry(self.store)
        models.provision('tenant','project','local',LocalModelTarget('local:latest','a'*64))
        agents = AgentRegistry(models); agents.provision('tenant','project','agent','local',['plan'])
        self.tasks = TaskStore(agents); self.key = b'k'*32
        app = create_n8n_inbound_app(self.tasks,self.worker,project_id='project',agent_id='agent',capabilities=['plan'],signing_key=self.key)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://hub.example')
        self.addAsyncCleanup(self.client.aclose)

    async def signed(self, payload, *, timestamp=None, key=None):
        raw = json.dumps(payload,separators=(',',':')).encode()
        timestamp = str(int(time.time())) if timestamp is None else timestamp
        signature = hmac.new(key or self.key,timestamp.encode()+b'.'+raw,hashlib.sha256).hexdigest()
        return await self.client.post('/n8n/events',content=raw,headers={
            'X-UAIP-Timestamp':timestamp,'X-UAIP-Signature':signature,'Content-Type':'application/json'})

    async def test_inbound_signed_idempotent_approval_gated_and_revocable(self):
        event = {'event_id':'workflow-1','objective':'Prepare a support issue'}
        first, repeated = await self.signed(event), await self.signed(event)
        self.assertEqual(first.status_code,202); self.assertEqual(first.json(),repeated.json())
        self.assertEqual(first.json()['status'],'approval')
        changed = await self.signed({**event,'objective':'Changed'})
        self.assertEqual(changed.status_code,409)
        self.assertEqual((await self.signed(event,key=b'wrong'*8)).status_code,401)
        self.assertEqual((await self.signed(event,timestamp=str(int(time.time())-301))).status_code,401)
        self.store.set_membership('tenant','project','worker',None)
        self.assertEqual((await self.signed(event)).status_code,403)

    async def test_approved_github_effect_and_no_credential_persistence(self):
        calls = []
        def github(request):
            calls.append(request)
            self.assertEqual(str(request.url),'https://api.github.com/repos/owner/repo/pulls')
            self.assertEqual(request.headers['authorization'],'Bearer fixture-credential-only')
            self.assertTrue(json.loads(request.content)['draft'])
            return httpx.Response(201,json={'number':7})
        connector = GitHubConnector('owner/repo','fixture-credential-only',transport=httpx.MockTransport(github))
        actions = ApprovedActions(self.store,{('tenant','project','github'):connector})
        action = actions.submit(self.worker,'project','github',{'operation':'create_draft_pr','title':'Fix',
            'body':'Reviewed change','head':'feature','base':'main'},'pr')
        self.assertEqual(calls,[])
        with self.assertRaises(Conflict): await actions.run(self.worker,'project',action['action_id'],expected_revision=1)
        actions.decide(self.worker,'project',action['action_id'],True,expected_revision=1)
        result = await actions.run(self.worker,'project',action['action_id'],expected_revision=2)
        self.assertEqual(result['result']['url'],'https://github.com/owner/repo/pull/7')
        self.assertEqual(len(calls),1)
        self.assertNotIn('fixture-credential-only',self.store.path and Path(self.store.path).read_bytes().decode(errors='ignore'))

    async def test_n8n_outbound_acknowledgement_and_fixed_routing(self):
        calls = []
        def workflow(request):
            calls.append(request)
            body = json.loads(request.content)
            self.assertEqual(request.headers['idempotency-key'],'event-1')
            return httpx.Response(200,json={'accepted':True,'event_id':body['event_id']})
        connector = N8nConnector('https://workflow.example/webhook/fixed','fixture-credential-only',transport=httpx.MockTransport(workflow))
        actions = ApprovedActions(self.store,{('tenant','project','n8n'):connector})
        action = actions.submit(self.worker,'project','n8n',{'event_id':'event-1','data':{'message':'READY'}},'send')
        actions.decide(self.worker,'project',action['action_id'],True,expected_revision=1)
        result = await actions.run(self.worker,'project',action['action_id'],expected_revision=2)
        self.assertTrue(result['result']['accepted']); self.assertEqual(len(calls),1)
        for url in ('http://private.example/webhook/x','https://workflow.example/not-webhook','https://user:pass@workflow.example/webhook/x'):
            with self.assertRaises(ValueError): N8nConnector(url,'fixture-credential-only')

    async def test_remote_failure_is_unknown_no_retry_and_no_raw_error(self):
        calls = []
        def failure(request):
            calls.append(request)
            return httpx.Response(500,text='remote secret exception')
        connector = GitHubConnector('owner/repo','fixture-credential-only',transport=httpx.MockTransport(failure))
        actions = ApprovedActions(self.store,{('tenant','project','github'):connector})
        action = actions.submit(self.worker,'project','github',{'operation':'create_issue','title':'Fix','body':'Details'},'issue')
        actions.decide(self.worker,'project',action['action_id'],True,expected_revision=1)
        with self.assertRaises(ConnectorUnavailable) as error:
            await actions.run(self.worker,'project',action['action_id'],expected_revision=2)
        self.assertNotIn('remote secret',str(error.exception))
        self.assertEqual(actions.get(self.worker,'project',action['action_id'])['status'],'unknown')
        self.assertEqual(len(calls),1)

    async def test_redirects_and_unacknowledged_events_fail(self):
        for status, body in ((302,{}),(200,{'accepted':False,'event_id':'event'})):
            connector = N8nConnector('https://workflow.example/webhook/fixed','fixture-credential-only',
                transport=httpx.MockTransport(lambda request:httpx.Response(status,json=body,headers={'Location':'https://elsewhere.example'})))
            with self.assertRaises(ConnectorUnavailable):
                await connector.execute({'event_id':'event','data':{}})

    async def test_business_workflow_inbound_task_to_approved_connector(self):
        from platform_core.model_gateway import ModelGateway
        from platform_core.task_runner import LocalTaskRunner
        class Planner:
            async def complete(self,*args):
                return {'text':'Investigate account recovery failure','usage':{'prompt_tokens':8,'completion_tokens':5}}
        event = await self.signed({'event_id':'business-flow','objective':'Draft a support issue'})
        identifier = event.json()['task_id']
        self.tasks.decide(self.worker,'project',identifier,True,expected_revision=1)
        task = await LocalTaskRunner(self.tasks,ModelGateway(self.tasks.agents.models,client=Planner())).run(
            self.worker,'project',identifier,expected_revision=2)
        effects = []
        def issue(request):
            effects.append(json.loads(request.content))
            return httpx.Response(201,json={'number':9})
        connector = GitHubConnector('owner/repo','fixture-credential-only',transport=httpx.MockTransport(issue))
        actions = ApprovedActions(self.store,{('tenant','project','github'):connector})
        action = actions.submit(self.worker,'project','github',{'operation':'create_issue','title':'Account recovery',
            'body':task['result']['text']},'business-effect')
        self.assertEqual(effects,[])
        actions.decide(self.worker,'project',action['action_id'],True,expected_revision=1)
        result = await actions.run(self.worker,'project',action['action_id'],expected_revision=2)
        self.assertEqual(result['status'],'completed')
        self.assertEqual(effects[0]['body'],task['result']['text'])
        with self.store._connect() as db:
            operations = [row[0] for row in db.execute('SELECT operation FROM audit_events')]
        self.assertIn('task.completed',operations); self.assertIn('action.completed',operations)

    async def test_non_ascii_signature_and_duplicate_headers_are_rejected(self):
        timestamp=str(int(time.time())).encode()
        response=await self.client.post('/n8n/events',content=b'{}',headers=[
            (b'x-uaip-timestamp',timestamp),(b'x-uaip-signature',b'\xe9'*64)])
        self.assertEqual(response.status_code,401)
        response=await self.client.post('/n8n/events',content=b'{}',headers=[
            (b'x-uaip-timestamp',timestamp),(b'x-uaip-timestamp',timestamp),(b'x-uaip-signature',b'0'*64)])
        self.assertEqual(response.status_code,401)
