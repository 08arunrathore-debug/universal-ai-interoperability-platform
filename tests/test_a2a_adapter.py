from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from platform_core.a2a_adapter import create_a2a_app
from platform_core.context_store import ContextStore
from platform_core.demo_hub import create_demo
from platform_core.model_gateway import LiteLLMLocalClient, LocalModelTarget


class A2ATests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / 'a2a.sqlite'
        self.resource, token = create_demo(self.path, model_target=LocalModelTarget('local:latest', 'a' * 64))
        self.app = create_a2a_app(self.resource, project_id='my-project', agent_id='local-planner',
            capabilities=['plan'], public_url='https://agent.example/a2a')
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='https://agent.example')
        self.hub = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.resource), base_url='http://127.0.0.1')
        self.addAsyncCleanup(self.client.aclose); self.addAsyncCleanup(self.hub.aclose)
        self.headers = {'Authorization':'Bearer ' + token}

    async def rpc(self, method, params, headers=None):
        return await self.client.post('/a2a', headers=self.headers if headers is None else headers,
                                     json={'jsonrpc':'2.0','id':'request','method':method,'params':params})

    def message(self, key='message'):
        return {'message':{'kind':'message','role':'user','messageId':key,'parts':[{'kind':'text','text':'Reply READY'}]}}

    async def test_discovery_submission_approval_completion_and_idempotency(self):
        card = (await self.client.get('/.well-known/agent-card.json')).json()
        self.assertEqual(card['protocolVersion'], '0.3.0')
        self.assertFalse(card['capabilities']['streaming'])
        created = (await self.rpc('message/send', self.message())).json()['result']
        self.assertEqual(created['status']['state'],'input-required')
        repeated = (await self.rpc('message/send', self.message())).json()['result']
        self.assertEqual(repeated['id'],created['id'])
        path = '/v1/projects/my-project/tasks/' + created['id']
        with patch.object(LiteLLMLocalClient, 'complete', new_callable=AsyncMock,
                          return_value={'text':'READY','usage':None}) as complete:
            response = await self.hub.post(path+'/run',headers=self.headers,json={'expected_revision':1})
            self.assertEqual(response.status_code,409); complete.assert_not_called()
            await self.hub.post(path+'/decision',headers=self.headers,json={'expected_revision':1,'approved':True})
            await self.hub.post(path+'/run',headers=self.headers,json={'expected_revision':2})
            complete.assert_awaited_once()
        task = (await self.rpc('tasks/get', {'id':created['id']})).json()['result']
        self.assertEqual(task['status']['state'],'completed')
        self.assertEqual(task['artifacts'][0]['parts'][0]['text'],'READY')
        self.assertEqual((await self.rpc('tasks/cancel',{'id':created['id']})).json()['error']['code'],-32002)

    async def test_cancel_and_current_authorization(self):
        created = (await self.rpc('message/send',self.message())).json()['result']
        cancelled = (await self.rpc('tasks/cancel',{'id':created['id']})).json()['result']
        self.assertEqual(cancelled['status']['state'],'canceled')
        self.assertEqual((await self.rpc('tasks/get',{'id':created['id']},headers={})).status_code,401)
        self.assertEqual((await self.rpc('tasks/get',{'id':created['id']},headers={'Authorization':'Bearer bad'})).status_code,401)
        ContextStore(self.path).set_membership('demo','my-project','demo-user',None)
        denied = await self.rpc('tasks/get',{'id':created['id']})
        self.assertEqual(denied.json()['error']['code'],-32001)
        self.assertNotIn('Reply READY',denied.text)

    async def test_malformed_unsupported_and_bounded_requests(self):
        self.assertEqual((await self.rpc('message/stream',{})).json()['error']['code'],-32601)
        self.assertEqual((await self.rpc('message/send',{'message':{}})).json()['error']['code'],-32602)
        message = self.message(); message['message']['parts']=[{'kind':'file','file':{'uri':'https://evil.example'}}]
        self.assertEqual((await self.rpc('message/send',message)).json()['error']['code'],-32005)
        response = await self.client.post('/a2a',content='{"id":1,"id":2}',headers={'Content-Type':'application/json'})
        self.assertEqual(response.json()['error']['code'],-32700)
        response = await self.client.post('/a2a',content='x'*65537,headers={'Content-Type':'application/json'})
        self.assertEqual(response.status_code,413)
        for url in ('http://evil.example/a2a', 'https://agent.example/other', 'https://user:secret@agent.example/a2a', 'https://agent.example:bad/a2a',
                    'https://agent.example:0/a2a', ' https://agent.example/a2a'):
            with self.assertRaises(ValueError):
                create_a2a_app(self.resource,project_id='my-project',agent_id='local-planner',capabilities=['plan'],public_url=url)
