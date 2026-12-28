"""Mock transport tests: bounded worker polling, never replay uncertain claims."""
import asyncio
import json
import ssl
import unittest
from unittest.mock import patch

import httpx

from platform_core.native_task_claim_poller import NativeTaskClaimPoller, TaskClaimPollError


_IDLE=dict(state="idle",claim=None,dispatch_enabled=False)
_CLAIM=dict(task_id="second",claim_id="claim-id",binding="sha256:"+"a"*64,
            reserved_tokens=16,dispatch_enabled=False)
_ACQUIRED=dict(state="claim_acquired",claim=_CLAIM,dispatch_enabled=False)
_CLIENT=httpx.AsyncClient


class PollerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version=ssl.TLSVersion.TLSv1_3
        self.requests=[]

    def poller(self,**kw):
        return NativeTaskClaimPoller(**dict(dict(port=8777,tls=self.tls,project="project",
            task_ids=["first","second"],max_rounds=3,interval_seconds=0.1),**kw))

    def transport(self,handler):
        async def observed(request):
            self.requests.append(request)
            self.assertEqual(str(request.url),"https://127.0.0.1:8777/v1/projects/project/execution/claim-next")
            self.assertEqual(request.method,"POST")
            self.assertEqual(request.headers["authorization"],"Bearer fixture")
            self.assertEqual(request.headers["accept-encoding"],"identity")
            self.assertEqual(json.loads(request.content),{"task_ids":["first","second"]})
            return await handler(request)
        def client(**kw):
            self.assertIs(kw["verify"],self.tls)
            self.assertIs(kw["trust_env"],False)
            self.assertIs(kw["follow_redirects"],False)
            return _CLIENT(transport=httpx.MockTransport(observed),**kw)
        return patch("platform_core.native_task_claim_poller.httpx.AsyncClient",side_effect=client)

    def test_validation(self):
        for kw in (dict(port=True),dict(port=443),dict(project="../other"),dict(project="a/b"),
                   dict(task_ids=[]),dict(task_ids=["first","first"]),dict(task_ids=[True]),
                   dict(task_ids=[str(i) for i in range(33)]),dict(max_rounds=True),dict(max_rounds=61),
                   dict(interval_seconds=float("nan")),dict(interval_seconds=0),
                   dict(server_guarded_batch=True),dict(server_guarded_batch=1),dict(server_guarded_run=True),
                   dict(server_guarded_run=1),dict(max_batches=2)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):
                self.poller(**kw)
        self.tls.check_hostname=False
        with self.assertRaises(ValueError):
            self.poller()

    async def test_idle_then_claim_stops_and_copies_cohort(self):
        async def handler(request):
            return httpx.Response(200,json=_IDLE if len(self.requests)==1 else _ACQUIRED)
        ids=["first","second"]
        poller=self.poller(task_ids=ids)
        ids.reverse()
        with self.transport(handler):
            result=await poller.run("fixture")
            self.assertEqual(result,dict(state="claim_acquired",rounds=2,claim=_CLAIM,dispatch_enabled=False))
            self.assertEqual(poller.status(),dict(state="claim_acquired",rounds=2,dispatch_enabled=False))
            with self.assertRaises(RuntimeError):
                await poller.run("fixture")
        self.assertEqual(len(self.requests),2)

    async def test_idle_limit_and_stop(self):
        async def handler(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(handler):
            result=await self.poller(max_rounds=2).run("fixture")
            self.assertEqual(result,dict(state="poll_limit",rounds=2,claim=None,dispatch_enabled=False))
            stop=asyncio.Event()
            stop.set()
            self.assertEqual((await self.poller().run("fixture",stop=stop))["rounds"],0)
        self.assertEqual(len(self.requests),2)

    async def test_cooperative_stop_preserves_acquired_claim(self):
        stop=asyncio.Event()
        async def handler(request):
            stop.set()
            return httpx.Response(200,json=_ACQUIRED)
        with self.transport(handler):
            result=await self.poller().run("fixture",stop=stop)
        self.assertEqual(result["claim"],_CLAIM)
        self.assertEqual(len(self.requests),1)

    async def test_interround_stop(self):
        stop=asyncio.Event()
        async def handler(request):
            asyncio.get_running_loop().call_later(0.01,stop.set)
            return httpx.Response(200,json=_IDLE)
        with self.transport(handler):
            result=await self.poller(interval_seconds=60).run("fixture",stop=stop)
        self.assertEqual(result["state"],"stopped")
        self.assertEqual(len(self.requests),1)

    async def test_denial_redirect_and_invalid_responses_never_retry(self):
        responses=[
            httpx.Response(409,json={"detail":"secret info"}),
            httpx.Response(403,json={}),httpx.Response(503,json={}),
            httpx.Response(307,headers={"Location":"https://example.org/"}),
            httpx.Response(200,json=dict(_IDLE,dispatch_enabled=0)),
            httpx.Response(200,json=dict(_ACQUIRED,claim=dict(_CLAIM,task_id="unselected"))),
            httpx.Response(200,json=dict(_ACQUIRED,claim=dict(_CLAIM,reserved_tokens=True))),
            httpx.Response(200,json=dict(_ACQUIRED,claim=dict(_CLAIM,binding="bad"))),
            httpx.Response(200,json=dict(_IDLE,claim=_CLAIM)),
            httpx.Response(200,json=dict(_IDLE,extra=True)),
            httpx.Response(200,content=b'{"state":"idle","claim":null,"dispatch_enabled":false,"state":"idle"}',
                           headers={"Content-Type":"application/json"}),
            httpx.Response(200,content=b"x"*4097,headers={"Content-Type":"application/json"}),
            httpx.Response(200,text="not json"),
        ]
        for response in responses:
            with self.subTest(response=response.status_code):
                self.requests.clear()
                async def handler(request):
                    return response
                poller=self.poller()
                with self.transport(handler):
                    with self.assertRaisesRegex(TaskClaimPollError,"inspect durable task state") as raised:
                        await poller.run("fixture")
                    self.assertNotIn("secret info",str(raised.exception))
                    with self.assertRaises(RuntimeError):
                        await poller.run("fixture")
                self.assertEqual(poller.status()["state"],"inspection_required")
                self.assertEqual(len(self.requests),1)

    async def test_idle_then_denial_does_not_poll_again(self):
        async def handler(request):
            if len(self.requests)==1:
                return httpx.Response(200,json=_IDLE)
            return httpx.Response(401,json={})
        poller=self.poller(max_rounds=3)
        with self.transport(handler),self.assertRaises(TaskClaimPollError):
            await poller.run("fixture")
        self.assertEqual(poller.status()["rounds"],2)
        self.assertEqual(poller.status()["state"],"inspection_required")
        self.assertEqual(len(self.requests),2)

    async def test_lost_response_and_cancellation_require_inspection(self):
        async def lost(request):
            raise httpx.ReadTimeout("uncertain commit",request=request)
        poller=self.poller()
        with self.transport(lost),self.assertRaises(TaskClaimPollError):
            await poller.run("fixture")
        self.assertEqual(poller.status()["state"],"inspection_required")
        self.assertEqual(len(self.requests),1)
        self.requests.clear()
        entered=asyncio.Event()
        async def pending(request):
            entered.set()
            await asyncio.Event().wait()
        poller=self.poller()
        with self.transport(pending):
            run=asyncio.create_task(poller.run("fixture"))
            await asyncio.wait_for(entered.wait(),timeout=2)
            with self.assertRaises(RuntimeError):
                await poller.run("fixture")
            run.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await run
        self.assertEqual(poller.status()["state"],"inspection_required")
        self.assertEqual(len(self.requests),1)

    async def test_invalid_token_and_changed_tls_fail_before_network(self):
        poller=self.poller()
        with self.assertRaises(ValueError):
            await poller.run("bad\r\ntoken")
        self.tls.check_hostname=False
        with self.assertRaises(TaskClaimPollError):
            await poller.run("fixture")
        self.assertEqual(poller.status()["rounds"],0)
