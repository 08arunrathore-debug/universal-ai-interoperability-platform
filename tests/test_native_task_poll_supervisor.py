"""Journal-backed bounded supervision and private launcher tests."""
import asyncio
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch

import httpx

from platform_core.identity_cli import AdminError
from platform_core.native_task_claim_journal import NativeTaskClaimJournal
from platform_core.native_task_claim_poller import TaskClaimPollError
from platform_core.native_task_claim_reconciliation import TaskPollReviewPin, poll_scope_digest
from platform_core.native_task_poll_supervisor import NativeTaskPollSupervisor
from platform_core.native_task_poll_launcher import load_config, prepare, check, serve

_CLIENT=httpx.AsyncClient
_IDLE={"state":"idle","claim":None,"dispatch_enabled":False}
_CLAIM={"state":"claim_acquired","dispatch_enabled":False,"claim":{
    "task_id":"private-task","claim_id":"private-claim","binding":"sha256:"+"b"*64,
    "reserved_tokens":2,"dispatch_enabled":False}}


class SupervisorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.path=self.file("history.sqlite","")
        self.journal=NativeTaskClaimJournal.initialize(self.path)
        self.journal.upgrade()
        self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version=ssl.TLSVersion.TLSv1_3
        self.pin=TaskPollReviewPin(poll_scope_digest(
            "https://127.0.0.1:8777/v1/projects/project/execution/claim-next",
            ("private-task",),1,0.1),"a"*64)
        self.calls=0

    def file(self,name,content):
        p=self.root/name
        p.write_text(content)
        p.chmod(0o600)
        return str(p)

    def supervisor(self,**kw):
        return NativeTaskPollSupervisor(**dict(dict(port=8777,tls=self.tls,project="project",
            task_ids=["private-task"],max_rounds=1,interval_seconds=0.1,journal=self.journal,
            review_pin=self.pin,max_batches=3,batch_interval_seconds=0.1),**kw))

    def transport(self,handler):
        async def call(request):
            self.calls+=1
            self.assertEqual(json.loads(request.content),{"task_ids":["private-task"]})
            return await handler(request)
        return patch("platform_core.native_task_claim_poller.httpx.AsyncClient",
            side_effect=lambda **kw:_CLIENT(transport=httpx.MockTransport(call),**kw))

    async def test_idle_batches_then_claim_and_pending_restart_gate(self):
        async def observed(request):
            self.assertEqual(self.journal.snapshot()["pending_review"],1)
            return httpx.Response(200,json=_IDLE if self.calls==1 else _CLAIM)
        sup=self.supervisor()
        with self.transport(observed):
            result=await sup.run("private-token")
            self.assertEqual(result["claim"]["claim_id"],"private-claim")
            self.assertEqual(sup.status(),dict(state="claim_acquired",batches_started=2,batches_finished=2,rounds=2,dispatch_enabled=False))
            other=self.supervisor()
            with self.assertRaises(TaskClaimPollError):
                await other.run("private-token")
            self.assertEqual(other.status()["rounds"],0)
            with self.assertRaises(RuntimeError):
                await sup.run("private-token")
        self.assertEqual(self.calls,2)
        self.assertEqual([r["state"] for r in self.journal.snapshot()["runs"]],["claim_acquired","poll_limit"])
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.assertNotIn("private-claim",str(sup.status()))

    async def test_lock_retained_between_batches_and_cooperative_stop(self):
        stop=asyncio.Event()
        first_done=asyncio.Event()
        async def idle(request):
            first_done.set()
            return httpx.Response(200,json=_IDLE)
        supervisor=self.supervisor(batch_interval_seconds=60)
        with self.transport(idle):
            run=asyncio.create_task(supervisor.run("private-token",stop=stop))
            await asyncio.wait_for(first_done.wait(),timeout=2)
            # Wait for first batch terminal write; supervisor remains in cooldown.
            for _ in range(50):
                if supervisor.status()["batches_finished"]==1:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(supervisor.status()["batches_finished"],1)
            other=NativeTaskClaimJournal(self.path)
            with self.assertRaises(BlockingIOError):
                other.start(self.pin.digest,1,evidence_required=True)
            with self.assertRaises(RuntimeError):
                self.journal.start(self.pin.digest,1,evidence_required=True)
            with self.assertRaises(BlockingIOError):
                with other.supervision():
                    self.fail("competing supervisor entered")
            stop.set()
            result=await asyncio.wait_for(run,timeout=2)
        self.assertEqual(result["state"],"stopped")
        self.assertEqual(self.calls,1)
        self.assertEqual(self.journal.snapshot()["pending_review"],0)
        with other.supervision():
            pass

    async def test_idle_batch_limit_and_v1_gate(self):
        async def idle(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(idle):
            result=await self.supervisor(max_batches=2).run("private-token")
            self.assertEqual(result["state"],"batch_limit")
            self.assertEqual(result["rounds"],2)
            legacy=NativeTaskClaimJournal.initialize(self.file("legacy.sqlite",""))
            with self.assertRaises(TaskClaimPollError):
                await self.supervisor(journal=legacy).run("private-token")
        self.assertEqual(self.calls,2)

    async def test_state_conflict_after_idle_batch_stops_all_further_polling(self):
        async def observed(request):
            return (httpx.Response(200,json=_IDLE) if self.calls==1 else
                httpx.Response(409,json={"detail":"Task state changed; inspect current state"}))
        supervisor=self.supervisor()
        with self.transport(observed):
            with self.assertRaises(TaskClaimPollError):
                await supervisor.run("private-token")
            blocked=self.supervisor()
            with self.assertRaises(TaskClaimPollError):
                await blocked.run("private-token")
        self.assertEqual(self.calls,2)
        self.assertEqual(supervisor.status(),dict(state="inspection_required",batches_started=2,
            batches_finished=1,rounds=2,dispatch_enabled=False))
        self.assertEqual(blocked.status()["rounds"],0)
        self.assertEqual([r["state"] for r in self.journal.snapshot()["runs"]],
            ["inspection_required","poll_limit"])
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    async def test_error_and_cancel_no_retry(self):
        async def denied(request):
            return httpx.Response(503,json={"detail":"private"})
        supervisor=self.supervisor()
        with self.transport(denied),self.assertRaises(TaskClaimPollError):
            await supervisor.run("private-token")
        self.assertEqual(supervisor.status()["state"],"inspection_required")
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        other=NativeTaskClaimJournal.initialize(self.file("cancel.sqlite",""))
        other.upgrade()
        entered=asyncio.Event()
        async def pending(request):
            entered.set()
            await asyncio.Event().wait()
        with self.transport(pending):
            run=asyncio.create_task(self.supervisor(journal=other).run("private-token"))
            await asyncio.wait_for(entered.wait(),timeout=2)
            run.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await run
        self.assertEqual(other.snapshot()["runs"][0]["state"],"inspection_required")
        self.assertEqual(self.calls,2)

    async def test_stop_during_claim_returns_claim_and_pending(self):
        stop=asyncio.Event()
        async def claim(request):
            stop.set()
            return httpx.Response(200,json=_CLAIM)
        with self.transport(claim):
            result=await self.supervisor().run("private-token",stop=stop)
        self.assertEqual(result["state"],"claim_acquired")
        self.assertEqual(self.calls,1)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_invalid_capacity_and_pin(self):
        for kw in (dict(max_batches=True),dict(max_batches=11),dict(batch_interval_seconds=0),
                   dict(review_pin=TaskPollReviewPin("0"*64,"a"*64)),dict(journal=None)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):
                self.supervisor(**kw)

    def config(self):
        obj=dict(version=1,port=8777,project="project",task_ids=["private-task"],max_rounds=1,
            interval_seconds=0.1,max_batches=2,batch_interval_seconds=0.1,
            ca=self.file("ca.pem","fixture"),certificate=self.file("cert.pem","fixture"),
            key=self.file("key.pem","fixture"),token_file=self.file("token","private-token\n"),
            history_file=self.path,review_pin={"poll_digest":self.pin.poll_digest,"digest":self.pin.digest})
        return obj

    async def test_private_launcher_check_and_aggregate_run(self):
        obj=self.config()
        cfg=load_config(self.file("config.json",json.dumps(obj)))
        async def acquired(request):
            self.assertEqual(request.headers["authorization"],"Bearer private-token")
            return httpx.Response(200,json=_CLAIM)
        with patch.object(ssl.SSLContext,"load_verify_locations"),patch.object(ssl.SSLContext,"load_cert_chain"),self.transport(acquired):
            before=self.journal.path.read_bytes()
            result=check(cfg)
            self.assertTrue(result["startup_gate_clear"])
            self.assertFalse(result["native_authorization_checked"])
            self.assertEqual(self.journal.path.read_bytes(),before)
            self.assertEqual(self.calls,0)
            result=await serve(cfg)
            self.assertEqual(result["state"],"claim_acquired")
            self.assertNotIn("private-claim",str(result))
            self.assertNotIn("private-token",str(result))
            with self.assertRaises(RuntimeError):
                check(cfg)
        self.assertEqual(self.calls,1)

    def test_launcher_rejects_unknown_duplicate_fields_and_public_token(self):
        obj=self.config()
        for data in (json.dumps(dict(obj,host="external.example")),
                     json.dumps(obj)[:-1]+',"version":1}',json.dumps(dict(obj,history_file=obj["token_file"]))):
            with self.assertRaises(ValueError):
                load_config(self.file("config.json",data))
        Path(obj["token_file"]).chmod(0o644)
        with self.assertRaises(AdminError):
            load_config(self.file("config.json",json.dumps(obj)))


    async def test_abandoned_batch_retains_pending_start_and_releases_lock(self):
        with self.journal.supervision() as session:
            self.journal.start(self.pin.digest,1,evidence_required=True,_session=session)
            with self.assertRaises(RuntimeError):
                self.journal.start(self.pin.digest,1,evidence_required=True,_session=session)
        reopened=NativeTaskClaimJournal(self.path)
        self.assertEqual(reopened.snapshot()["runs"][0]["state"],"started")
        self.assertEqual(reopened.snapshot()["pending_review"],1)
        with self.assertRaisesRegex(RuntimeError,"unreviewed"):
            with reopened.supervision():
                self.fail("pending run permitted")
        async def idle(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(idle),self.assertRaises(TaskClaimPollError):
            await self.supervisor(journal=reopened).run("private-token")
        self.assertEqual(self.calls,0)
