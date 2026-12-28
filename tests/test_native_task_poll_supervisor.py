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
from platform_core.native_task_claim_reconciliation import TaskPollReviewPin, poll_scope_digest, supervised_poll_scope_digest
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

    def guarded_pin(self,rounds=3,interval=0.1):
        return TaskPollReviewPin(poll_scope_digest(
            "https://127.0.0.1:8777/v1/projects/project/execution/claim-batch",
            ("private-task",),rounds,interval),"b"*64)

    def guarded(self,**kw):
        return self.supervisor(**dict(dict(server_guarded_batch=True,max_rounds=3,review_pin=self.guarded_pin()),**kw))

    def run_pin(self,rounds=3,batches=2,cooldown=0.1):
        return TaskPollReviewPin(supervised_poll_scope_digest(
            "https://127.0.0.1:8777/v1/projects/project/execution/claim-supervised",
            ("private-task",),rounds,0.1,batches,cooldown),"c"*64)

    def server_run(self,**kw):
        return self.supervisor(**dict(dict(server_guarded_run=True,max_rounds=3,max_batches=2,
            review_pin=self.run_pin()),**kw))

    def transport(self,handler,*,batch=False,supervised=False):
        async def call(request):
            self.calls+=1
            expected={"task_ids":["private-task"]}
            if batch or supervised:
                expected.update(max_rounds=3,interval_ms=100)
            if supervised:
                expected.update(max_batches=2,cooldown_ms=100)
            self.assertEqual(json.loads(request.content),expected)
            self.assertEqual(str(request.url),"https://127.0.0.1:8777/v1/projects/project/execution/"+
                ("claim-supervised" if supervised else "claim-batch" if batch else "claim-next"))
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

    async def test_guarded_idle_then_claim_records_exact_rounds(self):
        async def observed(request):
            record=self.journal.snapshot()["runs"][0]
            self.assertEqual(record["state"],"started")
            self.assertEqual(record["scope_digest"],self.guarded_pin().digest)
            return httpx.Response(200,json=(dict(_IDLE,state="poll_limit",rounds=3)
                if self.calls==1 else dict(_CLAIM,rounds=2)))
        supervisor=self.guarded()
        with self.transport(observed,batch=True):
            result=await supervisor.run("private-token")
            self.assertEqual(result["claim"],_CLAIM["claim"])
            self.assertEqual(result["rounds"],5)
            with self.assertRaises(TaskClaimPollError):
                await self.guarded().run("private-token")
        self.assertEqual(self.calls,2)
        rows=self.journal.snapshot()["runs"]
        self.assertEqual([(r["state"],r["rounds"]) for r in rows],[("claim_acquired",2),("poll_limit",3)])
        self.assertNotIn("private-claim",str(rows))
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    async def test_guarded_invalid_responses_stop_and_record_upper_bound(self):
        idle=dict(_IDLE,state="poll_limit",rounds=3)
        invalid=[dict(idle,rounds=2),dict(idle,rounds=True),dict(idle,rounds=4),
            dict(idle,state="idle"),dict(idle,claim=_CLAIM["claim"]),dict(idle,dispatch_enabled=0),
            dict(idle,extra=False),dict(_CLAIM,rounds=0),dict(_CLAIM,rounds=1.0),
            dict(_CLAIM,rounds=1,claim=dict(_CLAIM["claim"],task_id="outside")),
            {"state":"poll_limit","claim":None,"dispatch_enabled":False}]
        for index,value in enumerate(invalid):
            journal=NativeTaskClaimJournal.initialize(self.file(f"invalid-{index}.sqlite",""))
            journal.upgrade()
            async def malformed(request):
                return httpx.Response(200,json=value)
            with self.subTest(value=value),self.transport(malformed,batch=True):
                sup=self.guarded(journal=journal)
                with self.assertRaises(TaskClaimPollError):
                    await sup.run("private-token")
                row=journal.snapshot()["runs"][0]
                self.assertEqual((row["state"],row["rounds"]),("inspection_required",3))
                self.assertEqual(journal.snapshot()["pending_review"],1)
                self.assertEqual(sup.status()["batches_started"],1)
        self.assertEqual(self.calls,len(invalid))

    async def test_guarded_contention_loss_cancellation_and_no_fallback(self):
        for index,code in enumerate((409,404,None)):
            journal=NativeTaskClaimJournal.initialize(self.file(f"lost-{index}.sqlite",""))
            journal.upgrade()
            async def failed(request):
                if code is None:
                    raise httpx.ReadTimeout("uncertain response",request=request)
                return httpx.Response(code,json={})
            with self.transport(failed,batch=True),self.assertRaises(TaskClaimPollError):
                await self.guarded(journal=journal).run("private-token")
            self.assertEqual(journal.snapshot()["runs"][0]["rounds"],3)
            self.assertEqual(journal.snapshot()["pending_review"],1)
        entered=asyncio.Event()
        async def pending(request):
            entered.set()
            await asyncio.Event().wait()
        with self.transport(pending,batch=True):
            task=asyncio.create_task(self.guarded().run("private-token"))
            await asyncio.wait_for(entered.wait(),timeout=2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(self.journal.snapshot()["runs"][0]["state"],"inspection_required")
        self.assertEqual(self.journal.snapshot()["runs"][0]["rounds"],3)
        self.assertEqual(self.calls,4)

    async def test_guarded_cooperative_stop_preserves_claim_and_prevents_next_batch(self):
        stop=asyncio.Event()
        async def claim(request):
            stop.set()
            return httpx.Response(200,json=dict(_CLAIM,rounds=1))
        with self.transport(claim,batch=True):
            result=await self.guarded().run("private-token",stop=stop)
        self.assertEqual(result["state"],"claim_acquired")
        self.assertEqual(result["rounds"],1)
        self.assertEqual(self.calls,1)
        journal=NativeTaskClaimJournal.initialize(self.file("guarded-stop.sqlite",""))
        journal.upgrade()
        stop.clear()
        async def idle(request):
            stop.set()
            return httpx.Response(200,json=dict(_IDLE,state="poll_limit",rounds=3))
        with self.transport(idle,batch=True):
            result=await self.guarded(journal=journal).run("private-token",stop=stop)
        self.assertEqual(result["state"],"stopped")
        self.assertEqual(result["rounds"],3)
        self.assertEqual(journal.snapshot()["pending_review"],0)
        self.assertEqual(self.calls,2)

    def test_guarded_config_requires_mode_specific_pin_and_exact_limits(self):
        for kw in (dict(review_pin=self.pin),dict(max_rounds=4,review_pin=self.guarded_pin(4)),
                   dict(interval_seconds=0.1001,review_pin=self.guarded_pin(interval=0.1001)),
                   dict(interval_seconds=1.001,review_pin=self.guarded_pin(interval=1.001)),
                   dict(server_guarded_batch=1),dict(server_guarded_batch=False)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):
                self.guarded(**kw)

    async def test_guarded_v2_launcher_and_strict_version_contract(self):
        obj=self.config()
        pin=self.guarded_pin()
        obj.update(version=2,server_guarded_batch=True,max_rounds=3,
            review_pin={"poll_digest":pin.poll_digest,"digest":pin.digest})
        cfg=load_config(self.file("guarded.json",json.dumps(obj)))
        self.assertTrue(cfg.server_guarded_batch)
        for bad in (dict(obj,version=1),dict(obj,server_guarded_batch=1),
                    {k:v for k,v in obj.items() if k!="server_guarded_batch"}):
            with self.assertRaises(ValueError):
                load_config(self.file("invalid.json",json.dumps(bad)))
        async def idle(request):
            return httpx.Response(200,json=dict(_IDLE,state="poll_limit",rounds=3))
        with patch.object(ssl.SSLContext,"load_verify_locations"),patch.object(ssl.SSLContext,"load_cert_chain"),self.transport(idle,batch=True):
            self.assertTrue(check(cfg)["startup_gate_clear"])
            self.assertEqual(self.calls,0)
            result=await serve(cfg)
        self.assertEqual((result["state"],result["rounds"]),("batch_limit",6))
        self.assertEqual(self.calls,2)

    async def test_server_run_idle_one_request_one_durable_record(self):
        async def idle(request):
            record=self.journal.snapshot()["runs"][0]
            self.assertEqual((record["state"],record["max_rounds"]),("started",6))
            self.assertEqual(record["scope_digest"],self.run_pin().digest)
            with self.assertRaises(BlockingIOError):
                with NativeTaskClaimJournal(self.path).supervision():
                    self.fail("competing supervisor entered")
            return httpx.Response(200,json=dict(_IDLE,state="batch_limit",rounds=6,batches=2))
        with self.transport(idle,supervised=True):
            result=await self.server_run().run("private-token")
        self.assertEqual(result,dict(state="batch_limit",batches_started=2,batches_finished=2,
            rounds=6,claim=None,dispatch_enabled=False))
        rows=self.journal.snapshot()["runs"]
        self.assertEqual(len(rows),1)
        self.assertEqual((rows[0]["state"],rows[0]["rounds"]),("poll_limit",6))
        self.assertEqual(self.journal.snapshot()["pending_review"],0)
        self.assertEqual(self.calls,1)

    async def test_server_run_later_batch_claim_and_restart_gate(self):
        stop=asyncio.Event()
        async def claim(request):
            stop.set()
            return httpx.Response(200,json=dict(_CLAIM,rounds=4,batches=2))
        with self.transport(claim,supervised=True):
            result=await self.server_run().run("private-token",stop=stop)
            self.assertEqual(result["claim"],_CLAIM["claim"])
            self.assertEqual((result["rounds"],result["batches_finished"]),(4,2))
            with self.assertRaises(TaskClaimPollError):
                await self.server_run().run("private-token")
        row=self.journal.snapshot()["runs"][0]
        self.assertEqual((row["state"],row["rounds"]),("claim_acquired",4))
        self.assertNotIn("private-claim",str(row))
        self.assertEqual(self.calls,1)

    async def test_server_run_invalid_counts_and_no_fallback(self):
        good=dict(_IDLE,state="batch_limit",rounds=6,batches=2)
        invalid=[dict(good,batches=True),dict(good,batches=1),dict(good,rounds=5),
            dict(good,rounds=7),dict(good,state="poll_limit"),dict(good,dispatch_enabled=0),
            dict(good,extra=True),dict(_CLAIM,rounds=3,batches=2),
            dict(_CLAIM,rounds=4,batches=1),dict(_CLAIM,rounds=4,batches=2,claim=None)]
        for index,body in enumerate(invalid):
            journal=NativeTaskClaimJournal.initialize(self.file(f"run-invalid-{index}.sqlite",""))
            journal.upgrade()
            async def malformed(request):
                return httpx.Response(200,json=body)
            with self.subTest(body=body),self.transport(malformed,supervised=True):
                sup=self.server_run(journal=journal)
                with self.assertRaises(TaskClaimPollError):
                    await sup.run("private-token")
                self.assertEqual(sup.status(),dict(state="inspection_required",rounds=6,
                    batches_started=2,batches_finished=0,dispatch_enabled=False))
                self.assertEqual(journal.snapshot()["pending_review"],1)
                self.assertEqual(journal.snapshot()["runs"][0]["rounds"],6)
        self.assertEqual(self.calls,len(invalid))

    async def test_server_run_uncertainty_cancel_and_preflight_stop(self):
        stop=asyncio.Event()
        stop.set()
        result=await self.server_run().run("private-token",stop=stop)
        self.assertEqual((result["rounds"],result["batches_started"]),(0,0))
        self.assertEqual(self.journal.snapshot()["runs"],[])
        for index,code in enumerate((409,404,None)):
            journal=NativeTaskClaimJournal.initialize(self.file(f"run-loss-{index}.sqlite",""))
            journal.upgrade()
            async def failed(request):
                if code is None:
                    raise httpx.ReadTimeout("uncertain",request=request)
                return httpx.Response(code,json={})
            with self.transport(failed,supervised=True),self.assertRaises(TaskClaimPollError):
                await self.server_run(journal=journal).run("private-token")
            self.assertEqual(journal.snapshot()["runs"][0]["rounds"],6)
        entered=asyncio.Event()
        async def pending(request):
            entered.set()
            await asyncio.Event().wait()
        with self.transport(pending,supervised=True):
            run=asyncio.create_task(self.server_run().run("private-token"))
            await asyncio.wait_for(entered.wait(),timeout=2)
            run.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await run
        self.assertEqual(self.journal.snapshot()["runs"][0]["state"],"inspection_required")
        self.assertEqual(self.journal.snapshot()["runs"][0]["rounds"],6)
        self.assertEqual(self.calls,4)

    async def test_server_run_terminal_journal_failure_no_replay(self):
        async def idle(request):
            return httpx.Response(200,json=dict(_IDLE,state="batch_limit",rounds=6,batches=2))
        with self.transport(idle,supervised=True):
            supervisor=self.server_run()
            with patch.object(self.journal,"finish",side_effect=RuntimeError("commit uncertain")):
                with self.assertRaises(TaskClaimPollError):
                    await supervisor.run("private-token")
            self.assertEqual(supervisor.status()["batches_finished"],0)
            self.assertEqual(self.journal.snapshot()["runs"][0]["state"],"started")
            with self.assertRaises(TaskClaimPollError):
                await self.server_run().run("private-token")
        self.assertEqual(self.calls,1)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_server_run_pin_binds_batches_and_cooldown(self):
        for kw in (dict(review_pin=self.guarded_pin()),dict(max_batches=3),dict(batch_interval_seconds=0.2),
                   dict(max_batches=4),dict(batch_interval_seconds=1.001),dict(batch_interval_seconds=0.1001),
                   dict(server_guarded_batch=True),dict(server_guarded_run=1)):
            with self.subTest(kw=kw),self.assertRaises(ValueError):
                self.server_run(**kw)
        self.assertNotEqual(self.run_pin().poll_digest,self.run_pin(batches=3).poll_digest)
        self.assertNotEqual(self.run_pin().poll_digest,self.run_pin(cooldown=0.2).poll_digest)

    async def test_server_run_v3_launcher(self):
        obj=self.config()
        pin=self.run_pin()
        obj.update(version=3,server_guarded_run=True,max_rounds=3,
            review_pin={"poll_digest":pin.poll_digest,"digest":pin.digest})
        cfg=load_config(self.file("run.json",json.dumps(obj)))
        self.assertTrue(cfg.server_guarded_run)
        for invalid in (dict(obj,version=2),dict(obj,server_guarded_run=1),dict(obj,server_guarded_run=False),
                        dict(obj,server_guarded_batch=True)):
            with self.assertRaises(ValueError):
                load_config(self.file("bad-run.json",json.dumps(invalid)))
        async def idle(request):
            return httpx.Response(200,json=dict(_IDLE,state="batch_limit",rounds=6,batches=2))
        with patch.object(ssl.SSLContext,"load_verify_locations"),patch.object(ssl.SSLContext,"load_cert_chain"),self.transport(idle,supervised=True):
            self.assertTrue(check(cfg)["startup_gate_clear"])
            self.assertEqual(self.calls,0)
            self.assertEqual((await serve(cfg))["state"],"batch_limit")
        self.assertEqual(self.calls,1)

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
