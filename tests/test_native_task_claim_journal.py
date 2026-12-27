"""Durable local evidence and conservative restart gates for bounded task polling."""
import asyncio
import json
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import httpx

from platform_core.identity_cli import AdminError
from platform_core.native_task_claim_journal import NativeTaskClaimJournal
from platform_core.native_task_claim_poller import NativeTaskClaimPoller, TaskClaimPollError

_CLIENT=httpx.AsyncClient
_IDLE={"state":"idle","claim":None,"dispatch_enabled":False}
_CLAIM={"state":"claim_acquired","dispatch_enabled":False,"claim":{
    "task_id":"private-task","claim_id":"private-claim","binding":"sha256:"+"a"*64,
    "reserved_tokens":2,"dispatch_enabled":False}}


class JournalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/"poll.sqlite"
        self.path.touch(mode=0o600)
        self.journal=NativeTaskClaimJournal.initialize(self.path)
        self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.minimum_version=ssl.TLSVersion.TLSv1_3
        self.calls=0

    def poller(self,**kwargs):
        return NativeTaskClaimPoller(**dict(dict(port=8777,tls=self.tls,project="private-project",
            task_ids=["private-task"],max_rounds=1,interval_seconds=0.1,journal=self.journal),**kwargs))

    def transport(self,handler):
        async def call(request):
            self.calls+=1
            return await handler(request)
        return patch("platform_core.native_task_claim_poller.httpx.AsyncClient",
            side_effect=lambda **kw:_CLIENT(transport=httpx.MockTransport(call),**kw))

    def history(self):
        return NativeTaskClaimJournal(self.path).snapshot()

    def acknowledge(self,row):
        self.journal.acknowledge(row["run_id"],row["scope_digest"],confirmed=True)

    async def test_claim_is_recorded_before_return_and_blocks_next_run(self):
        async def claim(request):
            row=self.history()["runs"][0]
            self.assertEqual(row["state"],"started")
            self.assertEqual(self.history()["pending_review"],1)
            with self.assertRaises(BlockingIOError):
                self.acknowledge(row)
            return httpx.Response(200,json=_CLAIM)
        with self.transport(claim):
            result=await self.poller().run("private-token")
            self.assertEqual(result["claim"]["claim_id"],"private-claim")
            with self.assertRaises(TaskClaimPollError):
                await self.poller(project="different-project").run("private-token")
        self.assertEqual(self.calls,1)
        history=self.history()
        row=history["runs"][0]
        self.assertEqual((row["state"],row["rounds"],history["pending_review"]),("claim_acquired",1,1))
        for secret in ("private-token","private-task","private-project","private-claim","sha256:"+ "a"*64):
            self.assertNotIn(secret,json.dumps(history))
            self.assertNotIn(secret.encode(),self.path.read_bytes())
        with self.assertRaises(ValueError):
            self.journal.acknowledge(row["run_id"],row["scope_digest"],confirmed=1)
        with self.assertRaises(RuntimeError):
            self.journal.acknowledge(row["run_id"],"b"*64,confirmed=True)
        self.acknowledge(row)
        self.assertEqual(self.history()["pending_review"],0)
        self.assertEqual(self.history()["runs"][0]["state"],"claim_acquired")
        with self.assertRaises(RuntimeError):
            self.acknowledge(row)
        async def idle(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(idle):
            self.assertEqual((await self.poller().run("private-token"))["state"],"poll_limit")
        self.assertEqual(self.history()["pending_review"],0)

    async def test_idle_and_pre_stopped_runs_need_no_review(self):
        async def idle(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(idle):
            await self.poller(max_rounds=2).run("private-token")
            stop=asyncio.Event()
            stop.set()
            await self.poller().run("private-token",stop=stop)
        history=self.history()
        self.assertEqual([(r["state"],r["rounds"]) for r in history["runs"]],[("stopped",0),("poll_limit",2)])
        self.assertEqual(history["pending_review"],0)
        self.assertEqual(self.calls,2)

    async def test_conflict_and_cancel_require_review(self):
        async def denied(request):
            return httpx.Response(409,json={"detail":"private denial"})
        with self.transport(denied),self.assertRaises(TaskClaimPollError):
            await self.poller().run("private-token")
        row=self.history()["runs"][0]
        self.assertEqual(row["state"],"inspection_required")
        self.assertNotIn("private denial",json.dumps(self.history()))
        self.acknowledge(row)
        entered=asyncio.Event()
        async def pending(request):
            entered.set()
            await asyncio.Event().wait()
        with self.transport(pending):
            task=asyncio.create_task(self.poller().run("private-token"))
            await asyncio.wait_for(entered.wait(),timeout=2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(self.history()["runs"][0]["state"],"inspection_required")
        self.assertEqual(self.history()["pending_review"],1)

    async def test_terminal_write_failure_leaves_started_record(self):
        verify=self.journal._verify
        count=0
        def failure(conn):
            nonlocal count
            count+=1
            if count==2:
                raise sqlite3.OperationalError("simulated journal write failure")
            return verify(conn)
        async def claim(request):
            return httpx.Response(200,json=_CLAIM)
        poller=self.poller()
        with self.transport(claim),patch.object(self.journal,"_verify",side_effect=failure):
            with self.assertRaisesRegex(TaskClaimPollError,"journal completion uncertain"):
                await poller.run("private-token")
        self.assertEqual(poller.status()["state"],"inspection_required")
        self.assertEqual(self.history()["runs"][0]["state"],"started")
        with self.transport(claim),self.assertRaises(TaskClaimPollError):
            await self.poller().run("private-token")
        self.assertEqual(self.calls,1)

    async def test_abrupt_process_exit_keeps_pending_run(self):
        child=subprocess.run([sys.executable,"-c",
            "import os,sys; from platform_core.native_task_claim_journal import NativeTaskClaimJournal;"
            "NativeTaskClaimJournal(sys.argv[1]).start('a'*64,3);os._exit(0)",str(self.path)],
            capture_output=True,check=True)
        self.assertEqual(child.returncode,0)
        self.assertEqual(self.history()["runs"][0]["state"],"started")
        async def idle(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(idle),self.assertRaises(TaskClaimPollError):
            await self.poller().run("private-token")
        self.assertEqual(self.calls,0)
        self.acknowledge(self.history()["runs"][0])
        with self.transport(idle):
            self.assertEqual((await self.poller().run("private-token"))["state"],"poll_limit")

    async def test_corrupt_history_blocks_before_request(self):
        run=self.journal.start("a"*64,1)
        self.journal.finish(run,{"state":"poll_limit","rounds":1,"dispatch_enabled":False})
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE task_poll_runs SET rounds=0")
        with self.assertRaises(RuntimeError):
            self.history()
        async def idle(request):
            return httpx.Response(200,json=_IDLE)
        with self.transport(idle),self.assertRaises(TaskClaimPollError):
            await self.poller().run("private-token")
        self.assertEqual(self.calls,0)

    def test_private_file_and_exact_schema_required(self):
        with self.assertRaises(ValueError):
            NativeTaskClaimJournal.initialize(self.path)
        with self.assertRaises(ValueError):
            NativeTaskClaimJournal("relative.sqlite")
        self.path.chmod(0o644)
        with self.assertRaises(AdminError):
            NativeTaskClaimJournal(self.path)
