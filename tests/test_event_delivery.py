import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import ContextStore, Principal
from platform_core.event_delivery import (EventInbox, SignedEventTransport, create_event_receiver,
    DeliveryUnavailable, PATH, _signature)
from platform_core.model_gateway import LocalModelTarget, ModelRegistry
from platform_core.task_outbox import TaskOutboxPublisher
from platform_core.task_store import TaskStore


class DeliveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = ContextStore(self.root / "source.sqlite")
        self.store.provision_project("tenant", "project")
        self.user = Principal("tenant", "writer")
        self.store.set_membership("tenant", "project", "writer", "writer")
        models = ModelRegistry(self.store)
        models.provision("tenant", "project", "local", LocalModelTarget("local:latest", "a"*64))
        agents = AgentRegistry(models)
        agents.provision("tenant", "project", "agent", "local", ["plan"])
        self.tasks = TaskStore(agents)
        self.publisher = TaskOutboxPublisher(self.tasks, "tenant", "project")
        self.inbox = EventInbox(self.root / "inbox.sqlite", "tenant", "project")
        self.key = b"k"*32
        self.app = create_event_receiver(self.inbox, self.key)
        self.transport = SignedEventTransport("http://127.0.0.1:8767" + PATH, "tenant", "project", self.key,
                                             transport=httpx.ASGITransport(app=self.app))

    def submit(self, key):
        return self.tasks.submit(self.user, "project", "agent", "Synthetic objective", key, ["plan"], [])

    async def test_durable_ack_replay_out_of_order_and_conflict(self):
        task = self.submit("first")
        ident = task["envelope"]["task_id"]
        self.tasks.decide(self.user, "project", ident, True, expected_revision=1)
        first, token = self.publisher._claim()
        second, token2 = self.publisher._claim()
        await self.transport(second)
        await self.transport(first)
        await self.transport(first)  # Lost acknowledgement/replay
        self.assertEqual(self.inbox.latest(ident)["revision"], 2)
        reopened = EventInbox(self.root / "inbox.sqlite", "tenant", "project")
        self.assertEqual(reopened.latest(ident), second)
        for event in ({**first, "status": "failed"}, {**first, "event_id": "different"}):
            with self.assertRaises(DeliveryUnavailable):
                await self.transport(event)
        self.assertTrue(self.publisher._finish(first["event_id"], token, True))
        self.assertTrue(self.publisher._finish(second["event_id"], token2, True))
        self.assertEqual(await self.publisher.publish(self.transport), 0)
        self.assertNotIn(b"Synthetic objective", (self.root / "inbox.sqlite").read_bytes())
        with self.assertRaises(ValueError):
            EventInbox(self.root / "inbox.sqlite", "other", "project")

    async def test_signed_receiver_rejects_bad_scope_expiry_and_duplicate_fields(self):
        self.submit("first")
        event, _ = self.publisher._claim()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),
                                     base_url="http://127.0.0.1") as client:
            async def send(raw, stamp=None, key=None):
                stamp = stamp or str(int(time.time()))
                return await client.post(PATH, content=raw, headers={
                    "X-UAIP-Timestamp": stamp, "X-UAIP-Signature": _signature(key or self.key, stamp, raw)})
            raw = json.dumps(event).encode()
            self.assertEqual((await send(raw, key=b"x"*32)).status_code, 401)
            self.assertEqual((await send(raw, stamp=str(int(time.time())-301))).status_code, 401)
            for changed in ({**event, "project_id": "elsewhere"}, {**event, "revision": True},
                            {**event, "objective": "not metadata"}):
                self.assertEqual((await send(json.dumps(changed).encode())).status_code, 422)
            self.assertEqual((await send(b'{"event_id":"a","event_id":"b"}')).status_code, 422)
            self.assertEqual((await send(b"x"*8193)).status_code, 413)
        self.assertIsNone(self.inbox.latest(event["task_id"]))

    async def test_mismatched_ack_and_redirect_never_mark_delivered(self):
        self.submit("first")
        for response in (httpx.Response(302, headers={"Location": "https://elsewhere.example"}),
                         httpx.Response(200, json={"accepted": True, "event_id": "wrong", "sha256": "wrong"})):
            transport = SignedEventTransport("https://receiver.example"+PATH, "tenant", "project", self.key,
                                             transport=httpx.MockTransport(lambda req: response))
            with self.assertRaises(DeliveryUnavailable):
                await self.publisher.publish(transport)
        self.assertEqual(await self.publisher.publish(self.transport), 1)

    async def test_failure_isolation_persists_backoff_and_retries(self):
        first = self.submit("first")["envelope"]["task_id"]
        second = self.submit("second")["envelope"]["task_id"]
        async def fail_first(event):
            if event["task_id"] == first:
                raise DeliveryUnavailable("fixture")
            await self.transport(event)
        now = time.time()
        with patch("platform_core.task_outbox.time.time", return_value=now):
            self.assertEqual(await self.publisher.publish_isolated(fail_first), {"delivered": 1, "deferred": 1})
            self.assertIsNone(self.inbox.latest(first))
            self.assertIsNotNone(self.inbox.latest(second))
            reopened = TaskOutboxPublisher(self.tasks, "tenant", "project")
            self.assertEqual(await reopened.publish_isolated(self.transport), {"delivered": 0, "deferred": 0})
        with patch("platform_core.task_outbox.time.time", return_value=now+3):
            self.assertEqual(await reopened.publish_isolated(self.transport), {"delivered": 1, "deferred": 0})
        self.assertIsNotNone(self.inbox.latest(first))
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM task_outbox_retry").fetchone()[0], 0)
