"""Trusted local outbox publisher with leases and at-least-once delivery.

The callback is operator-owned and must durably accept the event before returning.
It must deduplicate event_id: a crash after publishing but before acknowledgement
can redeliver an event. This is not an external distributed message broker.
"""
import asyncio
import time
from uuid import uuid4

from .context_store import Conflict, _identifier
from .task_store import TaskStore


class TaskOutboxPublisher:
    def __init__(self, tasks, tenant_id, project_id):
        if not isinstance(tasks, TaskStore):
            raise TypeError("tasks must be a TaskStore")
        _identifier(tenant_id, "tenant_id"); _identifier(project_id, "project_id")
        self.tasks, self.tenant, self.project = tasks, tenant_id, project_id
        with tasks._store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS task_outbox_retry (
                event_id TEXT PRIMARY KEY REFERENCES task_outbox(event_id) ON DELETE CASCADE,
                failures INTEGER NOT NULL, retry_at REAL NOT NULL)""")

    def _claim(self):
        with self.tasks._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT * FROM task_outbox WHERE tenant_id=? AND project_id=?
                AND delivered=0 AND (lease_until IS NULL OR lease_until<?)
                AND NOT EXISTS (SELECT 1 FROM task_outbox_retry r WHERE r.event_id=task_outbox.event_id
                    AND r.retry_at>?) ORDER BY seq LIMIT 1""",
                (self.tenant, self.project, time.time(), time.time())).fetchone()
            if row is None:
                return None
            token = str(uuid4())
            db.execute("UPDATE task_outbox SET delivery_token=?, lease_until=? WHERE seq=?",
                       (token, time.time() + 30, row["seq"]))
            event = {key:row[key] for key in ("event_id", "tenant_id", "project_id", "task_id", "revision", "status", "actor_id", "created_at")}
            return event, token

    def _finish(self, event_id, token, delivered, *, defer=False):
        with self.tasks._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute("""UPDATE task_outbox SET delivered=?, delivery_token=NULL, lease_until=NULL
                WHERE tenant_id=? AND project_id=? AND event_id=? AND delivery_token=?""",
                (int(delivered), self.tenant, self.project, event_id, token))
            if result.rowcount != 1:
                return False
            if delivered:
                db.execute("DELETE FROM task_outbox_retry WHERE event_id=?", (event_id,))
            elif defer:
                row = db.execute("SELECT failures FROM task_outbox_retry WHERE event_id=?", (event_id,)).fetchone()
                failures = min(16, (row["failures"] if row else 0) + 1)
                delay = min(300, 2 ** failures)
                db.execute("""INSERT INTO task_outbox_retry VALUES (?,?,?)
                    ON CONFLICT(event_id) DO UPDATE SET failures=excluded.failures,retry_at=excluded.retry_at""",
                    (event_id, failures, time.time() + delay))
            return True

    async def publish(self, callback, *, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        delivered = 0
        for _ in range(limit):
            claimed = await asyncio.to_thread(self._claim)
            if claimed is None:
                break
            event, token = claimed
            try:
                async with asyncio.timeout(10):
                    await callback(event)
            except BaseException:
                await asyncio.shield(asyncio.to_thread(self._finish, event["event_id"], token, False))
                raise
            if not await asyncio.to_thread(self._finish, event["event_id"], token, True):
                raise Conflict("outbox delivery lease changed; consumer must deduplicate")
            delivered += 1
        return delivered

    async def publish_isolated(self, callback, *, limit=100):
        """Bounded batch; durably defer failed events, without dropping them.

        Cancellation still propagates. A lease race is never acknowledged.
        The callback must be idempotent and durable, as with publish().
        """
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        counts = {"delivered": 0, "deferred": 0}
        for _ in range(limit):
            claimed = await asyncio.to_thread(self._claim)
            if claimed is None:
                break
            event, token = claimed
            try:
                async with asyncio.timeout(10):
                    await callback(event)
            except Exception:
                if not await asyncio.to_thread(self._finish, event["event_id"], token, False, defer=True):
                    raise Conflict("outbox delivery lease changed")
                counts["deferred"] += 1
                continue
            except BaseException:
                await asyncio.shield(asyncio.to_thread(self._finish, event["event_id"], token, False))
                raise
            if not await asyncio.to_thread(self._finish, event["event_id"], token, True):
                raise Conflict("outbox delivery lease changed")
            counts["delivered"] += 1
        return counts
