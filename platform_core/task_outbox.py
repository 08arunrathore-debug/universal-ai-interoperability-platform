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

    def _claim(self):
        with self.tasks._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT * FROM task_outbox WHERE tenant_id=? AND project_id=?
                AND delivered=0 AND (lease_until IS NULL OR lease_until<?) ORDER BY seq LIMIT 1""",
                (self.tenant, self.project, time.time())).fetchone()
            if row is None:
                return None
            token = str(uuid4())
            db.execute("UPDATE task_outbox SET delivery_token=?, lease_until=? WHERE seq=?",
                       (token, time.time() + 30, row["seq"]))
            event = {key:row[key] for key in ("event_id", "tenant_id", "project_id", "task_id", "revision", "status", "actor_id", "created_at")}
            return event, token

    def _finish(self, event_id, token, delivered):
        with self.tasks._store._connect() as db:
            result = db.execute("""UPDATE task_outbox SET delivered=?, delivery_token=NULL, lease_until=NULL
                WHERE tenant_id=? AND project_id=? AND event_id=? AND delivery_token=?""",
                (int(delivered), self.tenant, self.project, event_id, token))
            return result.rowcount == 1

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
