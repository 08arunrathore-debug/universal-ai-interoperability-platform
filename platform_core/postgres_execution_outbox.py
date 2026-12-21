"""Transactional metadata outbox, append-only leases and receipts.

No dispatch authority. A trusted, tenant/project-bound consumer must durably
deduplicate event_id before acknowledging. An expired lease can redeliver.
"""
import asyncio
import math
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier
from .content_policy import ContentRejected
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_execution_attempts import _clock
from .postgres_knowledge_authorization import _subject
from .postgres_task_intents import PostgresTaskIntentStore

_SCOPE="tenant_id=%s AND project_id=%s"
_EVENT=_SCOPE+" AND event_id=%s"
_KINDS=frozenset(("intent.approval","intent.approved","intent.cancelled","execution.admitted",
    "execution.claimed","execution.started","execution.completed","execution.unknown"))
_HIDDEN=(AccessDenied,NotFound,IntegrityError,ContentRejected,Conflict)
_LEASE=("attempt","token","worker","leased_at","expires_at")
_RECEIPT=("token","worker","status","finished_at","retry_at")


def _now(conn):
    return _clock(conn).timestamp()


def _time(value):
    if type(value) not in (int,float) or not math.isfinite(value) or value<=0:
        raise IntegrityError("invalid outbox timestamp")
    return value


def _retry(attempt):
    return min(300,2**min(attempt,9))


def _latest(conn,key,event):
    row=conn.execute("SELECT "+", ".join(_LEASE)+" FROM uai_persistence.outbox_leases WHERE "+
        _EVENT+" ORDER BY attempt DESC LIMIT 1",(*key,event)).fetchone()
    if row is None:
        return None,None
    lease=dict(zip(_LEASE,row,strict=True))
    n=lease["attempt"]
    if type(n) is not int or not 1<=n<=2147483647 or _time(lease["expires_at"])!=_time(lease["leased_at"])+30:
        raise IntegrityError("invalid outbox lease")
    receipt=conn.execute("SELECT "+", ".join(_RECEIPT)+" FROM uai_persistence.outbox_receipts WHERE "+
        _EVENT+" AND attempt=%s",(*key,event,n)).fetchone()
    if receipt is None:
        return lease,None
    receipt=dict(zip(_RECEIPT,receipt,strict=True))
    stamp=_time(receipt["finished_at"])
    if (receipt["token"]!=lease["token"] or receipt["worker"]!=lease["worker"]
            or not lease["leased_at"]<=stamp<lease["expires_at"]):
        raise IntegrityError("invalid delivery receipt")
    if receipt["status"]=="acknowledged" and receipt["retry_at"] is None:
        return lease,receipt
    if receipt["status"]!="deferred" or _time(receipt["retry_at"])!=stamp+_retry(n):
        raise IntegrityError("invalid delivery retry")
    return lease,receipt


class PostgresExecutionOutbox:
    def __init__(self,database):
        self._tx=PostgresContextStore(database)._transaction
        self._intents=PostgresTaskIntentStore(database)

    def _authorize(self,conn,principal,project):
        authorize_project(conn,principal,project,operation="task.outbox.deliver")
        key=(principal.tenant_id,project)
        if _subject(conn,*key,principal.user_id)[1]!="service":
            raise AccessDenied("dedicated delivery service required")
        return key

    def _visible(self,conn,principal,project,task,kind,created):
        self._intents._load(conn,principal,project,task)
        if kind not in _KINDS:
            raise IntegrityError("invalid outbox event kind")
        _time(created)

    def admission_event(self,principal,project,task_id):
        """Read an immutable admission notification without consuming it.

        This is a reconciliation hint, not execution authority. Global
        delivery leases and acknowledgement receipts are not affected.
        """
        _identifier(task_id,"task_id")
        with self._tx(read_only=True) as conn:
            key=self._authorize(conn,principal,project)
            return self._admission_event(conn,key,principal,project,task_id)

    def admission_events(self,principal,project,task_ids):
        """Bounded trusted-host read of explicitly selected admission notifications."""
        if type(task_ids) not in (list,tuple) or not 1<=len(task_ids)<=1024:
            raise ValueError("bounded explicit task inventory required")
        for task in task_ids:
            _identifier(task,"task_id")
        if len(set(task_ids))!=len(task_ids):
            raise ValueError("unique admission task IDs required")
        with self._tx(read_only=True) as conn:
            key=self._authorize(conn,principal,project)
            return [self._admission_event(conn,key,principal,project,task) for task in task_ids]

    def _admission_event(self,conn,key,principal,project,task_id):
        row=conn.execute("""SELECT event_id,created_at FROM uai_persistence.execution_outbox
            WHERE tenant_id=%s AND project_id=%s AND task_id=%s AND kind='execution.admitted'""",
            (*key,task_id)).fetchone()
        if row is None:
            raise NotFound("admission notification unavailable")
        event,created=row
        self._visible(conn,principal,project,task_id,"execution.admitted",created)
        if _time(created)>_now(conn):
            raise IntegrityError("event timestamp ahead of database clock")
        try:
            _identifier(event,"event_id")
        except ValueError:
            raise IntegrityError("invalid admission event ID") from None
        return dict(event_id=event,task_id=task_id,kind="execution.admitted")

    def claim(self,principal,project):
        with self._tx(read_only=False) as conn:
            key=self._authorize(conn,principal,project)
            cursor=""
            while True:
                rows=conn.execute("""SELECT e.event_id,e.task_id,e.kind,e.created_at
                    FROM uai_persistence.execution_outbox e
                    WHERE e.tenant_id=%s AND e.project_id=%s AND e.event_id>%s
                    AND NOT EXISTS (SELECT 1 FROM uai_persistence.outbox_receipts r
                        WHERE r.tenant_id=e.tenant_id AND r.project_id=e.project_id AND r.event_id=e.event_id
                        AND r.status='acknowledged') ORDER BY e.event_id LIMIT 64""",(*key,cursor)).fetchall()
                for event,task,kind,created in rows:
                    try:
                        self._visible(conn,principal,project,task,kind,created)
                    except _HIDDEN:
                        continue
                    lease,receipt=_latest(conn,key,event)
                    now=_now(conn)
                    if created>now:
                        raise IntegrityError("event timestamp ahead of database clock")
                    if lease is not None:
                        if lease["leased_at"]>now or (receipt and receipt["finished_at"]>now):
                            raise IntegrityError("delivery clock moved backwards")
                        if receipt is None and lease["expires_at"]>now:
                            continue
                        if receipt is not None and (receipt["status"]=="acknowledged" or receipt["retry_at"]>now):
                            continue
                    n=lease["attempt"]+1 if lease else 1
                    if n>2147483647:
                        raise Conflict("delivery attempt limit reached; operator inspection required")
                    token=str(uuid4())
                    conn.execute("""INSERT INTO uai_persistence.outbox_leases
                        (tenant_id,project_id,event_id,attempt,token,worker,leased_at,expires_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,event,n,token,principal.user_id,now,now+30))
                    return {"event":{"tenant_id":key[0],"project_id":project,"event_id":event,
                        "task_id":task,"kind":kind,"created_at":created},"token":token,"attempt":n,"expires_at":now+30}
                if len(rows)<64:
                    return None
                cursor=rows[-1][0]

    def finish(self,principal,project,event_id,token,*,acknowledged):
        _identifier(event_id,"event_id")
        _identifier(token,"lease token")
        if type(acknowledged) is not bool:
            raise ValueError("explicit delivery outcome required")
        with self._tx(read_only=False) as conn:
            key=self._authorize(conn,principal,project)
            row=conn.execute("SELECT task_id,kind,created_at FROM uai_persistence.execution_outbox WHERE "+
                _EVENT,(*key,event_id)).fetchone()
            if row is None:
                raise NotFound("event unavailable")
            self._visible(conn,principal,project,*row)
            lease,receipt=_latest(conn,key,event_id)
            now=_now(conn)
            if (lease is None or receipt is not None or lease["token"]!=token or lease["worker"]!=principal.user_id
                    or not lease["leased_at"]<=now<lease["expires_at"]):
                raise Conflict("delivery lease changed or expired")
            status="acknowledged" if acknowledged else "deferred"
            retry=None if acknowledged else now+_retry(lease["attempt"])
            conn.execute("""INSERT INTO uai_persistence.outbox_receipts
                (tenant_id,project_id,event_id,attempt,token,worker,status,finished_at,retry_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,event_id,lease["attempt"],token,
                principal.user_id,status,now,retry))
        return status

    async def publish(self,principal,project,callback,*,limit=50):
        """Trusted callback must durably accept/deduplicate before returning.

        No auto retry of a transaction with unknown commit. Cancellation or
        crash leaves the lease to expire. Never use events as execution grants.
        """
        if type(limit) is not int or not 1<=limit<=100 or not callable(callback):
            raise ValueError("bounded batch and trusted callback required")
        counts={"acknowledged":0,"deferred":0}
        for _ in range(limit):
            delivery=await asyncio.to_thread(self.claim,principal,project)
            if delivery is None:
                break
            event=delivery["event"]
            try:
                async with asyncio.timeout(10):
                    await callback(dict(event))
            except Exception:
                acknowledged=False
            else:
                acknowledged=True
            status=await asyncio.to_thread(self.finish,principal,project,event["event_id"],
                delivery["token"],acknowledged=acknowledged)
            counts[status]+=1
        return counts

