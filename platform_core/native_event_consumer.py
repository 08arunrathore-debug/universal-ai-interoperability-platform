"""Independent file-backed native event consumer and bounded one-shot pull.

A durable event is only metadata, never a task execution or external action grant.
No automatic retry after uncertain network or database outcomes.
"""
import asyncio
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
from urllib.parse import quote

import httpx

from .context_store import Conflict, _identifier
from .event_delivery import DeliveryUnavailable, _unique
from .postgres_execution_outbox import _KINDS

_FIELDS={"tenant_id","project_id","task_id","event_id","kind","created_at"}


def _event(event,tenant,project):
    if type(event) is not dict or set(event)!=_FIELDS:
        raise ValueError("exact native event metadata required")
    for field in ("tenant_id","project_id","task_id","event_id"):
        _identifier(event[field],field)
    if (event["tenant_id"]!=tenant or event["project_id"]!=project
            or event["kind"] not in _KINDS or type(event["created_at"]) not in (int,float)
            or not math.isfinite(event["created_at"]) or event["created_at"]<=0):
        raise ValueError("invalid or out-of-scope event")
    raw=json.dumps(event,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
    if len(raw)>8192:
        raise ValueError("event exceeds limit")
    return raw


class NativeEventInbox:
    """One operator-bound private database; deduplicate exact immutable event IDs."""
    def __init__(self,path,tenant,project):
        self.tenant=_identifier(tenant,"tenant")
        self.project=_identifier(project,"project")
        root=Path(path).absolute()
        if root.parent.resolve(strict=True)!=root.parent:
            raise ValueError("canonical private parent required")
        parent=root.parent.stat()
        if parent.st_uid!=os.geteuid() or parent.st_mode&0o077:
            raise ValueError("private operator-owned parent required")
        try:
            fd=os.open(root,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        info=root.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("private regular inbox file required")
        self.path=str(root)
        with closing(self._connect()) as db,db:
            db.executescript("""CREATE TABLE IF NOT EXISTS native_event_binding(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant TEXT NOT NULL, project TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS native_event_inbox(
                event_id TEXT PRIMARY KEY, digest TEXT NOT NULL, event_json TEXT NOT NULL);""")
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO native_event_binding VALUES (1,?,?)",(tenant,project))
            if db.execute("SELECT tenant,project FROM native_event_binding").fetchone()!=(tenant,project):
                raise ValueError("inbox bound to another project")

    def _connect(self):
        db=sqlite3.connect(self.path,timeout=5)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def accept(self,event):
        raw=_event(event,self.tenant,self.project)
        digest=hashlib.sha256(raw).hexdigest()
        with closing(self._connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute("SELECT digest,event_json FROM native_event_inbox WHERE event_id=?",
                                (event["event_id"],)).fetchone()
            if existing:
                if existing!=(digest,raw.decode()):
                    raise Conflict("event ID content changed")
                inserted=False
            else:
                db.execute("INSERT INTO native_event_inbox VALUES (?,?,?)",(event["event_id"],digest,raw.decode()))
                inserted=True
        return inserted


async def _post(client,path,body=None):
    # Client, base URL, credentials and verified TLS are trusted operator inputs.
    # No redirects, unbounded response buffering or retry.
    try:
        async with asyncio.timeout(8),client.stream("POST",path,json=body,follow_redirects=False,
                headers={"Accept":"application/json","Accept-Encoding":"identity"}) as response:
            if (response.status_code!=200
                    or response.headers.get("content-encoding","identity").lower()!="identity"
                    or response.headers.get("content-type","").split(";",1)[0].strip().lower()!="application/json"):
                raise ValueError("unexpected response")
            raw=bytearray()
            async for chunk in response.aiter_bytes():
                if len(raw)+len(chunk)>16384:
                    raise ValueError("response too large")
                raw.extend(chunk)
        return json.loads(raw,object_pairs_hook=_unique)
    except (httpx.HTTPError,TimeoutError,ValueError,TypeError,UnicodeError,RecursionError):
        raise DeliveryUnavailable("Delivery outcome uncertain; inspect or await lease expiry") from None


async def consume_once(client,inbox):
    """Commit metadata locally before confirming the lease; no auto-retry.

    Supply a trusted HTTPS AsyncClient with mTLS, OAuth, finite timeout, an
    exact origin and trust_env=False. An uncertain ack leaves durable dedup
    evidence for the next delivery. This does not perform side effects.
    """
    if (not isinstance(client,httpx.AsyncClient) or not isinstance(inbox,NativeEventInbox)
            or client.base_url.scheme!="https" or not client.base_url.host
            or client.base_url.userinfo or client.base_url.query or client.base_url.fragment
            or client.base_url.path!="/"):
        raise ValueError("trusted exact HTTPS origin and bound inbox required")
    root="/v1/projects/"+quote(inbox.project,safe="")+"/execution-events"
    envelope=await _post(client,root+"/claim")
    if type(envelope) is not dict or set(envelope)!={"delivery"}:
        raise DeliveryUnavailable("Invalid delivery envelope")
    delivery=envelope["delivery"]
    if delivery is None:
        return None
    try:
        if type(delivery) is not dict or set(delivery)!={"event","token","attempt","expires_at"}:
            raise ValueError("invalid delivery")
        token=_identifier(delivery["token"],"lease token")
        if (type(delivery["attempt"]) is not int or not 1<=delivery["attempt"]<=2147483647
                or type(delivery["expires_at"]) not in (float,int)
                or not math.isfinite(delivery["expires_at"]) or delivery["expires_at"]<=0):
            raise ValueError("invalid lease")
        event=delivery["event"]
        inserted=await asyncio.to_thread(inbox.accept,event)
    except (ValueError,TypeError,OverflowError,UnicodeError,Conflict,sqlite3.Error):
        raise DeliveryUnavailable("Inbox did not accept event; leave lease for inspection or expiry") from None
    receipt=await _post(client,root+"/"+quote(event["event_id"],safe="")+"/finish",
                        {"token":token,"acknowledged":True})
    if receipt!={"status":"acknowledged"}:
        raise DeliveryUnavailable("Delivery acknowledgement unconfirmed")
    return {"event_id":event["event_id"],"inserted":inserted}
