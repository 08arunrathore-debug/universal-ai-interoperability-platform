"""Signed, metadata-only delivery to a separately persisted task event inbox."""
import asyncio
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import sqlite3
import time

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .body_limit import BodyLimitMiddleware
from .context_store import Conflict, _identifier
from .egress import EgressTransport, networks

FIELDS = {"event_id", "tenant_id", "project_id", "task_id", "revision", "status", "actor_id", "created_at"}
STATUSES = {"submitted", "validated", "queued", "running", "approval", "cancelled", "failed",
            "finalizing", "completed", "artifact_stored"}
PATH = "/v1/task-events"
MAX_BYTES = 8192


class DeliveryUnavailable(Exception):
    pass


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate field")
        result[name] = value
    return result


def _key(key):
    if not isinstance(key, bytes) or not 32 <= len(key) <= 128:
        raise ValueError("private signing key of 32–128 bytes required")
    return key


def _event(event, tenant, project):
    if not isinstance(event, dict) or set(event) != FIELDS:
        raise ValueError("exact task event metadata required")
    for field in ("event_id", "tenant_id", "project_id", "task_id", "actor_id"):
        _identifier(event[field], field)
    if event["tenant_id"] != tenant or event["project_id"] != project:
        raise ValueError("event outside configured binding")
    if type(event["revision"]) is not int or not 1 <= event["revision"] < 2**63:
        raise ValueError("invalid revision")
    if not isinstance(event["status"], str) or event["status"] not in STATUSES:
        raise ValueError("invalid status")
    stamp = event["created_at"]
    if not isinstance(stamp, str) or len(stamp) > 40:
        raise ValueError("invalid creation time")
    parsed = datetime.fromisoformat(stamp)
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("UTC creation time required")
    raw = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("event exceeds limit")
    return raw


def _signature(key, stamp, raw):
    return hmac.new(key, b"uaip-task-event-v1." + stamp.encode("ascii") + b"." + raw,
                    hashlib.sha256).hexdigest()


class EventInbox:
    """One trusted project binding and separate SQLite database; no task execution."""
    def __init__(self, path, tenant, project):
        if str(path) == ":memory:":
            raise ValueError("file-backed inbox required")
        self.path = str(path)
        self.tenant = _identifier(tenant, "tenant_id")
        self.project = _identifier(project, "project_id")
        with closing(self._connect()) as db, db:
            db.executescript("""CREATE TABLE IF NOT EXISTS event_inbox_binding (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant_id TEXT NOT NULL, project_id TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS event_inbox (
                event_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, revision INTEGER NOT NULL,
                digest TEXT NOT NULL, event_json TEXT NOT NULL, UNIQUE(task_id,revision));
                CREATE INDEX IF NOT EXISTS event_inbox_latest ON event_inbox(task_id,revision DESC);""")
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO event_inbox_binding VALUES (1,?,?)", (tenant, project))
            if tuple(db.execute("SELECT tenant_id,project_id FROM event_inbox_binding").fetchone()) != (tenant, project):
                raise ValueError("inbox already bound to another project")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def accept(self, event):
        raw = _event(event, self.tenant, self.project)
        digest = hashlib.sha256(raw).hexdigest()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT digest FROM event_inbox WHERE event_id=?", (event["event_id"],)).fetchone()
            if existing:
                if existing["digest"] != digest:
                    raise Conflict("event ID reused")
            else:
                if db.execute("SELECT 1 FROM event_inbox WHERE task_id=? AND revision=?",
                              (event["task_id"], event["revision"])).fetchone():
                    raise Conflict("task revision already represented")
                db.execute("INSERT INTO event_inbox VALUES (?,?,?,?,?)",
                           (event["event_id"], event["task_id"], event["revision"], digest, raw.decode()))
        # Commit precedes receipt.
        return {"accepted": True, "event_id": event["event_id"], "sha256": digest}

    def latest(self, task_id):
        _identifier(task_id, "task_id")
        with closing(self._connect()) as db:
            row = db.execute("SELECT event_json FROM event_inbox WHERE task_id=? ORDER BY revision DESC LIMIT 1",
                             (task_id,)).fetchone()
        return json.loads(row["event_json"]) if row else None


def create_event_receiver(inbox, signing_key):
    if not isinstance(inbox, EventInbox):
        raise TypeError("trusted inbox required")
    key = _key(signing_key)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimitMiddleware, max_body_bytes=MAX_BYTES)

    @app.post(PATH)
    async def receive(request: Request):
        def respond(status, body):
            return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})
        stamps = request.headers.getlist("x-uaip-timestamp")
        signatures = request.headers.getlist("x-uaip-signature")
        if len(stamps) != 1 or len(signatures) != 1:
            return respond(401, {"detail": "Invalid event authentication"})
        stamp, signature = stamps[0], signatures[0]
        if (len(stamp) != 10 or not stamp.isascii() or not stamp.isdigit()
                or abs(time.time() - int(stamp)) > 300 or len(signature) != 64
                or any(c not in "0123456789abcdef" for c in signature)):
            return respond(401, {"detail": "Invalid event authentication"})
        raw = await request.body()
        if not hmac.compare_digest(signature, _signature(key, stamp, raw)):
            return respond(401, {"detail": "Invalid event authentication"})
        try:
            if request.headers.get("content-encoding", "identity").lower() != "identity":
                raise ValueError("encoding unsupported")
            event = json.loads(raw, object_pairs_hook=_unique)
            receipt = await asyncio.to_thread(inbox.accept, event)
        except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError):
            return respond(422, {"detail": "Invalid event metadata"})
        except Conflict:
            return respond(409, {"detail": "Conflicting event"})
        except sqlite3.Error:
            return respond(503, {"detail": "Inbox unavailable"})
        return respond(200, receipt)

    return app


class SignedEventTransport:
    """Exact fixed HTTPS destination; literal loopback HTTP for development."""
    def __init__(self, url, tenant, project, signing_key, *, allowed_networks=(), transport=None):
        parsed = httpx.URL(url)
        if (parsed.path != PATH or parsed.scheme not in ("http", "https") or not parsed.host or parsed.userinfo
                or parsed.query or parsed.fragment
                or (parsed.scheme == "http" and parsed.host not in ("127.0.0.1", "::1"))):
            raise ValueError("fixed HTTPS or literal loopback event endpoint required")
        self.url, self.key = str(parsed), _key(signing_key)
        self.tenant = _identifier(tenant, "tenant_id")
        self.project = _identifier(project, "project_id")
        self.networks = tuple(str(n) for n in networks(allowed_networks))
        self.transport = transport

    async def __call__(self, event):
        raw = _event(event, self.tenant, self.project)
        stamp = str(int(time.time()))
        expected = {"accepted": True, "event_id": event["event_id"],
                    "sha256": hashlib.sha256(raw).hexdigest()}
        try:
            async with asyncio.timeout(8), httpx.AsyncClient(
                    transport=self.transport if self.transport is not None else EgressTransport(
                        self.url, allowed_networks=self.networks, allow_loopback_http=True),
                    timeout=7, follow_redirects=False, trust_env=False) as client:
                async with client.stream("POST", self.url, content=raw, headers={
                    "Content-Type": "application/json", "Accept": "application/json",
                    "Accept-Encoding": "identity", "X-UAIP-Timestamp": stamp,
                    "X-UAIP-Signature": _signature(self.key, stamp, raw),
                }) as response:
                    if (response.status_code != 200
                            or response.headers.get("content-encoding", "identity").lower() != "identity"
                            or response.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
                        raise ValueError("invalid receipt response")
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(data) + len(chunk) > 4096:
                            raise ValueError("receipt exceeds limit")
                        data.extend(chunk)
            receipt = json.loads(data, object_pairs_hook=_unique)
            if (not isinstance(receipt, dict) or receipt.get("accepted") is not True or receipt != expected):
                raise ValueError("receipt mismatch")
        except (httpx.HTTPError, ValueError, TypeError, UnicodeError, OverflowError, RecursionError, TimeoutError):
            raise DeliveryUnavailable("Task event delivery unconfirmed") from None
