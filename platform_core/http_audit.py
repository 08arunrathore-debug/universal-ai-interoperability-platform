"""Durable HTTP admission/outcome metadata, without paths, tokens or bodies."""
import asyncio
from contextvars import ContextVar
from datetime import datetime, timezone
import sqlite3
from uuid import uuid4

from .context_store import Principal

_request = ContextVar('uaip_http_audit_request', default=None)
_METHODS = frozenset({'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'})
_OPERATIONS = frozenset({'http.admitted', 'http.read', 'http.request', 'http.authentication_failed',
                         'http.access_denied', 'http.rejected', 'http.service_failed', 'http.interrupted'})


def verified_actor(principal):
    """Called only after trusted authentication and identity/workload mapping."""
    current = _request.get()
    if current is not None and isinstance(principal, Principal):
        current['principal'] = principal


class SecurityEvents:
    def __init__(self, store):
        self.store = store
        with store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS security_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT,project_id TEXT,actor_id TEXT,resource_id TEXT,
                operation TEXT NOT NULL,outcome TEXT NOT NULL,created_at TEXT NOT NULL,
                request_id TEXT NOT NULL,method TEXT NOT NULL,status INTEGER)''')

    def record(self, request_id, method, operation, outcome, status=None, principal=None):
        if (operation not in _OPERATIONS or outcome not in ('attempt', 'success', 'denied', 'failed', 'cancelled')
                or method not in _METHODS | {'OTHER'} or not isinstance(request_id, str) or len(request_id) != 36
                or status is not None and (type(status) is not int or not 100 <= status <= 599)
                or principal is not None and not isinstance(principal, Principal)):
            raise ValueError('fixed security event metadata required')
        with self.store._connect() as db:
            db.execute('''INSERT INTO security_events
                (event_id,tenant_id,actor_id,operation,outcome,created_at,request_id,method,status)
                VALUES (?,?,?,?,?,?,?,?,?)''',
                       (str(uuid4()), principal.tenant_id if principal else None,
                        principal.user_id if principal else None, operation, outcome,
                        datetime.now(timezone.utc).isoformat(), request_id, method, status))


class _AuditUnavailable(Exception):
    pass


class HTTPAuditMiddleware:
    def __init__(self, app, store):
        self.app, self.events = app, SecurityEvents(store)

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        request_id = str(uuid4())
        method = scope.get('method') if scope.get('method') in _METHODS else 'OTHER'
        state = {}; token = _request.set(state)
        started = False

        async def record(operation, outcome, status=None):
            try:
                await asyncio.to_thread(self.events.record, request_id, method, operation, outcome,
                                        status, state.get('principal'))
            except (sqlite3.Error, OSError):
                raise _AuditUnavailable() from None

        async def unavailable():
            await send({'type': 'http.response.start', 'status': 503,
                        'headers': [(b'content-type', b'application/json'), (b'cache-control', b'no-store')]})
            await send({'type': 'http.response.body', 'body': b'{"detail":"Security audit unavailable"}'})

        async def audited_send(message):
            nonlocal started
            if message['type'] == 'http.response.start':
                status = int(message['status'])
                operation, outcome = (
                    ('http.authentication_failed', 'denied') if status == 401 else
                    ('http.access_denied', 'denied') if status == 403 else
                    ('http.service_failed', 'failed') if status >= 500 else
                    ('http.rejected', 'denied') if status >= 400 else
                    ('http.read' if method in ('GET', 'HEAD') else 'http.request', 'success'))
                await record(operation, outcome, status)
                started = True
            await send(message)

        try:
            await record('http.admitted', 'attempt')
            await self.app(scope, receive, audited_send)
        except _AuditUnavailable:
            if not started:
                await unavailable()
            else:
                raise
        except BaseException as error:
            # The admission remains durable even if outcome logging fails.
            try:
                await record('http.interrupted', 'cancelled' if isinstance(error, asyncio.CancelledError) else 'failed')
            except _AuditUnavailable:
                pass
            raise
        finally:
            _request.reset(token)
