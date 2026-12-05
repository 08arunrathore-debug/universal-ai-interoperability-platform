"""Durable, payload-bound approval for trusted coding/connector workers.

An action is claimed once. Ambiguous/interrupted effects are never auto-retried.
Handlers are trusted operator configuration, never supplied by request payloads.
"""
from .telemetry import observed, trace_headers

import asyncio
import hashlib
import json
from uuid import uuid4

from .content_policy import check_content
from .context_store import AccessDenied, Conflict, NotFound, _identifier
from .task_store import _timestamp, _revision


class ApprovedActions:
    def __init__(self, store, handlers):
        self._store, self.handlers = store, dict(handlers)
        for key, handler in self.handlers.items():
            if not isinstance(key, tuple) or len(key) != 3:
                raise ValueError('handlers must be bound to tenant, project and kind')
            for name in key:
                _identifier(name, 'handler binding')
            if not callable(getattr(handler, 'validate', None)) or not callable(getattr(handler, 'execute', None)):
                raise ValueError('action handler must validate and execute')
        with store._connect() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS approved_actions (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, action_id TEXT NOT NULL,
                requested_by TEXT NOT NULL, idempotency_key TEXT NOT NULL, kind TEXT NOT NULL,
                payload TEXT NOT NULL, payload_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('approval','queued','running','completed','cancelled','unknown')),
                revision INTEGER NOT NULL, approver TEXT, result TEXT, updated_at TEXT NOT NULL,
                PRIMARY KEY(tenant_id,project_id,action_id),
                UNIQUE(tenant_id,project_id,requested_by,idempotency_key),
                FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id)
            );""")

    @staticmethod
    def _record(row):
        result = dict(row)
        result['payload'] = json.loads(result['payload'])
        result['result'] = json.loads(result['result']) if result['result'] else None
        return result

    @staticmethod
    def _row(db, principal, project, action):
        row = db.execute('SELECT * FROM approved_actions WHERE tenant_id=? AND project_id=? AND action_id=?',
                         (principal.tenant_id, project, action)).fetchone()
        if row is None:
            raise NotFound('action not found')
        return row

    def submit(self, principal, project_id, kind, payload, idempotency_key):
        _identifier(kind,'kind'); _identifier(idempotency_key,'idempotency_key')
        handler = self.handlers.get((principal.tenant_id, project_id, kind))
        if handler is None or not isinstance(payload, dict):
            raise ValueError('unsupported action')
        raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
        if len(raw.encode()) > 1200000:
            raise ValueError('action payload too large')
        digest = hashlib.sha256((kind + '\n' + raw).encode()).hexdigest()
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self._store._authorize(db, principal, project_id, write=True,operation='action.submit')
            self._store._check_content(db,principal,project_id,raw,idempotency_key)
            handler.validate(json.loads(raw))
            row = db.execute('SELECT * FROM approved_actions WHERE tenant_id=? AND project_id=? AND requested_by=? AND idempotency_key=?',
                             (principal.tenant_id, project_id, principal.user_id, idempotency_key)).fetchone()
            if row:
                if row['payload_hash'] != digest:
                    raise Conflict('request key already used')
                return self._record(row)
            identifier = str(uuid4())
            db.execute("INSERT INTO approved_actions VALUES (?,?,?,?,?,?,?,?,'approval',1,NULL,NULL,?)",
                       (principal.tenant_id,project_id,identifier,principal.user_id,idempotency_key,kind,raw,digest,_timestamp()))
            self._store._audit(db,principal,project_id,'action.submitted',identifier,1)
            return self._record(self._row(db,principal,project_id,identifier))

    def get(self, principal, project_id, action_id):
        _identifier(action_id,'action_id')
        with self._store._connect() as db:
            db.execute('BEGIN'); self._store._authorize(db,principal,project_id,operation='action.read')
            return self._record(self._row(db,principal,project_id,action_id))

    def decide(self, principal, project_id, action_id, approved, *, expected_revision):
        _revision(expected_revision)
        if type(approved) is not bool:
            raise ValueError('approval must be boolean')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); self._store._authorize(db,principal,project_id,write=True,operation='action.approve')
            row = self._row(db,principal,project_id,action_id)
            if row['status'] != 'approval' or row['revision'] != expected_revision:
                raise Conflict('action state changed')
            self._change(db,principal,project_id,row,'queued' if approved else 'cancelled',approver=principal.user_id)
        return self.get(principal,project_id,action_id)

    def _change(self, db, principal, project, row, status, *, approver=None, result=None):
        db.execute('UPDATE approved_actions SET status=?,revision=revision+1,approver=?,result=?,updated_at=? WHERE tenant_id=? AND project_id=? AND action_id=?',
                   (status,approver or row['approver'],json.dumps(result,ensure_ascii=False) if result is not None else None,
                    _timestamp(),principal.tenant_id,project,row['action_id']))
        self._store._audit(db,principal,project,'action.'+status,row['action_id'],row['revision']+1)

    @observed('action.run')
    async def run(self, principal, project_id, action_id, *, expected_revision):
        _revision(expected_revision)
        # SQLite work is small and serial; no lock is held across an external call.
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); self._store._authorize(db,principal,project_id,write=True,operation='action.execute')
            row = self._row(db,principal,project_id,action_id)
            if row['requested_by'] != principal.user_id:
                raise AccessDenied('only the requester may execute the approved action')
            if row['status'] != 'queued' or row['revision'] != expected_revision:
                raise Conflict('action is not queued or state changed')
            payload = json.loads(row['payload'])
            if hashlib.sha256((row['kind']+'\n'+row['payload']).encode()).hexdigest() != row['payload_hash']:
                raise Conflict('action payload integrity failure')
            handler = self.handlers.get((principal.tenant_id, project_id, row['kind']))
            if handler is None:
                raise Conflict('action handler unavailable')
            handler.validate(payload)
            self._change(db,principal,project_id,row,'running')
        result, status = None, 'unknown'
        try:
            async with asyncio.timeout(90):
                authorized=getattr(handler,'execute_authorized',None)
                if callable(authorized):
                    from .credential_broker import ActionExecution
                    context=ActionExecution(principal,project_id,action_id,expected_revision+1,row['payload_hash'])
                    result=await authorized(payload,context)
                else:
                    result = await handler.execute(payload)
            serialized = json.dumps(result,ensure_ascii=False,allow_nan=False)
            if len(serialized.encode()) > 4000000:
                raise ValueError('action result too large')
            check_content(serialized)
            status = 'completed'
        finally:
            # Even errors/cancellation may follow a committed remote side effect.
            with self._store._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db,principal,project_id,action_id)
                try:
                    self._store._authorize(db,principal,project_id,write=True,operation='action.execute')
                    if status=='completed': self._store._check_content(db,principal,project_id,serialized)
                except (AccessDenied,ValueError):
                    status, result = 'unknown', None
                if row['status'] == 'running' and row['revision'] == expected_revision + 1:
                    self._change(db,principal,project_id,row,status,result=result if status=='completed' else None)
        return self.get(principal,project_id,action_id)

    def recover(self, principal, project_id, action_id, *, expected_revision):
        """Trusted operator: fence an abandoned running action, never requeue it."""
        _revision(expected_revision)
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); self._store._authorize(db,principal,project_id,write=True,operation='action.manage')
            row = self._row(db,principal,project_id,action_id)
            if row['status'] != 'running' or row['revision'] != expected_revision:
                raise Conflict('action is not running or state changed')
            self._change(db,principal,project_id,row,'unknown')
        return self.get(principal,project_id,action_id)

    def list(self, principal, project_id, *, limit=100, after=None):
        self._store._validate_page(limit,after)
        with self._store._connect() as db:
            db.execute('BEGIN'); self._store._authorize(db,principal,project_id,operation='action.read')
            rows = db.execute('''SELECT action_id,kind,status,revision,requested_by,approver,updated_at
                FROM approved_actions WHERE tenant_id=? AND project_id=? AND action_id>?
                ORDER BY action_id LIMIT ?''', (principal.tenant_id,project_id,after or '',limit+1)).fetchall()
            return self._store._page(rows,limit,'action_id')
