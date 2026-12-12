"""Initial durable local text-task lifecycle with explicit approval and event outbox.

Store methods accept trusted authenticated principals. Only registered local text
agents can be selected. Internal claim/finish/recovery methods belong to trusted
workers, not client APIs. This is not Temporal or a secure coding runtime.
"""
from datetime import datetime, timezone
import hashlib
import json
import time
from uuid import uuid4

from .agent_registry import AgentRegistry, _capabilities
from .content_policy import check_content
from .cost_ledger import CostLedger
from .context_store import AccessDenied, Conflict, NotFound, _identifier, _text


def _revision(value):
    if type(value) is not int or not 1 <= value < 2**63 - 1:
        raise ValueError("expected_revision must be a positive integer")


def _timestamp():
    return datetime.now(timezone.utc).isoformat()


class TaskStore:
    def __init__(self, agents):
        if not isinstance(agents, AgentRegistry):
            raise TypeError("agents must be an AgentRegistry")
        self.agents, self._store = agents, agents._store
        with self._store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tasks (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, task_id TEXT NOT NULL,
                    requested_by TEXT NOT NULL, idempotency_key TEXT NOT NULL, request_hash TEXT NOT NULL,
                    envelope TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN
                        ('submitted','validated','queued','running','approval','cancelled','failed','finalizing','completed','artifact_stored')),
                    revision INTEGER NOT NULL CHECK(revision>0),
                    result TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    approval_by TEXT, claim_token TEXT, deadline REAL,
                    PRIMARY KEY(tenant_id, project_id, task_id),
                    UNIQUE(tenant_id, project_id, requested_by, idempotency_key),
                    FOREIGN KEY(tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
                );
                CREATE TABLE IF NOT EXISTS task_context_refs (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, task_id TEXT NOT NULL,
                    context_id TEXT NOT NULL, version INTEGER NOT NULL,
                    PRIMARY KEY(tenant_id, project_id, task_id, context_id, version),
                    FOREIGN KEY(tenant_id, project_id, task_id) REFERENCES tasks(tenant_id, project_id, task_id),
                    FOREIGN KEY(tenant_id, project_id, context_id, version)
                        REFERENCES context_revisions(tenant_id, project_id, context_id, version)
                );
                CREATE TABLE IF NOT EXISTS task_authorizations (
                    authorization_ref TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, requested_by TEXT NOT NULL, policy_version TEXT NOT NULL,
                    decision TEXT NOT NULL, created_at TEXT NOT NULL,
                    FOREIGN KEY(tenant_id, project_id, task_id) REFERENCES tasks(tenant_id, project_id, task_id)
                );
                CREATE TABLE IF NOT EXISTS task_outbox (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, task_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, status TEXT NOT NULL, actor_id TEXT NOT NULL,
                    created_at TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0,
                    delivery_token TEXT, lease_until REAL,
                    FOREIGN KEY(tenant_id, project_id, task_id) REFERENCES tasks(tenant_id, project_id, task_id)
                );
                CREATE INDEX IF NOT EXISTS task_outbox_pending ON task_outbox(delivered, lease_until, seq);
                CREATE INDEX IF NOT EXISTS tasks_recovery_due
                    ON tasks(tenant_id, project_id, deadline, task_id) WHERE status='running';
            """)

        self.costs = CostLedger(self._store)

    @staticmethod
    def _record(row):
        envelope = json.loads(row["envelope"])
        envelope["status"] = row["status"]
        return {"envelope":envelope, "revision":row["revision"],
                "created_at":row["created_at"], "updated_at":row["updated_at"],
                "approval_by":row["approval_by"], "result":json.loads(row["result"]) if row["result"] else None}

    @staticmethod
    def _row(db, principal, project_id, task_id, *, check_documents=True):
        row = db.execute("SELECT * FROM tasks WHERE tenant_id=? AND project_id=? AND task_id=?",
                         (principal.tenant_id, project_id, task_id)).fetchone()
        if row is None:
            raise NotFound("task not found")
        if check_documents:
            from .document_policy import enforce
            enforce(db, principal, project_id, 'task', task_id)
        return row

    def _event(self, db, principal, project_id, task_id, revision, status):
        db.execute("""INSERT INTO task_outbox
            (event_id, tenant_id, project_id, task_id, revision, status, actor_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (str(uuid4()), principal.tenant_id, project_id, task_id, revision, status, principal.user_id, _timestamp()))
        self._store._audit(db, principal, project_id, "task." + status, task_id, revision)

    def submit(self, principal, project_id, agent_id, objective, idempotency_key, capabilities, context_refs,
               *, max_tokens=256, max_runtime_seconds=60, _parent_task_id=None):
        _identifier(idempotency_key, "idempotency_key"); _identifier(agent_id, "agent_id")
        _text(objective, "objective", 16384)
        requested = _capabilities(capabilities)
        if type(max_tokens) is not int or not 1 <= max_tokens <= 4096:
            raise ValueError("invalid token budget")
        if type(max_runtime_seconds) is not int or not 1 <= max_runtime_seconds <= 90:
            raise ValueError("runtime budget must be between 1 and 90 seconds")
        if not isinstance(context_refs, list) or len(context_refs) > 16:
            raise ValueError("context_refs must contain at most 16 pinned references")
        refs = []
        for ref in context_refs:
            if not isinstance(ref, dict) or set(ref) != {"context_id", "version"}:
                raise ValueError("invalid context reference")
            _identifier(ref["context_id"], "context_id")
            if type(ref["version"]) is not int or not 1 <= ref["version"] < 2**63:
                raise ValueError("invalid context revision")
            _identifier(ref["context_id"] + "@" + str(ref["version"]), "context reference")
            refs.append((ref["context_id"], ref["version"]))
        if len(set(refs)) != len(refs):
            raise ValueError("duplicate context reference")
        refs.sort()
        request_parts = [agent_id, objective, requested, refs, max_tokens, max_runtime_seconds]
        if _parent_task_id is not None:
            _identifier(_parent_task_id, "parent_task_id")
            request_parts.append(_parent_task_id)
        digest = hashlib.sha256(json.dumps(request_parts,
                                         ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='task.submit')
            self._store._check_content(db,principal,project_id,objective,idempotency_key)
            existing = db.execute("""SELECT * FROM tasks WHERE tenant_id=? AND project_id=?
                AND requested_by=? AND idempotency_key=?""",
                (principal.tenant_id, project_id, principal.user_id, idempotency_key)).fetchone()
            if existing:
                if existing["request_hash"] != digest:
                    raise Conflict("idempotency key already used for a different request")
                from .document_policy import enforce
                enforce(db, principal, project_id, 'task', existing['task_id'])
                return self._record(existing)
            agent = self.agents.resolve(db, principal, project_id, agent_id, requested, write=True)
            target = self.agents.models.resolve(db, principal, project_id, agent["model_id"], write=True)
            if max_tokens > target.max_tokens:
                raise ValueError("task exceeds deployment token limit")
            from .document_policy import enforce
            for context_id, version in refs:
                enforce(db, principal, project_id, 'context', context_id)
                if not db.execute("""SELECT 1 FROM context_revisions WHERE tenant_id=? AND project_id=?
                    AND context_id=? AND version=?""", (principal.tenant_id, project_id, context_id, version)).fetchone():
                    raise NotFound("context revision not found")
            task_id, trace_id = str(uuid4()), str(uuid4())
            hop_count = 0
            if _parent_task_id is not None:
                self._store._authorize(db,principal,project_id,write=True,operation='task.delegate')
                parent = self._row(db, principal, project_id, _parent_task_id)
                if parent['requested_by'] != principal.user_id:
                    raise AccessDenied("only the requester may delegate this local task")
                if parent['status'] != 'completed':
                    raise Conflict("parent task must be completed before delegation")
                parent_envelope = json.loads(parent['envelope'])
                trace_id = parent_envelope['trace_id']; hop_count = parent_envelope['hop_count'] + 1
                totals = db.execute("""SELECT COUNT(*), SUM(json_extract(envelope,'$.budget.max_tokens')) FROM tasks
                    WHERE tenant_id=? AND project_id=? AND json_extract(envelope,'$.trace_id')=?""",
                    (principal.tenant_id, project_id, trace_id)).fetchone()
                if hop_count > 8 or totals[0] >= 32 or totals[1] + max_tokens > 4096:
                    raise Conflict("delegation trace budget exhausted")
            envelope = {"task_id":task_id, "trace_id":trace_id, "parent_task_id":_parent_task_id,
                "tenant_id":principal.tenant_id, "project_id":project_id, "requested_by":principal.user_id,
                "source_agent":"unattributed-client", "target_agent":agent_id, "objective":objective,
                "context_refs":[f"{identifier}@{version}" for identifier, version in refs],
                "allowed_capabilities":requested, "hop_count":hop_count, "idempotency_key":idempotency_key,
                "policy_version":"local-text-v1", "authorization_ref":str(uuid4()),
                "budget":{"max_tokens":max_tokens,"max_cost_usd":0,"max_runtime_seconds":max_runtime_seconds}}
            now = _timestamp()
            db.execute("""INSERT INTO tasks
                (tenant_id,project_id,task_id,requested_by,idempotency_key,request_hash,envelope,status,revision,created_at,updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'approval', 1, ?, ?)""",
                (principal.tenant_id, project_id, task_id, principal.user_id, idempotency_key, digest, json.dumps(envelope), now, now))
            db.execute("INSERT INTO task_authorizations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (envelope["authorization_ref"], principal.tenant_id, project_id, task_id, principal.user_id,
                 envelope["policy_version"], json.dumps({"project_role":"writer", "target_agent":agent_id,
                    "model_id":agent["model_id"], "capabilities":requested}), now))
            db.executemany("INSERT INTO task_context_refs VALUES (?, ?, ?, ?, ?)",
                           [(principal.tenant_id, project_id, task_id, identifier, version) for identifier, version in refs])
            self.costs.reserve(db, principal, project_id, task_id, 0, max_tokens)
            self._event(db, principal, project_id, task_id, 1, "approval")
            return self._record(self._row(db, principal, project_id, task_id))

    def delegate(self, principal, project_id, parent_task_id, agent_id, objective, idempotency_key,
                 capabilities, context_refs, *, max_tokens=256, max_runtime_seconds=60):
        """Explicit requester-authorized delegation. Every child needs fresh approval."""
        _identifier(parent_task_id, "parent_task_id")
        return self.submit(principal, project_id, agent_id, objective, idempotency_key, capabilities, context_refs,
            max_tokens=max_tokens, max_runtime_seconds=max_runtime_seconds, _parent_task_id=parent_task_id)

    def get(self, principal, project_id, task_id):
        _identifier(task_id, "task_id")
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='task.read')
            return self._record(self._row(db, principal, project_id, task_id))

    def list(self, principal, project_id, *, limit=100, after=None):
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='task.read')
            rows = db.execute("""SELECT task_id, status, revision, requested_by, created_at, updated_at FROM tasks
                WHERE tenant_id=? AND project_id=? AND task_id>? AND document_visible('task',tenant_id,project_id,task_id) ORDER BY task_id LIMIT ?""",
                (principal.tenant_id, project_id, after or "", limit + 1)).fetchall()
            return self._store._page(rows, limit, "task_id")

    def decide(self, principal, project_id, task_id, approved, *, expected_revision):
        _identifier(task_id, "task_id"); _revision(expected_revision)
        if type(approved) is not bool:
            raise ValueError("approved must be boolean")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='task.approve')
            row = self._row(db, principal, project_id, task_id)
            if row["status"] != "approval" or row["revision"] != expected_revision:
                raise Conflict("task state changed")
            envelope = json.loads(row["envelope"])
            if approved:
                self.agents.resolve(db, principal, project_id, envelope["target_agent"], envelope["allowed_capabilities"], write=True)
            status = "queued" if approved else "cancelled"
            if not approved:
                self.costs.close(db, principal, project_id, task_id, state="released")
            db.execute("UPDATE tasks SET status=?, revision=revision+1, approval_by=?, updated_at=? WHERE tenant_id=? AND project_id=? AND task_id=?",
                       (status, principal.user_id, _timestamp(), principal.tenant_id, project_id, task_id))
            self._event(db, principal, project_id, task_id, expected_revision + 1, status)
            return self._record(self._row(db, principal, project_id, task_id))

    def cancel(self, principal, project_id, task_id, *, expected_revision):
        _identifier(task_id, "task_id"); _revision(expected_revision)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='task.cancel')
            row = self._row(db, principal, project_id, task_id)
            if row["revision"] != expected_revision or row["status"] not in ("approval", "queued", "running"):
                raise Conflict("task state changed or terminal")
            db.execute("UPDATE tasks SET status='cancelled', revision=revision+1, claim_token=NULL, updated_at=? WHERE tenant_id=? AND project_id=? AND task_id=?",
                       (_timestamp(), principal.tenant_id, project_id, task_id))
            self.costs.close(db, principal, project_id, task_id,
                             state="unknown" if row["status"] == "running" else "released")
            self._event(db, principal, project_id, task_id, expected_revision + 1, "cancelled")
            return self._record(self._row(db, principal, project_id, task_id))

    def claim(self, principal, project_id, task_id, *, expected_revision):
        """Trusted runner only. A queued task can be claimed once, by its requester."""
        _identifier(task_id, "task_id"); _revision(expected_revision)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='task.execute')
            row = self._row(db, principal, project_id, task_id)
            if row["requested_by"] != principal.user_id:
                raise AccessDenied("only the requester may execute this local task")
            if row["status"] != "queued" or row["revision"] != expected_revision:
                raise Conflict("task is not queued or state changed")
            envelope = json.loads(row["envelope"])
            agent = self.agents.resolve(db, principal, project_id, envelope["target_agent"], envelope["allowed_capabilities"], write=True)
            token = str(uuid4())
            deadline = time.time() + envelope["budget"]["max_runtime_seconds"]
            db.execute("UPDATE tasks SET status='running', revision=revision+1, claim_token=?, deadline=?, updated_at=? WHERE tenant_id=? AND project_id=? AND task_id=?",
                       (token, deadline, _timestamp(), principal.tenant_id, project_id, task_id))
            self._event(db, principal, project_id, task_id, expected_revision + 1, "running")
            refs = db.execute("SELECT context_id, version FROM task_context_refs WHERE tenant_id=? AND project_id=? AND task_id=? ORDER BY context_id, version",
                              (principal.tenant_id, project_id, task_id)).fetchall()
            return {"envelope":envelope,"claim_token":token,"model_id":agent["model_id"],
                    "context_refs":[dict(ref) for ref in refs]}

    def prepare(self, principal, project_id, task_id, *, expected_revision):
        """Validate a queued task for dispatch without claiming or changing it."""
        _identifier(task_id, "task_id"); _revision(expected_revision)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id, write=True,operation='task.execute')
            row = self._row(db, principal, project_id, task_id)
            if row["requested_by"] != principal.user_id:
                raise AccessDenied("only the requester may dispatch this local task")
            if row["status"] != "queued" or row["revision"] != expected_revision:
                raise Conflict("task is not queued or state changed")
            envelope = json.loads(row["envelope"])
            self.agents.resolve(db, principal, project_id, envelope["target_agent"], envelope["allowed_capabilities"], write=True)
            return self._record(row)

    def finish(self, principal, project_id, task_id, claim_token, *, result=None, error_code=None):
        """Trusted runner only. Cancelled, recovered or differently claimed tasks cannot be overwritten."""
        _identifier(claim_token, "claim_token")
        if error_code not in (None, "execution_failed", "runtime_expired", "worker_interrupted", "unknown_outcome"):
            raise ValueError("invalid task failure code")
        if result is not None and (not isinstance(result, dict) or len(json.dumps(result, ensure_ascii=False).encode()) > 1048576):
            raise ValueError("invalid task result")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = self._row(db, principal, project_id, task_id, check_documents=False)
            if (row["status"] != "running" or row["claim_token"] != claim_token
                    or row["requested_by"] != principal.user_id):
                return False
            envelope = json.loads(row["envelope"])
            measured_result = result
            try:
                self._store._authorize(db,principal,project_id,write=True,operation='task.execute')
                from .document_policy import enforce
                enforce(db, principal, project_id, 'task', task_id)
                self.agents.resolve(db, principal, project_id, envelope["target_agent"], envelope["allowed_capabilities"], write=True)
            except (AccessDenied, NotFound):
                result, error_code = None, "authorization_revoked"
            if result is not None:
                try: self._store._check_content(db,principal,project_id,json.dumps(result,ensure_ascii=False))
                except ValueError: result,error_code=None,'execution_failed'
            if result is not None and time.time() > row["deadline"]:
                result, error_code = None, "runtime_expired"
            status = "completed" if result is not None and error_code is None else "failed"
            payload = result if status == "completed" else {"error_code":error_code or "execution_failed"}
            db.execute("UPDATE tasks SET status=?, revision=revision+1, result=?, claim_token=NULL, updated_at=? WHERE tenant_id=? AND project_id=? AND task_id=?",
                       (status, json.dumps(payload), _timestamp(), principal.tenant_id, project_id, task_id))
            self.costs.close(db, principal, project_id, task_id,
                state="settled" if measured_result is not None else "unknown",
                usage=measured_result.get("usage") if measured_result else None,
                actual_microusd=0 if measured_result is not None else None)
            self._event(db, principal, project_id, task_id, row["revision"] + 1, status)
            return True

    def _recover_running(self, db, principal, project_id, row, now):
        """Fence one expired claim inside the caller's authorized transaction."""
        if (row["status"] != "running" or row["deadline"] is None
                or now <= row["deadline"] + 30):
            raise Conflict("task has not expired or state changed")
        task_id = row["task_id"]
        db.execute("""UPDATE tasks SET status='failed', revision=revision+1, claim_token=NULL,
            deadline=NULL, result=?, updated_at=? WHERE tenant_id=? AND project_id=? AND task_id=?""",
            (json.dumps({"error_code":"unknown_outcome"}), _timestamp(),
             principal.tenant_id, project_id, task_id))
        self.costs.close(db, principal, project_id, task_id, state="unknown")
        self._event(db, principal, project_id, task_id, row["revision"] + 1, "failed")

    def recover_expired(self, principal, project_id, task_id, *, expected_revision):
        """Mark an expired worker's outcome unknown; never requeue or repeat inference automatically."""
        _identifier(task_id, "task_id"); _revision(expected_revision)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='task.manage')
            row = self._row(db, principal, project_id, task_id)
            if row["revision"] != expected_revision:
                raise Conflict("task has not expired or state changed")
            self._recover_running(db, principal, project_id, row, time.time())
            return self._record(self._row(db, principal, project_id, task_id))

    def recover_due(self, principal, project_id, *, limit=50):
        """Bounded, atomic sweep of visible expired tasks in one authorized project.

        No caller-supplied clock, new execution, or external-action recovery.
        Current document authorization is applied even if the requester is revoked.
        """
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("recovery limit must be between 1 and 100")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True, operation="task.manage")
            now = time.time()
            rows = db.execute("""SELECT * FROM tasks
                WHERE tenant_id=? AND project_id=? AND status='running'
                AND deadline IS NOT NULL AND deadline<?
                AND document_visible('task',tenant_id,project_id,task_id)
                ORDER BY deadline,task_id LIMIT ?""",
                (principal.tenant_id, project_id, now - 30, limit)).fetchall()
            for row in rows:
                self._recover_running(db, principal, project_id, row, now)
            return {"recovered": len(rows), "limit": limit}

    def events(self, principal, project_id, *, limit=100, after=None):
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='task.read')
            sequence = 0
            if after is not None:
                anchor = db.execute("SELECT seq FROM task_outbox WHERE tenant_id=? AND project_id=? AND event_id=?",
                                    (principal.tenant_id, project_id, after)).fetchone()
                if anchor is None:
                    raise ValueError("invalid event cursor")
                sequence = anchor["seq"]
            rows = db.execute("""SELECT event_id, task_id, revision, status, actor_id, created_at
                FROM task_outbox WHERE tenant_id=? AND project_id=? AND seq>? AND document_visible('task',tenant_id,project_id,task_id) ORDER BY seq LIMIT ?""",
                (principal.tenant_id, project_id, sequence, limit + 1)).fetchall()
            return self._store._page(rows, limit, "event_id")
