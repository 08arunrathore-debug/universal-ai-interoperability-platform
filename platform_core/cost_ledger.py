"""Transactional task accounting. Amounts use integer micro-USD, never floats.

Only trusted workers reconcile costs; API readers cannot manufacture usage.
Unknown outcomes retain their reservation until an operator reconciles evidence.
"""
from .context_store import Conflict, NotFound, _identifier


def _amount(value, name):
    if type(value) is not int or not 0 <= value <= 10**12:
        raise ValueError(f"invalid {name}")
    return value


class CostLedger:
    def __init__(self, store):
        self._store = store
        with store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS cost_accounts (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
                    limit_microusd INTEGER NOT NULL CHECK(limit_microusd>=0),
                    PRIMARY KEY(tenant_id, project_id),
                    FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id)
                );
                CREATE TABLE IF NOT EXISTS task_costs (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, task_id TEXT NOT NULL,
                    reserved_microusd INTEGER NOT NULL CHECK(reserved_microusd>=0),
                    actual_microusd INTEGER, max_completion_tokens INTEGER NOT NULL,
                    prompt_tokens INTEGER, completion_tokens INTEGER,
                    state TEXT NOT NULL CHECK(state IN ('reserved','settled','released','unknown')),
                    PRIMARY KEY(tenant_id,project_id,task_id),
                    FOREIGN KEY(tenant_id,project_id,task_id) REFERENCES tasks(tenant_id,project_id,task_id)
                );
            """)

    def provision(self, tenant_id, project_id, limit_microusd):
        """Trusted operator only. Refuse limits below existing spending/holds."""
        _identifier(tenant_id, "tenant_id"); _identifier(project_id, "project_id")
        _amount(limit_microusd, "account limit")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            used = self._used(db, tenant_id, project_id)
            if limit_microusd < used:
                raise Conflict("limit is below spending and active reservations")
            db.execute("""INSERT INTO cost_accounts VALUES (?,?,?) ON CONFLICT(tenant_id,project_id)
                DO UPDATE SET limit_microusd=excluded.limit_microusd""", (tenant_id, project_id, limit_microusd))

    @staticmethod
    def _used(db, tenant, project):
        return db.execute("""SELECT COALESCE(SUM(CASE WHEN state='settled' THEN actual_microusd
            WHEN state IN ('reserved','unknown') THEN reserved_microusd ELSE 0 END),0)
            FROM task_costs WHERE tenant_id=? AND project_id=?""", (tenant, project)).fetchone()[0]

    def reserve(self, db, principal, project_id, task_id, amount, max_completion_tokens):
        """Caller holds the task lifecycle's write transaction."""
        _amount(amount, "reservation"); _amount(max_completion_tokens, "token limit")
        account = db.execute("SELECT limit_microusd FROM cost_accounts WHERE tenant_id=? AND project_id=?",
                             (principal.tenant_id, project_id)).fetchone()
        # Unconfigured projects may execute only explicitly free local models.
        limit = account[0] if account else 0
        if self._used(db, principal.tenant_id, project_id) + amount > limit:
            raise Conflict("project cost budget exhausted")
        db.execute("INSERT INTO task_costs VALUES (?,?,?,?,NULL,?,NULL,NULL,'reserved')",
                   (principal.tenant_id, project_id, task_id, amount, max_completion_tokens))

    def close(self, db, principal, project_id, task_id, *, state, usage=None, actual_microusd=None):
        if state not in ('settled', 'released', 'unknown'):
            raise ValueError("invalid accounting state")
        row = db.execute("SELECT * FROM task_costs WHERE tenant_id=? AND project_id=? AND task_id=?",
                         (principal.tenant_id, project_id, task_id)).fetchone()
        if row is None:  # Pre-ledger task: no invented historical usage.
            return
        if row['state'] != 'reserved':
            raise Conflict("reservation already closed")
        prompt = completion = None
        if usage is not None:
            if not isinstance(usage, dict) or set(usage) != {'prompt_tokens', 'completion_tokens'}:
                raise ValueError("invalid usage")
            prompt = _amount(usage['prompt_tokens'], 'prompt tokens')
            completion = _amount(usage['completion_tokens'], 'completion tokens')
        if state == 'settled':
            _amount(actual_microusd, 'actual cost')
            if actual_microusd > row['reserved_microusd']:
                raise Conflict("actual cost exceeds reservation")
        elif actual_microusd is not None:
            raise ValueError("unsettled cost cannot have an actual amount")
        db.execute("""UPDATE task_costs SET state=?, actual_microusd=?, prompt_tokens=?, completion_tokens=?
            WHERE tenant_id=? AND project_id=? AND task_id=?""",
            (state, actual_microusd, prompt, completion, principal.tenant_id, project_id, task_id))
        self._store._audit(db, principal, project_id, 'cost.' + state, task_id)

    def get(self, principal, project_id, task_id):
        _identifier(task_id, 'task_id')
        with self._store._connect() as db:
            db.execute('BEGIN')
            self._store._authorize(db, principal, project_id,operation='task.read')
            row = db.execute("SELECT * FROM task_costs WHERE tenant_id=? AND project_id=? AND task_id=?",
                             (principal.tenant_id, project_id, task_id)).fetchone()
            if row is None:
                raise NotFound('task accounting not found')
            return dict(row)

    def reconcile_unknown(self, principal, project_id, task_id, *, actual_microusd, usage=None):
        """Trusted operator only, after obtaining provider evidence; never exposed by HTTP.

        Zero-cost local outcomes can be reconciled without guessing token usage.
        Repeating an identical reconciliation is harmless; conflicting evidence fails.
        """
        _identifier(task_id, 'task_id'); _amount(actual_microusd, 'actual cost')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self._store._authorize(db, principal, project_id, write=True)
            row = db.execute('SELECT * FROM task_costs WHERE tenant_id=? AND project_id=? AND task_id=?',
                             (principal.tenant_id, project_id, task_id)).fetchone()
            if row is None:
                raise NotFound('task accounting not found')
            expected_usage = None if usage is None else {'prompt_tokens': row['prompt_tokens'],
                                                        'completion_tokens': row['completion_tokens']}
            if row['state'] == 'settled' and row['actual_microusd'] == actual_microusd and usage == expected_usage:
                return
            if row['state'] != 'unknown':
                raise Conflict('only unknown outcomes may be reconciled')
            db.execute("UPDATE task_costs SET state='reserved' WHERE tenant_id=? AND project_id=? AND task_id=?",
                       (principal.tenant_id, project_id, task_id))
            self.close(db, principal, project_id, task_id, state='settled', usage=usage,
                       actual_microusd=actual_microusd)
