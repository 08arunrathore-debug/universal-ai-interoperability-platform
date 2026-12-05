"""Project-scoped application inventory; registrations confer no credentials or access."""
from datetime import datetime, timezone
from uuid import uuid4
from .content_policy import check_content

from .context_store import ContextStore, NotFound, _identifier, _text


class ApplicationRegistry:
    """Record user-declared client metadata without executing or contacting clients.

    This inventory is not proof that a client connected. Current project writers
    manage entries; all current members may list them. Disabling an entry does
    not revoke tokens or membership: those are independent authorization systems.
    """

    def __init__(self, store):
        if not isinstance(store, ContextStore):
            raise TypeError("store must be a ContextStore")
        self._store = store
        with store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS applications (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, application_id TEXT NOT NULL,
                name TEXT NOT NULL, client_kind TEXT NOT NULL, transport TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('enabled', 'disabled')),
                registered_by TEXT NOT NULL, created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, project_id, application_id),
                FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
            )""")

    def register(self, principal, project_id, name, client_kind, transport):
        _text(name, "name", 256)
        if client_kind not in ("cursor", "claude-code", "codex", "chatgpt", "gemini", "other"):
            raise ValueError("unsupported client kind")
        if transport not in ("stdio", "streamable-http"):
            raise ValueError("unsupported transport")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='application.write')
            self._store._check_content(db,principal,project_id,name)
            entry = dict(tenant_id=principal.tenant_id, project_id=project_id,
                         application_id=str(uuid4()), name=name, client_kind=client_kind,
                         transport=transport, status="enabled", registered_by=principal.user_id,
                         created_at=datetime.now(timezone.utc).isoformat())
            db.execute("""INSERT INTO applications VALUES
                (:tenant_id, :project_id, :application_id, :name, :client_kind, :transport,
                 :status, :registered_by, :created_at)""", entry)
            self._store._audit(db, principal, project_id, "application.register", entry["application_id"])
            return entry

    def set_status(self, principal, project_id, application_id, status):
        _identifier(application_id, "application_id")
        if status not in ("enabled", "disabled"):
            raise ValueError("unsupported status")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, write=True,operation='application.write')
            row = db.execute("""SELECT * FROM applications
                WHERE tenant_id=? AND project_id=? AND application_id=?""",
                (principal.tenant_id, project_id, application_id)).fetchone()
            if row is None:
                raise NotFound("application not found")
            entry = dict(row)
            if entry["status"] != status:
                db.execute("""UPDATE applications SET status=?
                    WHERE tenant_id=? AND project_id=? AND application_id=?""",
                    (status, principal.tenant_id, project_id, application_id))
                self._store._audit(db, principal, project_id, "application." + status, application_id)
                entry["status"] = status
            return entry

    def list(self, principal, project_id, *, limit=50, after=None):
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='application.read')
            rows = db.execute("""SELECT * FROM applications
                WHERE tenant_id=? AND project_id=? AND application_id>?
                ORDER BY application_id LIMIT ?""",
                (principal.tenant_id, project_id, after or "", limit + 1)).fetchall()
            items = [dict(row) for row in rows[:limit]]
            return {"items": items,
                    "next_cursor": items[-1]["application_id"] if len(rows) > limit else None}
