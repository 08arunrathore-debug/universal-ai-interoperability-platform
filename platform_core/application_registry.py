"""Project-scoped inventory and server-observed MCP check-ins; no credentials issued."""
from datetime import datetime, timezone
from uuid import uuid4
import time

from .context_store import Principal, AccessDenied

RECENT_SECONDS = 300

from .context_store import ContextStore, NotFound, _identifier, _text


class ApplicationRegistry:
    """Record user-declared client metadata without executing or contacting clients.

    Current project writers manage entries; members may list them. A check-in
    records a successful tool call from the registering principal on its declared
    transport, not an attestation of client software or continuous liveness.
    Disabling inventory does not revoke tokens or membership.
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

            db.execute("""CREATE TABLE IF NOT EXISTS application_connections (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, application_id TEXT NOT NULL,
                last_seen REAL NOT NULL,
                PRIMARY KEY (tenant_id, project_id, application_id),
                FOREIGN KEY (tenant_id, project_id, application_id)
                    REFERENCES applications(tenant_id, project_id, application_id) ON DELETE CASCADE
            )""")

    @staticmethod
    def _describe(db, entry, now):
        """Historical evidence, with bounded freshness and current local access check."""
        entry = dict(entry)
        key = (entry["tenant_id"], entry["project_id"], entry["application_id"])
        row = db.execute("""SELECT last_seen FROM application_connections
            WHERE tenant_id=? AND project_id=? AND application_id=?""", key).fetchone()
        seen = row["last_seen"] if row else None
        entry["last_seen_at"] = (datetime.fromtimestamp(seen, timezone.utc).isoformat()
                                 if seen is not None else None)
        entry["evidence_type"] = ({"stdio": "trusted_local_principal",
                                   "streamable-http": "authenticated_mcp_principal"}[entry["transport"]]
                                  if row else None)
        state = "unverified"
        if entry["status"] == "disabled":
            state = "disabled"
        elif seen is not None:
            owner = Principal(entry["tenant_id"], entry["registered_by"])
            from .access_policy import enforce_project_policy
            try:
                ContextStore._active_principal(db, owner.tenant_id, owner.user_id)
                membership = db.execute("""SELECT role FROM memberships
                    WHERE tenant_id=? AND project_id=? AND user_id=?""",
                    (owner.tenant_id, entry["project_id"], owner.user_id)).fetchone()
                if membership is None:
                    raise AccessDenied("no current membership")
                enforce_project_policy(db, owner, entry["project_id"], "application.connect", membership["role"])
            except AccessDenied:
                state = "local_access_denied"
            else:
                state = "recent_activity" if 0 <= now - seen <= RECENT_SECONDS else "stale"
        entry["connection_state"] = state
        return entry

    def check_in(self, principal, project_id, application_id, *, transport):
        """Only a server adapter supplies transport; caller cannot select actor or timestamp."""
        _identifier(application_id, "application_id")
        if transport not in ("stdio", "streamable-http"):
            raise ValueError("unsupported observed transport")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._store._authorize(db, principal, project_id, operation="application.connect")
            key = (principal.tenant_id, project_id, application_id)
            row = db.execute("""SELECT * FROM applications
                WHERE tenant_id=? AND project_id=? AND application_id=?""", key).fetchone()
            if (row is None or row["registered_by"] != principal.user_id
                    or row["status"] != "enabled" or row["transport"] != transport):
                raise NotFound("application unavailable")
            now = time.time()
            db.execute("""INSERT INTO application_connections VALUES (?,?,?,?)
                ON CONFLICT(tenant_id,project_id,application_id) DO UPDATE SET last_seen=excluded.last_seen""",
                (*key, now))
            self._store._audit(db, principal, project_id, "application.check_in", application_id)
            return self._describe(db, row, now)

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
            return self._describe(db, entry, time.time())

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
                # Do not resurrect historical activity on re-enable.
                db.execute("""DELETE FROM application_connections
                    WHERE tenant_id=? AND project_id=? AND application_id=?""",
                    (principal.tenant_id, project_id, application_id))
            return self._describe(db, entry, time.time())

    def list(self, principal, project_id, *, limit=50, after=None):
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation='application.read')
            rows = db.execute("""SELECT * FROM applications
                WHERE tenant_id=? AND project_id=? AND application_id>?
                ORDER BY application_id LIMIT ?""",
                (principal.tenant_id, project_id, after or "", limit + 1)).fetchall()
            now = time.time()
            items = [self._describe(db, row, now) for row in rows[:limit]]
            return {"items": items,
                    "next_cursor": items[-1]["application_id"] if len(rows) > limit else None}
