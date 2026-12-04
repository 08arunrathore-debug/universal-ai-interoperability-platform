"""Authenticated tenant project administration with an explicit operator grant.

Tenant-administrator authority is independent of project writer membership. Only
trusted local administration may bootstrap or revoke it; no public endpoint can
create tenant administrators or move a principal to another tenant.
"""
from .context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal, _identifier


class ProjectAdministration:
    def __init__(self, store):
        if not isinstance(store, ContextStore):
            raise TypeError("store must be a ContextStore")
        self._store = store
        with store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS tenant_administrators (
                tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
                PRIMARY KEY(tenant_id, user_id))""")

    def provision_administrator(self, tenant_id, user_id, *, enabled=True):
        """Trusted operator only; never expose this bootstrap method to clients."""
        _identifier(tenant_id, "tenant_id"); _identifier(user_id, "user_id")
        if type(enabled) is not bool:
            raise ValueError("enabled must be boolean")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if enabled:
                self._store._active_principal(db,tenant_id,user_id)
                db.execute("INSERT OR IGNORE INTO tenant_administrators VALUES (?, ?)", (tenant_id, user_id))
            else:
                db.execute("DELETE FROM tenant_administrators WHERE tenant_id=? AND user_id=?", (tenant_id, user_id))

    @staticmethod
    def _authorize(db, principal):
        if not isinstance(principal, Principal):
            raise AccessDenied("Tenant administration denied")
        _identifier(principal.tenant_id, "tenant_id"); _identifier(principal.user_id, "user_id")
        ContextStore._active_principal(db,principal.tenant_id,principal.user_id)
        if not db.execute("SELECT 1 FROM tenant_administrators WHERE tenant_id=? AND user_id=?",
                          (principal.tenant_id, principal.user_id)).fetchone():
            raise AccessDenied("Tenant administration denied")

    def capabilities(self, principal):
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal)
            return {"tenant_id": principal.tenant_id, "can_manage_projects": True}

    def create_project(self, principal, project_id):
        _identifier(project_id, "project_id")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._authorize(db, principal)
            if db.execute("SELECT 1 FROM projects WHERE tenant_id=? AND project_id=?",
                          (principal.tenant_id, project_id)).fetchone():
                raise Conflict("Project already exists")
            db.execute("INSERT INTO projects VALUES (?, ?)", (principal.tenant_id, project_id))
            db.execute("INSERT INTO memberships VALUES (?, ?, ?, 'writer')",
                       (principal.tenant_id, project_id, principal.user_id))
            self._store._audit(db, principal, project_id, "project.create", project_id)
            return {"project_id": project_id, "role": "writer"}

    def set_membership(self, principal, project_id, user_id, role, *, expected_role):
        """Compare-and-set a tenant-local membership; None revokes it.

        This does not provision an IdP identity binding. A membership alone never
        authenticates the target user. Explicit expected_role prevents stale edits.
        """
        for value, name in ((project_id, "project_id"), (user_id, "user_id")):
            _identifier(value, name)
        if role not in (None, "viewer", "writer") or expected_role not in (None, "viewer", "writer"):
            raise ValueError("invalid membership role")
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._authorize(db, principal)
            if not db.execute("SELECT 1 FROM projects WHERE tenant_id=? AND project_id=?",
                              (principal.tenant_id, project_id)).fetchone():
                raise NotFound("Project not found")
            row = db.execute("SELECT role FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?",
                             (principal.tenant_id, project_id, user_id)).fetchone()
            if role is not None:
                self._store._active_principal(db,principal.tenant_id,user_id)
            current = row["role"] if row else None
            if current != expected_role:
                raise Conflict("Membership changed; refresh before editing")
            if current != role:
                db.execute("DELETE FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?",
                           (principal.tenant_id, project_id, user_id))
                if role is not None:
                    db.execute("INSERT INTO memberships VALUES (?, ?, ?, ?)",
                               (principal.tenant_id, project_id, user_id, role))
                self._store._audit(db, principal, project_id, "membership." + (role or "revoke"), user_id)
            return {"user_id": user_id, "role": role}

    def list_memberships(self, principal, project_id, *, limit=100, after=None):
        _identifier(project_id, "project_id")
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal)
            if not db.execute("SELECT 1 FROM projects WHERE tenant_id=? AND project_id=?",
                              (principal.tenant_id, project_id)).fetchone():
                raise NotFound("Project not found")
            rows = db.execute("""SELECT user_id, role FROM memberships WHERE tenant_id=? AND project_id=?
                AND user_id>? ORDER BY user_id LIMIT ?""",
                (principal.tenant_id, project_id, after or "", limit + 1)).fetchall()
            return self._store._page(rows, limit, "user_id")
