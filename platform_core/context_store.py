"""Local SQLite context prototype; this module is not an authentication service.

Callers must authenticate identities independently and construct Principal only from
trusted authentication results. Provisioning methods are administrative APIs and
must never be exposed to an untrusted caller. They perform no caller authorization.
SQLite file access is equivalent to administrative access. This prototype does not
provide encryption, production identity management, or cross-service policy.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import sqlite3
from uuid import uuid4

from .content_policy import check_content


class AccessDenied(Exception):
    """The caller is not authorized to perform the requested operation."""


class NotFound(Exception):
    """A context does not exist in the authorized project."""


class Conflict(Exception):
    """The provided revision is no longer current."""


class IntegrityError(Exception):
    """Stored content does not match its recorded digest."""


def _verify_content(content, digest, *, expected_type):
    """Detect corruption; a database administrator can replace both fields."""
    if not isinstance(content, expected_type):
        raise IntegrityError("Stored content failed integrity verification")
    if isinstance(content, str):
        try:
            content = content.encode("utf-8")
        except UnicodeError:
            raise IntegrityError("Stored content failed integrity verification") from None
    if (not isinstance(content, bytes) or not isinstance(digest, str)
            or digest != "sha256:" + hashlib.sha256(content).hexdigest()):
        raise IntegrityError("Stored content failed integrity verification")


@dataclass(frozen=True)
class Principal:
    """Identity established by a trusted caller, never from request fields."""

    tenant_id: str
    user_id: str


def _identifier(value, name):
    if not isinstance(value, str) or not value or len(value) > 128 or value.strip() != value:
        raise ValueError(f"{name} must be a nonempty identifier of at most 128 characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{name} contains a control character")
    return value


def _text(value, name, limit):
    if not isinstance(value, str) or not value.strip() or len(value.encode("utf-8")) > limit:
        raise ValueError(f"{name} must be nonempty and at most {limit} UTF-8 bytes")
    return value


class ContextStore:
    """File-backed prototype. Only trusted administration may provision access.

    All data operations require a trusted Principal and check current membership
    inside the transaction that accesses the data. Revocation takes effect on the
    next transaction; an operation already holding the database lock may finish.
    """

    def __init__(self, path):
        if str(path) == ":memory:":
            raise ValueError("a file-backed database is required")
        self.path = str(path)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS projects (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, project_id)
                );
                CREATE TABLE IF NOT EXISTS memberships (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
                    user_id TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('viewer','writer')),
                    PRIMARY KEY (tenant_id, project_id, user_id),
                    FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
                );
                CREATE TABLE IF NOT EXISTS principal_suspensions (
                    tenant_id TEXT NOT NULL,user_id TEXT NOT NULL,event_id TEXT NOT NULL,created_at TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,user_id)
                );
                CREATE TABLE IF NOT EXISTS principal_attributes (
                    tenant_id TEXT NOT NULL,user_id TEXT NOT NULL,clearance INTEGER NOT NULL CHECK(clearance BETWEEN 0 AND 3),
                    subject_type TEXT NOT NULL CHECK(subject_type IN ('human','service')),PRIMARY KEY(tenant_id,user_id)
                );
                CREATE TABLE IF NOT EXISTS project_access_policies (
                    tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,classification INTEGER NOT NULL CHECK(classification BETWEEN 0 AND 3),
                    permissions TEXT NOT NULL,subject_types TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),
                    PRIMARY KEY(tenant_id,project_id),FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id)
                );
                CREATE TABLE IF NOT EXISTS document_labels (
                    tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('context','artifact','handoff')),
                    resource_id TEXT NOT NULL,classification INTEGER NOT NULL CHECK(classification BETWEEN 0 AND 3),
                    revision INTEGER NOT NULL CHECK(revision>0),PRIMARY KEY(tenant_id,project_id,kind,resource_id),
                    FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id)
                );
                CREATE TABLE IF NOT EXISTS project_dlp_policies (
                    tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,personal_data INTEGER NOT NULL CHECK(personal_data IN (0,1)),
                    revision INTEGER NOT NULL CHECK(revision>0),PRIMARY KEY(tenant_id,project_id),
                    FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id)
                );
                CREATE TABLE IF NOT EXISTS project_retention (
                    tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 3650),
                    hold INTEGER NOT NULL CHECK(hold IN (0,1)),archived_at REAL,revision INTEGER NOT NULL CHECK(revision>0),
                    PRIMARY KEY(tenant_id,project_id),FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id)
                );
                CREATE TABLE IF NOT EXISTS contexts (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, context_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, project_id, context_id),
                    FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL, operation TEXT NOT NULL, resource_id TEXT,
                    resource_version INTEGER,
                    outcome TEXT NOT NULL CHECK(outcome = 'success'), created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
                );
                CREATE INDEX IF NOT EXISTS audit_events_project_order
                    ON audit_events(tenant_id, project_id, seq);
                CREATE TABLE IF NOT EXISTS context_revisions (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, context_id TEXT NOT NULL,
                    version INTEGER NOT NULL, author TEXT NOT NULL, summary TEXT NOT NULL,
                    content TEXT NOT NULL, content_hash TEXT NOT NULL, created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, project_id, context_id, version),
                    FOREIGN KEY (tenant_id, project_id, context_id)
                        REFERENCES contexts(tenant_id, project_id, context_id)
                );
            """)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                yield db
        finally:
            db.close()

    def provision_project(self, tenant_id, project_id):
        """Trusted administration only: create a project; does not grant access."""
        _identifier(tenant_id, "tenant_id")
        _identifier(project_id, "project_id")
        with self._connect() as db:
            db.execute("INSERT OR IGNORE INTO projects VALUES (?, ?)", (tenant_id, project_id))

    def set_membership(self, tenant_id, project_id, user_id, role):
        """Trusted administration only: assign viewer/writer or revoke with None."""
        for value, name in ((tenant_id, "tenant_id"), (project_id, "project_id"), (user_id, "user_id")):
            _identifier(value, name)
        if role not in (None, "viewer", "writer"):
            raise ValueError("invalid role")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if role is not None:
                self._active_principal(db,tenant_id,user_id)
            if role is None:
                db.execute("DELETE FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?",
                           (tenant_id, project_id, user_id))
            else:
                db.execute("""INSERT INTO memberships VALUES (?, ?, ?, ?)
                              ON CONFLICT(tenant_id, project_id, user_id)
                              DO UPDATE SET role=excluded.role""", (tenant_id, project_id, user_id, role))

    def list_projects(self, principal, *, limit=100, after=None):
        """List current memberships for the trusted principal's tenant.

        Results use project-id keyset pagination, not a snapshot: membership
        changes take effect on each request. A cursor is a project ID; it never
        grants access or selects a tenant.
        """
        if not isinstance(principal, Principal):
            raise AccessDenied("access denied")
        _identifier(principal.tenant_id, "tenant_id")
        _identifier(principal.user_id, "user_id")
        self._validate_page(limit, after)
        with self._connect() as db:
            db.execute("BEGIN")
            self._active_principal(db,principal.tenant_id,principal.user_id)
            rows = db.execute("""SELECT project_id, role FROM memberships
                WHERE tenant_id=? AND user_id=? AND (? IS NULL OR project_id>?)
                ORDER BY project_id LIMIT ?""",
                (principal.tenant_id, principal.user_id, after, after, limit + 1)).fetchall()
            return self._page(rows, limit, "project_id")

    @staticmethod
    def _validate_page(limit, after):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if after is not None:
            _identifier(after, "after")

    @staticmethod
    def _page(rows, limit, cursor_field):
        items = [dict(row) for row in rows[:limit]]
        return {"items": items,
                "next_cursor": items[-1][cursor_field] if len(rows) > limit else None}

    def configured_project(self, principal, project_id):
        """Return only the configured project and current role, after authorization."""
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id,operation='project.read')
            row = db.execute("SELECT role FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?",
                             (principal.tenant_id, project_id, principal.user_id)).fetchone()
            return {"project_id": project_id, "role": row["role"]}

    @staticmethod
    def _active_principal(db,tenant_id,user_id):
        if db.execute('SELECT 1 FROM principal_suspensions WHERE tenant_id=? AND user_id=?',(tenant_id,user_id)).fetchone():
            raise AccessDenied('principal suspended')

    @staticmethod
    def _authorize(db, principal, project_id, write=False, *, operation=None):
        if not isinstance(principal, Principal):
            raise AccessDenied("access denied")
        _identifier(principal.tenant_id, "tenant_id")
        _identifier(principal.user_id, "user_id")
        _identifier(project_id, "project_id")
        ContextStore._active_principal(db,principal.tenant_id,principal.user_id)
        row = db.execute("SELECT role FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?",
                         (principal.tenant_id, project_id, principal.user_id)).fetchone()
        if row is None or (write and row["role"] != "writer"):
            raise AccessDenied("access denied")
        if db.execute('SELECT 1 FROM project_retention WHERE tenant_id=? AND project_id=? AND archived_at IS NOT NULL',
                      (principal.tenant_id,project_id)).fetchone():
            raise AccessDenied('project archived')
        from .access_policy import enforce_project_policy
        enforce_project_policy(db,principal,project_id,operation or ("write" if write else "read"),row['role'])
        from .document_policy import install_filter
        install_filter(db, principal)

    @staticmethod
    def _check_content(db,principal,project_id,*values):
        row=db.execute('SELECT personal_data FROM project_dlp_policies WHERE tenant_id=? AND project_id=?',
                       (principal.tenant_id,project_id)).fetchone()
        check_content(*values,personal_data=bool(row and row['personal_data']))

    @staticmethod
    def _audit(db, principal, project_id, operation, resource_id=None, resource_version=None):
        """Write fixed-operation metadata to the caller's transaction, never payloads."""
        db.execute("""INSERT INTO audit_events
            (event_id, tenant_id, project_id, actor_id, operation, resource_id, resource_version, outcome, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'success', ?)""",
            (str(uuid4()), principal.tenant_id, project_id, principal.user_id,
             operation, resource_id, resource_version, datetime.now(timezone.utc).isoformat()))

    def audit_list(self, principal, project_id, *, limit=100, after=None):
        """List local audit metadata for writers, in commit-order pages.

        Reads, unsuccessful calls, and trusted provisioning are not recorded.
        Pages are live; use the last event ID as `after` to poll at the tail.
        Direct SQLite access can alter or erase events; this is
        not a tamper-evident or production audit system. No payloads are captured.
        """
        self._validate_page(limit, after)
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id, write=True,operation='audit.read')
            args = [principal.tenant_id, project_id]
            predicate = ""
            if after is not None:
                anchor = db.execute("""SELECT seq FROM audit_events
                    WHERE tenant_id=? AND project_id=? AND event_id=?""", (*args, after)).fetchone()
                if anchor is None:
                    raise ValueError("invalid cursor")
                predicate = " AND seq > ?"
                args.append(anchor["seq"])
            args.append(limit + 1)
            rows = db.execute("""SELECT event_id, tenant_id, project_id, actor_id, operation,
                    resource_id, resource_version, outcome, created_at FROM audit_events WHERE tenant_id=? AND project_id=?"""
                + predicate + " ORDER BY seq LIMIT ?", args).fetchall()
            return self._page(rows, limit, "event_id")

    def publish(self, principal, project_id, summary, content, *, context_id=None, expected_version=0):
        """Create a context or append to it if expected_version is still current.

        The server generates the context ID for a new context and derives the author,
        timestamp and SHA-256 content hash. Concurrent writes cannot silently overwrite.
        """
        _text(summary, "summary", 4096)
        _text(content, "content", 1024 * 1024)
        if (isinstance(expected_version, bool) or not isinstance(expected_version, int)
                or not 0 <= expected_version < 2**63 - 1):
            raise ValueError("expected_version must be between 0 and 2**63 - 2")
        if context_id is not None:
            _identifier(context_id, "context_id")
        elif expected_version != 0:
            raise ValueError("new contexts require expected_version=0")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._authorize(db, principal, project_id, write=True,operation='context.write')
            tenant = principal.tenant_id
            self._check_content(db,principal,project_id,summary,content)
            if context_id is None:
                context_id = str(uuid4())
                db.execute("INSERT INTO contexts VALUES (?, ?, ?)", (tenant, project_id, context_id))
                current = 0
            else:
                from .document_policy import enforce
                enforce(db, principal, project_id, 'context', context_id)
                exists = db.execute("SELECT 1 FROM contexts WHERE tenant_id=? AND project_id=? AND context_id=?",
                                    (tenant, project_id, context_id)).fetchone()
                if not exists:
                    raise NotFound("context not found")
                current = db.execute("""SELECT MAX(version) FROM context_revisions
                                        WHERE tenant_id=? AND project_id=? AND context_id=?""",
                                     (tenant, project_id, context_id)).fetchone()[0]
            if current != expected_version:
                raise Conflict("context revision changed")
            version = current + 1
            digest = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
            created_at = datetime.now(timezone.utc).isoformat()
            db.execute("INSERT INTO context_revisions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (tenant, project_id, context_id, version, principal.user_id, summary, content, digest, created_at))
            self._audit(db, principal, project_id, "context.publish", context_id, version)
            return {"context_id": context_id, "tenant_id": tenant, "project_id": project_id,
                    "version": version, "previous_version": current or None, "author": principal.user_id,
                    "summary": summary, "content": content, "content_hash": digest, "created_at": created_at}

    def get(self, principal, project_id, context_id, *, version=None):
        """Get the latest or a specific immutable revision, with current authorization."""
        _identifier(context_id, "context_id")
        if version is not None and (isinstance(version, bool) or not isinstance(version, int) or not 1 <= version < 2**63):
            raise ValueError("version must be between 1 and 2**63 - 1")
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id,operation='context.read')
            from .document_policy import enforce
            enforce(db, principal, project_id, 'context', context_id)
            query = """SELECT * FROM context_revisions
                       WHERE tenant_id=? AND project_id=? AND context_id=?"""
            args = [principal.tenant_id, project_id, context_id]
            if version is not None:
                query += " AND version=?"
                args.append(version)
            query += " ORDER BY version DESC LIMIT 1"
            row = db.execute(query, args).fetchone()
            if row is None:
                raise NotFound("context not found")
            result = dict(row)
            _verify_content(result["content"], result["content_hash"], expected_type=str)
            result["previous_version"] = result["version"] - 1 or None
            return result

    def list_latest(self, principal, project_id, *, limit=100):
        """Return metadata for up to 100 latest revisions; pagination is not yet supported."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id,operation='context.read')
            rows = db.execute("""SELECT r.tenant_id, r.project_id, r.context_id, r.version,
                       r.author, r.summary, r.content_hash, r.created_at FROM context_revisions r
                WHERE r.tenant_id=? AND r.project_id=? AND document_visible('context',r.tenant_id,r.project_id,r.context_id) AND r.version=(
                    SELECT MAX(r2.version) FROM context_revisions r2
                    WHERE r2.tenant_id=r.tenant_id AND r2.project_id=r.project_id AND r2.context_id=r.context_id)
                ORDER BY r.created_at DESC, r.context_id LIMIT ?""",
                (principal.tenant_id, project_id, limit)).fetchall()
            return [dict(row, previous_version=row["version"] - 1 or None) for row in rows]

    def list_latest_page(self, principal, project_id, *, limit=100, after=None):
        """List current context metadata by stable ID, with keyset pagination.

        Authorization is checked on every page. This is a live view, not a
        snapshot; contexts added before the cursor may be missed during a scan.
        Revisions do not change the order of existing context IDs.
        """
        self._validate_page(limit, after)
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id,operation='context.read')
            rows = db.execute("""SELECT r.tenant_id, r.project_id, r.context_id, r.version,
                    r.author, r.summary, r.content_hash, r.created_at FROM context_revisions r
                WHERE r.tenant_id=? AND r.project_id=? AND document_visible('context',r.tenant_id,r.project_id,r.context_id) AND (? IS NULL OR r.context_id>?)
                  AND r.version=(SELECT MAX(r2.version) FROM context_revisions r2
                    WHERE r2.tenant_id=r.tenant_id AND r2.project_id=r.project_id AND r2.context_id=r.context_id)
                ORDER BY r.context_id LIMIT ?""",
                (principal.tenant_id, project_id, after, after, limit + 1)).fetchall()
            page = self._page(rows, limit, "context_id")
            for row in page["items"]:
                row["previous_version"] = row["version"] - 1 or None
            return page

    def search(self, principal, project_id, query, *, limit=100):
        """Search latest revisions literally, using SQLite's ASCII case folding.

        Return metadata only. The unindexed linear scan is intended for local prototypes,
        not semantic search or large production datasets.
        """
        _text(query, "query", 256)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id,operation='context.read')
            rows = db.execute("""SELECT r.tenant_id, r.project_id, r.context_id, r.version,
                       r.author, r.summary, r.content_hash, r.created_at FROM context_revisions r
                WHERE r.tenant_id=? AND r.project_id=? AND document_visible('context',r.tenant_id,r.project_id,r.context_id) AND r.version=(
                    SELECT MAX(r2.version) FROM context_revisions r2
                    WHERE r2.tenant_id=r.tenant_id AND r2.project_id=r.project_id AND r2.context_id=r.context_id)
                  AND (instr(lower(r.summary), lower(?)) > 0 OR instr(lower(r.content), lower(?)) > 0)
                ORDER BY r.created_at DESC, r.context_id LIMIT ?""",
                (principal.tenant_id, project_id, query, query, limit)).fetchall()
            return [dict(row, previous_version=row["version"] - 1 or None) for row in rows]

    def search_page(self, principal, project_id, query, *, limit=100, after=None):
        """Search latest revisions literally in project-scoped, live ID-ordered pages."""
        _text(query, "query", 256)
        self._validate_page(limit, after)
        with self._connect() as db:
            db.execute("BEGIN")
            self._authorize(db, principal, project_id,operation='context.read')
            rows = db.execute("""SELECT r.tenant_id, r.project_id, r.context_id, r.version,
                       r.author, r.summary, r.content_hash, r.created_at FROM context_revisions r
                WHERE r.tenant_id=? AND r.project_id=? AND document_visible('context',r.tenant_id,r.project_id,r.context_id) AND (? IS NULL OR r.context_id>?)
                  AND r.version=(SELECT MAX(r2.version) FROM context_revisions r2
                    WHERE r2.tenant_id=r.tenant_id AND r2.project_id=r.project_id AND r2.context_id=r.context_id)
                  AND (instr(lower(r.summary), lower(?)) > 0 OR instr(lower(r.content), lower(?)) > 0)
                ORDER BY r.context_id LIMIT ?""",
                (principal.tenant_id, project_id, after, after, query, query, limit + 1)).fetchall()
            page = self._page(rows, limit, "context_id")
            for row in page["items"]:
                row["previous_version"] = row["version"] - 1 or None
            return page
