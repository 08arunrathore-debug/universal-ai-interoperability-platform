"""Trusted local knowledge namespaces. Not an authentication or transport API."""
from datetime import datetime, timezone
import hashlib
import json
from uuid import uuid4

from .access_policy import _LEVELS
from .application_registry import ApplicationRegistry
from .context_store import (AccessDenied, Conflict, ContextStore, NotFound,
                            _identifier, _text, _verify_content)


def _revision(value):
    if type(value) is not int or not 0 <= value < 2**63 - 1:
        raise ValueError("invalid expected revision")


def _now():
    return datetime.now(timezone.utc).isoformat()


def _digest(value):
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


class KnowledgeStore:
    def __init__(self, store):
        if not isinstance(store, ContextStore):
            raise TypeError("trusted ContextStore required")
        self.store = store
        ApplicationRegistry(store)
        with store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS knowledge_namespaces (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK(kind IN ('shared','private')),
                    application_id TEXT, owner_principal TEXT,
                    classification INTEGER NOT NULL CHECK(classification BETWEEN 0 AND 3),
                    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), revision INTEGER NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,namespace_id),
                    UNIQUE(tenant_id,project_id,application_id),
                    UNIQUE(tenant_id,project_id,owner_principal),
                    CHECK((kind='shared' AND application_id IS NULL AND owner_principal IS NULL)
                       OR (kind='private' AND application_id IS NOT NULL AND owner_principal IS NOT NULL)),
                    FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id),
                    FOREIGN KEY(tenant_id,project_id,application_id)
                        REFERENCES applications(tenant_id,project_id,application_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS knowledge_one_shared
                    ON knowledge_namespaces(tenant_id,project_id) WHERE kind='shared';
                CREATE TABLE IF NOT EXISTS knowledge_grants (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL, role TEXT CHECK(role IN ('viewer','writer')), revision INTEGER NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,namespace_id,principal_id),
                    FOREIGN KEY(tenant_id,project_id,namespace_id)
                        REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
                );
                CREATE TABLE IF NOT EXISTS knowledge_items (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
                    knowledge_id TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id),
                    FOREIGN KEY(tenant_id,project_id,namespace_id)
                        REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
                );
                CREATE TABLE IF NOT EXISTS knowledge_revisions (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
                    knowledge_id TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
                    author TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL, content_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL, request_key TEXT NOT NULL, request_hash TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id,version),
                    UNIQUE(tenant_id,project_id,namespace_id,author,request_key),
                    FOREIGN KEY(tenant_id,project_id,namespace_id,knowledge_id)
                        REFERENCES knowledge_items(tenant_id,project_id,namespace_id,knowledge_id)
                );
                CREATE TABLE IF NOT EXISTS knowledge_audit (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
                    event_id TEXT NOT NULL, actor_id TEXT NOT NULL, operation TEXT NOT NULL,
                    resource_id TEXT, resource_version INTEGER, created_at TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,namespace_id,event_id),
                    FOREIGN KEY(tenant_id,project_id,namespace_id)
                        REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
                );
            """)

    @staticmethod
    def _project(db, tenant, project):
        _identifier(tenant, "tenant"); _identifier(project, "project")
        if not db.execute("SELECT 1 FROM projects WHERE tenant_id=? AND project_id=?", (tenant, project)).fetchone():
            raise NotFound("project unavailable")
        if db.execute("SELECT 1 FROM project_retention WHERE tenant_id=? AND project_id=? AND archived_at IS NOT NULL",
                      (tenant, project)).fetchone():
            raise AccessDenied("project unavailable")

    @staticmethod
    def _subject(db, tenant, project, user):
        _identifier(user, "principal")
        ContextStore._active_principal(db, tenant, user)
        row = db.execute("""SELECT a.clearance,a.subject_type,m.role FROM memberships m
            JOIN principal_attributes a ON a.tenant_id=m.tenant_id AND a.user_id=m.user_id
            WHERE m.tenant_id=? AND m.project_id=? AND m.user_id=?""",
            (tenant, project, user)).fetchone()
        if row is None:
            raise AccessDenied("knowledge access unavailable")
        return row

    @staticmethod
    def _audit(db, key, actor, operation, resource=None, version=None):
        # Project-wide audit listing must not reveal private knowledge IDs or counts.
        db.execute("INSERT INTO knowledge_audit VALUES (?,?,?,?,?,?,?,?,?)",
                   (*key, str(uuid4()), actor, operation, resource, version, _now()))

    def provision(self, tenant, project, *, classification, application_id=None, service_principal=None):
        """Trusted administrator only. Bind one dedicated service identity per app/project."""
        if not isinstance(classification, str) or classification not in _LEVELS:
            raise ValueError("explicit classification required")
        if (application_id is None) != (service_principal is None):
            raise ValueError("private namespace requires application and dedicated principal")
        private = application_id is not None
        if private:
            _identifier(application_id, "application_id")
            _identifier(service_principal, "service_principal")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._project(db, tenant, project)
            if private:
                app = db.execute("""SELECT * FROM applications WHERE tenant_id=? AND project_id=?
                    AND application_id=? AND status='enabled'""", (tenant, project, application_id)).fetchone()
                subject = self._subject(db, tenant, project, service_principal)
                if (app is None or app["registered_by"] == service_principal
                        or subject["subject_type"] != "service"
                        or subject["clearance"] < _LEVELS[classification]):
                    raise AccessDenied("dedicated service identity required")
                duplicate = db.execute("""SELECT 1 FROM knowledge_namespaces WHERE tenant_id=? AND project_id=?
                    AND (application_id=? OR owner_principal=?)""",
                    (tenant, project, application_id, service_principal)).fetchone()
            else:
                duplicate = db.execute("""SELECT 1 FROM knowledge_namespaces WHERE tenant_id=? AND project_id=?
                    AND kind='shared'""", (tenant, project)).fetchone()
            if duplicate:
                raise Conflict("namespace binding already reserved")
            namespace = str(uuid4())
            key = (tenant, project, namespace)
            db.execute("INSERT INTO knowledge_namespaces VALUES (?,?,?,?,?,?,?,?,1)",
                       (*key, "private" if private else "shared", application_id, service_principal,
                        _LEVELS[classification], 1))
            self._audit(db, key, "knowledge-operator", "namespace.provision", namespace, 1)
            return namespace

    def set_grant(self, tenant, project, namespace, user, role, *, expected_revision):
        """Trusted administrator CAS; only shared grants can be changed."""
        _revision(expected_revision)
        _identifier(namespace, "namespace"); _identifier(user, "principal")
        if role not in (None, "viewer", "writer"):
            raise ValueError("invalid namespace role")
        key = (tenant, project, namespace)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._project(db, tenant, project)
            row = db.execute("""SELECT * FROM knowledge_namespaces WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND kind='shared' AND enabled=1""", key).fetchone()
            if row is None:
                raise NotFound("shared namespace unavailable")
            if role is not None:
                subject = self._subject(db, tenant, project, user)
                if subject["clearance"] < row["classification"] or (role == "writer" and subject["role"] != "writer"):
                    raise AccessDenied("grant exceeds current authority")
            current = db.execute("""SELECT revision FROM knowledge_grants WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND principal_id=?""", (*key, user)).fetchone()
            if (current[0] if current else 0) != expected_revision:
                raise Conflict("grant revision changed")
            db.execute("""INSERT INTO knowledge_grants VALUES (?,?,?,?,?,?) ON CONFLICT
                (tenant_id,project_id,namespace_id,principal_id) DO UPDATE SET role=excluded.role,revision=excluded.revision""",
                (*key, user, role, expected_revision+1))
            self._audit(db, key, "knowledge-operator", "grant.change", user, expected_revision+1)
            return expected_revision+1

    def revoke_namespace(self, tenant, project, namespace, *, expected_revision):
        """Trusted administrator permanent revocation; never reassign a binding."""
        _revision(expected_revision); _identifier(namespace, "namespace")
        key = (tenant, project, namespace)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._project(db, tenant, project)
            result = db.execute("""UPDATE knowledge_namespaces SET enabled=0,revision=revision+1
                WHERE tenant_id=? AND project_id=? AND namespace_id=? AND enabled=1 AND revision=?""",
                (*key, expected_revision))
            if result.rowcount != 1:
                raise Conflict("namespace revision changed or unavailable")
            self._audit(db, key, "knowledge-operator", "namespace.revoke", namespace, expected_revision+1)
            return expected_revision+1

    def _authorize(self, db, principal, project, namespace, *, write=False):
        _identifier(namespace, "namespace")
        self.store._authorize(db, principal, project, write=write,
                              operation="knowledge.write" if write else "knowledge.read")
        key = (principal.tenant_id, project, namespace)
        row = db.execute("""SELECT * FROM knowledge_namespaces WHERE tenant_id=? AND project_id=?
            AND namespace_id=? AND enabled=1""", key).fetchone()
        subject = self._subject(db, principal.tenant_id, project, principal.user_id)
        if row is None or subject["clearance"] < row["classification"]:
            raise AccessDenied("knowledge access unavailable")
        if row["kind"] == "private":
            if row["owner_principal"] != principal.user_id or subject["subject_type"] != "service":
                raise AccessDenied("knowledge access unavailable")
            if not db.execute("""SELECT 1 FROM applications WHERE tenant_id=? AND project_id=?
                AND application_id=? AND status='enabled'""", (*key[:2], row["application_id"])).fetchone():
                raise AccessDenied("knowledge access unavailable")
        else:
            grant = db.execute("""SELECT role FROM knowledge_grants WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND principal_id=?""", (*key, principal.user_id)).fetchone()
            if grant is None or grant["role"] is None or (write and grant["role"] != "writer"):
                raise AccessDenied("knowledge access unavailable")
        return key, row

    @staticmethod
    def _record(row, namespace):
        _verify_content(row["content"], row["content_hash"], expected_type=str)
        return {name: row[name] for name in ("namespace_id","knowledge_id","version","author",
                 "title","content","content_hash","created_at")} | {
                 "classification": next(k for k,v in _LEVELS.items() if v == namespace["classification"]),
                 "trust_level": "untrusted"}

    def publish(self, principal, project, namespace, title, content, request_key, *,
                knowledge_id=None, expected_version=0):
        """Append a revision with CAS and payload-bound idempotency."""
        _text(title, "title", 4096); _text(content, "content", 262144)
        _identifier(request_key, "request_key"); _revision(expected_version)
        if knowledge_id is not None:
            _identifier(knowledge_id, "knowledge_id")
        elif expected_version != 0:
            raise ValueError("new knowledge requires version zero")
        request_hash = _digest(json.dumps([knowledge_id,expected_version,title,content], ensure_ascii=False,
                                         separators=(",",":")))
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            key, ns = self._authorize(db, principal, project, namespace, write=True)
            self.store._check_content(db, principal, project, title, content, request_key)
            prior = db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND author=? AND request_key=?""", (*key, principal.user_id, request_key)).fetchone()
            if prior is not None:
                if prior["request_hash"] != request_hash:
                    raise Conflict("request key already used")
                return self._record(prior, ns)
            if knowledge_id is None:
                knowledge_id = str(uuid4())
                db.execute("INSERT INTO knowledge_items VALUES (?,?,?,?)", (*key, knowledge_id))
                current = 0
            else:
                current = db.execute("""SELECT MAX(version) FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                    AND namespace_id=? AND knowledge_id=?""", (*key, knowledge_id)).fetchone()[0]
                if current is None:
                    raise NotFound("knowledge unavailable")
            if current != expected_version:
                raise Conflict("knowledge version changed")
            version = current+1
            db.execute("INSERT INTO knowledge_revisions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (*key, knowledge_id, version, principal.user_id, title, content, _digest(content),
                        _now(), request_key, request_hash))
            self._audit(db, key, principal.user_id, "knowledge.publish", knowledge_id, version)
            row = db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND knowledge_id=? AND version=?""", (*key, knowledge_id, version)).fetchone()
            return self._record(row, ns)

    def get(self, principal, project, namespace, knowledge_id, *, version=None):
        _identifier(knowledge_id, "knowledge_id")
        if version is not None:
            _revision(version)
            if version == 0:
                raise ValueError("positive version required")
        with self.store._connect() as db:
            db.execute("BEGIN")
            key, ns = self._authorize(db, principal, project, namespace)
            args = (*key, knowledge_id)
            query = """SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND knowledge_id=?"""
            if version is not None:
                query += " AND version=?"
                args += (version,)
            row = db.execute(query + " ORDER BY version DESC LIMIT 1", args).fetchone()
            if row is None:
                raise NotFound("knowledge unavailable")
            return self._record(row, ns)

    def namespaces(self, principal, project):
        """Only the currently readable shared namespace and caller's private namespace."""
        with self.store._connect() as db:
            db.execute("BEGIN")
            self.store._authorize(db, principal, project, operation="knowledge.read")
            self._subject(db, principal.tenant_id, project, principal.user_id)
            rows = db.execute("""SELECT namespace_id FROM knowledge_namespaces
                WHERE tenant_id=? AND project_id=? AND enabled=1
                AND (owner_principal=? OR kind='shared') ORDER BY namespace_id""",
                (principal.tenant_id, project, principal.user_id)).fetchall()
            items = []
            for row in rows:
                namespace = row["namespace_id"]
                try:
                    _, ns = self._authorize(db, principal, project, namespace)
                except AccessDenied:
                    continue
                items.append({"namespace_id": namespace, "kind": ns["kind"],
                              "classification": next(k for k,v in _LEVELS.items() if v == ns["classification"])})
            return {"items": items}

    @staticmethod
    def _metadata(row, namespace):
        return {name: row[name] for name in ("namespace_id", "knowledge_id", "version", "author",
                 "title", "content_hash", "created_at")} | {
                 "classification": next(k for k,v in _LEVELS.items() if v == namespace["classification"]),
                 "trust_level": "untrusted"}

    def search(self, principal, project, namespace, query, *, limit=20, after=None):
        """Search latest revisions literally within one authorized namespace.

        SQLite lower() provides ASCII case-insensitivity, not semantic matching.
        Metadata only. Live ID-ordered pages; no global counts or snippets.
        """
        _text(query, "query", 1024)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError("limit must be 1–50")
        if after is not None:
            _identifier(after, "cursor")
        with self.store._connect() as db:
            db.execute("BEGIN")
            key, ns = self._authorize(db, principal, project, namespace)
            self.store._check_content(db, principal, project, query)
            rows = db.execute("""SELECT r.namespace_id,r.knowledge_id,r.version,r.author,
                r.title,r.content_hash,r.created_at FROM knowledge_revisions r
                WHERE r.tenant_id=? AND r.project_id=? AND r.namespace_id=? AND r.knowledge_id>?
                AND r.version=(SELECT MAX(v.version) FROM knowledge_revisions v
                  WHERE v.tenant_id=r.tenant_id AND v.project_id=r.project_id
                  AND v.namespace_id=r.namespace_id AND v.knowledge_id=r.knowledge_id)
                AND (instr(lower(r.title),lower(?))>0 OR instr(lower(r.content),lower(?))>0)
                ORDER BY r.knowledge_id LIMIT ?""", (*key, after or "", query, query, limit+1)).fetchall()
            items = [self._metadata(r, ns) for r in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["knowledge_id"] if len(rows)>limit else None}

    def history(self, principal, project, namespace, knowledge_id, *, limit=20, after=0):
        """Metadata for immutable revisions, with bounded ascending version pages."""
        _identifier(knowledge_id, "knowledge_id")
        _revision(after)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError("limit must be 1–50")
        with self.store._connect() as db:
            db.execute("BEGIN")
            key, ns = self._authorize(db, principal, project, namespace)
            if not db.execute("""SELECT 1 FROM knowledge_items WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND knowledge_id=?""", (*key, knowledge_id)).fetchone():
                raise NotFound("knowledge unavailable")
            rows = db.execute("""SELECT namespace_id,knowledge_id,version,author,title,content_hash,created_at
                FROM knowledge_revisions WHERE tenant_id=? AND project_id=? AND namespace_id=?
                AND knowledge_id=? AND version>? ORDER BY version LIMIT ?""",
                (*key, knowledge_id, after, limit+1)).fetchall()
            items = [self._metadata(r, ns) for r in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["version"] if len(rows)>limit else None}
