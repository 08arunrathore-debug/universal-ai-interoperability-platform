"""Trusted local knowledge namespaces. Not an authentication or transport API."""
from datetime import datetime, timezone
import hashlib
import json
from uuid import uuid4

from .access_policy import _LEVELS
from .application_registry import ApplicationRegistry
from .context_store import (AccessDenied, Conflict, ContextStore, NotFound,
                            Principal, IntegrityError, _identifier, _text, _verify_content)
from .content_policy import ContentRejected
from .knowledge_lifecycle import SCHEMA, live, key_hash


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
                CREATE TABLE IF NOT EXISTS knowledge_promotions (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, target_namespace TEXT NOT NULL,
                    promotion_id TEXT NOT NULL, source_namespace TEXT NOT NULL, source_id TEXT NOT NULL,
                    source_version INTEGER NOT NULL, binding_hash TEXT NOT NULL,
                    requester TEXT NOT NULL, request_key TEXT NOT NULL,
                    classification INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','revoked')),
                    revision INTEGER NOT NULL, approver TEXT, created_at TEXT NOT NULL, decided_at TEXT,
                    PRIMARY KEY(tenant_id,project_id,target_namespace,promotion_id),
                    UNIQUE(tenant_id,project_id,requester,request_key),
                    FOREIGN KEY(tenant_id,project_id,target_namespace) REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id),
                    FOREIGN KEY(tenant_id,project_id,source_namespace,source_id,source_version)
                        REFERENCES knowledge_revisions(tenant_id,project_id,namespace_id,knowledge_id,version)
                );
                CREATE TABLE IF NOT EXISTS knowledge_approvers (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, target_namespace TEXT NOT NULL,
                    principal_id TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                    revision INTEGER NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,target_namespace,principal_id),
                    FOREIGN KEY(tenant_id,project_id,target_namespace) REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
                );
                CREATE TABLE IF NOT EXISTS knowledge_vectors (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
                    knowledge_id TEXT NOT NULL, version INTEGER NOT NULL, fingerprint TEXT NOT NULL,
                    binding TEXT NOT NULL, chunk_index INTEGER NOT NULL, vector TEXT NOT NULL,
                    PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id,fingerprint,chunk_index),
                    FOREIGN KEY(tenant_id,project_id,namespace_id) REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
                );
            """)
            db.executescript(SCHEMA)
            from .knowledge_organization import SCHEMA as ORGANIZATION_SCHEMA
            db.executescript(ORGANIZATION_SCHEMA)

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
            db.execute("DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=? AND namespace_id=?", key)
            db.execute("""DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=?
                AND EXISTS (SELECT 1 FROM knowledge_promotions p WHERE p.tenant_id=knowledge_vectors.tenant_id
                AND p.project_id=knowledge_vectors.project_id AND p.target_namespace=knowledge_vectors.namespace_id
                AND p.promotion_id=knowledge_vectors.knowledge_id AND p.source_namespace=?)""",key)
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
            if db.execute("SELECT 1 FROM knowledge_erased_keys WHERE tenant_id=? AND project_id=? AND namespace_id=? AND key_hash=?",
                          (*key,key_hash(principal.user_id,request_key))).fetchone():
                raise Conflict("request key retired")
            prior = db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND author=? AND request_key=?""", (*key, principal.user_id, request_key)).fetchone()
            if prior is not None:
                if prior["request_hash"] != request_hash:
                    raise Conflict("request key already used")
                if not live(db,self.store,principal,project,key,prior["knowledge_id"],ns["classification"]):
                    raise NotFound("knowledge unavailable")
                return self._record(prior, ns)
            if knowledge_id is None:
                knowledge_id = str(uuid4())
                db.execute("INSERT INTO knowledge_items VALUES (?,?,?,?)", (*key, knowledge_id))
                current = 0
            else:
                if not live(db,self.store,principal,project,key,knowledge_id,ns["classification"]):
                    raise NotFound("knowledge unavailable")
                if db.execute("SELECT 1 FROM knowledge_sources WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,knowledge_id)).fetchone():
                    raise Conflict("source-bound imports cannot be edited")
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
            db.execute("DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",
                       (*key,knowledge_id))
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
                if ns["kind"] == "shared" and version in (None, 1):
                    promoted = self._promoted_record(db, principal, project, key, knowledge_id)
                    if promoted is not None:
                        return promoted
                raise NotFound("knowledge unavailable")
            if not live(db,self.store,principal,project,key,knowledge_id,ns["classification"]):
                raise NotFound("knowledge unavailable")
            result=self._record(row,ns)
            source=db.execute("SELECT kind,source_id,source_version,binding FROM knowledge_sources WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,knowledge_id)).fetchone()
            if source:
                result["source"]={"kind":source["kind"],"id":source["source_id"],"version":source["source_version"],"binding":source["binding"]}
            retention=db.execute("SELECT expires_at FROM knowledge_retention WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,knowledge_id)).fetchone()
            if retention:
                result["expires_at"]=retention["expires_at"]
            return result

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

    def browse(self, principal, project, namespace, *, limit=20, after=None):
        """List currently authorized latest metadata, without a search term."""
        return self.search(principal,project,namespace,"",limit=limit,after=after,_browse=True)

    def search(self, principal, project, namespace, query, *, limit=20, after=None, _browse=False):
        """Search latest revisions literally within one authorized namespace.

        SQLite lower() provides ASCII case-insensitivity, not semantic matching.
        Metadata only. Live ID-ordered pages; no global counts or snippets.
        """
        if not _browse:
            _text(query, "query", 1024)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError("limit must be 1–50")
        if after is not None:
            _identifier(after, "cursor")
        with self.store._connect() as db:
            db.execute("BEGIN")
            key, ns = self._authorize(db, principal, project, namespace)
            if not _browse:
                self.store._check_content(db, principal, project, query)
            rows = db.execute("""SELECT r.namespace_id,r.knowledge_id,r.version,r.author,
                r.title,r.content_hash,r.created_at FROM knowledge_revisions r
                WHERE r.tenant_id=? AND r.project_id=? AND r.namespace_id=? AND r.knowledge_id>?
                AND r.version=(SELECT MAX(v.version) FROM knowledge_revisions v
                  WHERE v.tenant_id=r.tenant_id AND v.project_id=r.project_id
                  AND v.namespace_id=r.namespace_id AND v.knowledge_id=r.knowledge_id)
                ORDER BY r.knowledge_id""", (*key, after or ""))
            items = []
            for r in rows:
                if not live(db,self.store,principal,project,key,r["knowledge_id"],ns["classification"]):
                    continue
                match=db.execute("""SELECT 1 FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                    AND namespace_id=? AND knowledge_id=? AND version=?
                    AND (instr(lower(title),lower(?))>0 OR instr(lower(content),lower(?))>0)""",
                    (*key,r["knowledge_id"],r["version"],query,query)).fetchone()
                if match:
                    items.append(self._metadata(r,ns))
                    if len(items)>limit: break
            if ns["kind"] == "shared":
                # Only inspect content after checking the current source and approval
                # rights. Never include hidden IDs in cursors, counts or results.
                candidates = db.execute("""SELECT promotion_id FROM knowledge_promotions
                    WHERE tenant_id=? AND project_id=? AND target_namespace=?
                    AND status='approved' AND promotion_id>? ORDER BY promotion_id""", (*key, after or ""))
                # SQLite lower() is ASCII-only, matching the native search contract.
                for candidate in candidates:
                    item = self._promoted_record(db, principal, project, key, candidate[0])
                    if item is None:
                        continue
                    if db.execute("SELECT instr(lower(?),lower(?))>0 OR instr(lower(?),lower(?))>0",
                                  (item["title"], query, item["content"], query)).fetchone()[0]:
                        items.append({k:v for k,v in item.items() if k != "content"})
                        items.sort(key=lambda item:item["knowledge_id"])
                        items = items[:limit+1]
                        if len(items) == limit+1 and candidate[0] >= items[-1]["knowledge_id"]:
                            break
            items = items[:limit+1]
            return {"items": items[:limit], "next_cursor": items[limit-1]["knowledge_id"] if len(items)>limit else None}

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
                promoted = self._promoted_record(db, principal, project, key, knowledge_id) if ns["kind"] == "shared" else None
                if promoted is None:
                    raise NotFound("knowledge unavailable")
                return {"items": [{k:v for k,v in promoted.items() if k != "content"}] if after == 0 else [],
                        "next_cursor": None}
            if not live(db,self.store,principal,project,key,knowledge_id,ns["classification"]):
                raise NotFound("knowledge unavailable")
            rows = db.execute("""SELECT namespace_id,knowledge_id,version,author,title,content_hash,created_at
                FROM knowledge_revisions WHERE tenant_id=? AND project_id=? AND namespace_id=?
                AND knowledge_id=? AND version>? ORDER BY version LIMIT ?""",
                (*key, knowledge_id, after, limit+1)).fetchall()
            items = [self._metadata(r, ns) for r in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["version"] if len(rows)>limit else None}

    def set_approver(self, tenant, project, namespace, user, enabled, *, expected_revision):
        """Trusted operator only: explicitly grant/revoke independent human review."""
        _revision(expected_revision)
        _identifier(namespace, "namespace"); _identifier(user, "principal")
        if type(enabled) is not bool:
            raise ValueError("explicit boolean required")
        key = (tenant, project, namespace)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._project(db, tenant, project)
            ns = db.execute("""SELECT * FROM knowledge_namespaces WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND kind='shared'""", key).fetchone()
            if ns is None:
                raise NotFound("shared namespace unavailable")
            if enabled:
                if not ns["enabled"]:
                    raise AccessDenied("namespace unavailable")
                self._authorize(db, Principal(tenant,user), project, namespace, write=True)
                if self._subject(db, tenant, project, user)["subject_type"] != "human":
                    raise AccessDenied("human reviewer required")
            row = db.execute("""SELECT revision FROM knowledge_approvers WHERE tenant_id=? AND project_id=?
                AND target_namespace=? AND principal_id=?""", (*key,user)).fetchone()
            if (row[0] if row else 0) != expected_revision:
                raise Conflict("reviewer revision changed")
            db.execute("""INSERT INTO knowledge_approvers VALUES (?,?,?,?,?,?) ON CONFLICT
                (tenant_id,project_id,target_namespace,principal_id) DO UPDATE SET
                enabled=excluded.enabled,revision=excluded.revision""", (*key,user,int(enabled),expected_revision+1))
            self._audit(db,key,"knowledge-operator","promotion.approver",user,expected_revision+1)
            return expected_revision+1

    @staticmethod
    def _promotion(db, key, promotion_id):
        row = db.execute("""SELECT * FROM knowledge_promotions WHERE tenant_id=? AND project_id=?
            AND target_namespace=? AND promotion_id=?""", (*key,promotion_id)).fetchone()
        if row is None:
            raise NotFound("promotion unavailable")
        return row

    def _reviewer(self, db, principal, project, target, requester):
        if principal.user_id == requester:
            raise AccessDenied("independent reviewer required")
        key, ns = self._authorize(db,principal,project,target,write=True)
        self.store._authorize(db,principal,project,write=True,operation="knowledge.approve")
        if (ns["kind"] != "shared" or self._subject(db,principal.tenant_id,project,principal.user_id)["subject_type"] != "human"
                or not db.execute("""SELECT 1 FROM knowledge_approvers WHERE tenant_id=? AND project_id=?
                    AND target_namespace=? AND principal_id=? AND enabled=1""",(*key,principal.user_id)).fetchone()):
            raise AccessDenied("reviewer unavailable")
        return key,ns

    def _source(self, db, principal, project, source, ident, version, target):
        self.store._authorize(db,principal,project,write=True,operation="knowledge.share")
        key, ns = self._authorize(db,principal,project,source,write=True)
        self._authorize(db,principal,project,source)
        _, dest = self._authorize(db,principal,project,target,write=True)
        if ns["kind"] != "private" or dest["kind"] != "shared" or ns["classification"] > dest["classification"]:
            raise AccessDenied("promotion classification or namespace denied")
        row = db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
            AND namespace_id=? AND knowledge_id=? AND version=?""",(*key,ident,version)).fetchone()
        if row is None:
            raise NotFound("source unavailable")
        if not live(db,self.store,principal,project,key,ident,ns["classification"]):
            raise NotFound("source unavailable")
        record = self._record(row,ns)
        self.store._check_content(db,principal,project,record["title"],record["content"])
        binding = _digest(json.dumps([*key,ident,version,target,ns["classification"],dest["classification"],
            record["title"],record["content_hash"]],ensure_ascii=False,separators=(",",":")))
        return record,binding,dest["classification"]

    @staticmethod
    def _promotion_result(row):
        return {"promotion_id":row["promotion_id"],"namespace_id":row["target_namespace"],
                "status":row["status"],"revision":row["revision"],"binding_hash":row["binding_hash"]}

    def request_promotion(self, principal, project, source_namespace, knowledge_id, source_version,
                          target_namespace, request_key):
        for value in (source_namespace,knowledge_id,target_namespace,request_key):
            _identifier(value,"identifier")
        _revision(source_version)
        if source_version == 0:
            raise ValueError("positive source version required")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            _, binding, classification = self._source(db,principal,project,source_namespace,knowledge_id,
                                                       source_version,target_namespace)
            key = (principal.tenant_id,project,target_namespace)
            prior = db.execute("""SELECT * FROM knowledge_promotions WHERE tenant_id=? AND project_id=?
                AND requester=? AND request_key=?""",(*key[:2],principal.user_id,request_key)).fetchone()
            if prior is not None:
                if prior["binding_hash"] != binding:
                    raise Conflict("request key already used")
                return self._promotion_result(prior)
            ident = str(uuid4())
            db.execute("""INSERT INTO knowledge_promotions VALUES (?,?,?,?,?,?,?,?,?,?,?,'pending',1,NULL,?,NULL)""",
                       (*key,ident,source_namespace,knowledge_id,source_version,binding,principal.user_id,
                        request_key,classification,_now()))
            self._audit(db,key,principal.user_id,"promotion.request",ident,1)
            return self._promotion_result(self._promotion(db,key,ident))

    def review_promotion(self, principal, project, target, promotion_id):
        """Preview only the explicitly requested revision, not its private namespace."""
        _identifier(promotion_id,"promotion_id")
        with self.store._connect() as db:
            db.execute("BEGIN")
            key,_ = self._authorize(db,principal,project,target,write=True)
            row = self._promotion(db,key,promotion_id)
            self._reviewer(db,principal,project,target,row["requester"])
            if row["status"] != "pending":
                raise NotFound("pending promotion unavailable")
            source,binding,classification = self._source(db,Principal(key[0],row["requester"]),project,
                row["source_namespace"],row["source_id"],row["source_version"],target)
            if not live(db,self.store,principal,project,(*key[:2],row["source_namespace"]),row["source_id"],classification):
                raise NotFound("source unavailable")
            if binding != row["binding_hash"] or classification != row["classification"]:
                raise Conflict("promotion binding changed")
            return self._promotion_result(row) | {"title":source["title"],"content":source["content"],
                "source_version":row["source_version"],"content_hash":source["content_hash"],
                "trust_level":"untrusted"}

    def decide_promotion(self, principal, project, target, promotion_id, approved, *, expected_revision, binding_hash):
        _identifier(promotion_id,"promotion_id"); _revision(expected_revision)
        if type(approved) is not bool or not isinstance(binding_hash,str):
            raise ValueError("explicit decision and binding required")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            key,_ = self._authorize(db,principal,project,target,write=True)
            row = self._promotion(db,key,promotion_id)
            self._reviewer(db,principal,project,target,row["requester"])
            if row["status"] != "pending" or row["revision"] != expected_revision or row["binding_hash"] != binding_hash:
                raise Conflict("promotion decision changed")
            if approved:
                _,binding,classification = self._source(db,Principal(key[0],row["requester"]),project,
                    row["source_namespace"],row["source_id"],row["source_version"],target)
                if not live(db,self.store,principal,project,(*key[:2],row["source_namespace"]),row["source_id"],classification):
                    raise NotFound("source unavailable")
                if binding != binding_hash or classification != row["classification"]:
                    raise Conflict("promotion binding changed")
            status = "approved" if approved else "rejected"
            db.execute("""UPDATE knowledge_promotions SET status=?,revision=revision+1,approver=?,decided_at=?
                WHERE tenant_id=? AND project_id=? AND target_namespace=? AND promotion_id=?""",
                (status,principal.user_id,_now(),*key,promotion_id))
            self._audit(db,key,principal.user_id,"promotion."+status,promotion_id,expected_revision+1)
            return self._promotion_result(self._promotion(db,key,promotion_id))

    def revoke_promotion(self, principal, project, target, promotion_id, *, expected_revision):
        _identifier(promotion_id,"promotion_id"); _revision(expected_revision)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.store._authorize(db,principal,project,write=True,operation="knowledge.share")
            key = (principal.tenant_id,project,target)
            _identifier(target,"namespace")
            row = self._promotion(db,key,promotion_id)
            if row["requester"] != principal.user_id:
                self._reviewer(db,principal,project,target,row["requester"])
            if row["revision"] != expected_revision or row["status"] not in ("pending","approved"):
                raise Conflict("promotion state changed")
            db.execute("""UPDATE knowledge_promotions SET status='revoked',revision=revision+1
                WHERE tenant_id=? AND project_id=? AND target_namespace=? AND promotion_id=?""",(*key,promotion_id))
            db.execute("DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",
                       (*key,promotion_id))
            self._audit(db,key,principal.user_id,"promotion.revoked",promotion_id,expected_revision+1)
            return self._promotion_result(self._promotion(db,key,promotion_id))

    def _promoted_record(self, db, principal, project, key, promotion_id):
        """Called only after reader's shared namespace authorization, in same transaction."""
        try:
            row = self._promotion(db,key,promotion_id)
            if row["status"] != "approved" or not row["approver"]:
                return None
            source,binding,classification = self._source(db,Principal(key[0],row["requester"]),project,
                row["source_namespace"],row["source_id"],row["source_version"],key[2])
            self._reviewer(db,Principal(key[0],row["approver"]),project,key[2],row["requester"])
            source_key=(*key[:2],row["source_namespace"])
            if not live(db,self.store,principal,project,source_key,row["source_id"],classification):
                return None
            if not live(db,self.store,Principal(key[0],row["approver"]),project,source_key,row["source_id"],classification):
                return None
            if binding != row["binding_hash"] or classification != row["classification"]:
                return None
            return {"namespace_id":key[2],"knowledge_id":promotion_id,"version":1,
                    "author":"approved-promotion","title":source["title"],"content":source["content"],
                    "content_hash":source["content_hash"],"created_at":row["decided_at"],
                    "classification":next(k for k,v in _LEVELS.items() if v == classification),
                    "trust_level":"untrusted","source_version":row["source_version"],
                    "promotion_binding":binding}
        except (AccessDenied,NotFound,ContentRejected,IntegrityError):
            return None

    def pending_promotions(self, principal, project, target, *, limit=20, after=None):
        """Reviewer-only pending metadata; no source namespace or content disclosure."""
        if type(limit) is not int or not 1<=limit<=50:
            raise ValueError("limit must be 1–50")
        if after is not None:
            _identifier(after,"cursor")
        with self.store._connect() as db:
            db.execute("BEGIN")
            # None is not a principal ID; requires actual independent reviewer grant.
            key,_ = self._reviewer(db,principal,project,target,None)
            rows=db.execute("""SELECT * FROM knowledge_promotions WHERE tenant_id=? AND project_id=?
                AND target_namespace=? AND status='pending' AND promotion_id>? ORDER BY promotion_id""",
                (*key,after or ""))
            items=[]
            for row in rows:
                if row["requester"]==principal.user_id:
                    continue
                try:
                    _,binding,classification=self._source(db,Principal(key[0],row["requester"]),project,
                        row["source_namespace"],row["source_id"],row["source_version"],target)
                    if binding!=row["binding_hash"] or classification!=row["classification"]:
                        continue
                    if not live(db,self.store,principal,project,(*key[:2],row["source_namespace"]),row["source_id"],classification):
                        continue
                except (AccessDenied,NotFound,ContentRejected,IntegrityError):
                    continue
                items.append(self._promotion_result(row))
                if len(items)>limit:
                    break
            return {"items":items[:limit],"next_cursor":items[limit-1]["promotion_id"] if len(items)>limit else None}
