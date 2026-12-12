"""Explicit source-bound knowledge imports and operator-only logical retention."""
import json
import time
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier, _text, _verify_content
from .content_policy import ContentRejected
from .document_policy import enforce

SCHEMA = """
CREATE TABLE IF NOT EXISTS knowledge_sources (
    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
    knowledge_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('context','handoff','task')),
    source_id TEXT NOT NULL, source_version INTEGER NOT NULL, binding TEXT NOT NULL,
    PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id),
    UNIQUE(tenant_id,project_id,namespace_id,kind,source_id,source_version),
    FOREIGN KEY(tenant_id,project_id,namespace_id,knowledge_id)
        REFERENCES knowledge_items(tenant_id,project_id,namespace_id,knowledge_id)
);
CREATE TABLE IF NOT EXISTS knowledge_retention (
    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
    knowledge_id TEXT NOT NULL, expires_at REAL NOT NULL, revision INTEGER NOT NULL,
    purged INTEGER NOT NULL CHECK(purged IN (0,1)),
    PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id),
    FOREIGN KEY(tenant_id,project_id,namespace_id,knowledge_id)
        REFERENCES knowledge_items(tenant_id,project_id,namespace_id,knowledge_id)
);
CREATE TABLE IF NOT EXISTS knowledge_erased_keys (
    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, namespace_id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    PRIMARY KEY(tenant_id,project_id,namespace_id,key_hash),
    FOREIGN KEY(tenant_id,project_id,namespace_id)
        REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
);
"""


def digest(value):
    import hashlib
    return "sha256:" + hashlib.sha256(json.dumps(value,ensure_ascii=False,
        separators=(",",":"),sort_keys=True).encode()).hexdigest()


def key_hash(actor, request_key):
    return digest([actor,request_key])


def _floor(db, tenant, project, kind, ident, seen=None):
    """Conservative classification including all inherited source labels."""
    seen = set() if seen is None else seen
    if (kind,ident) in seen or len(seen)>=64:
        raise AccessDenied("source dependency unavailable")
    seen = seen | {(kind,ident)}
    key = (tenant,project)
    label = db.execute("""SELECT classification FROM document_labels WHERE tenant_id=? AND project_id=?
        AND kind=? AND resource_id=?""",(*key,kind,ident)).fetchone()
    floor = label[0] if label else 0
    if kind in ("task","handoff"):
        refs = db.execute("SELECT context_id FROM "+kind+"_context_refs WHERE tenant_id=? AND project_id=? AND "+kind+"_id=?",
                          (*key,ident)).fetchall()
        floor = max([floor]+[_floor(db,*key,"context",r[0],seen) for r in refs])
        if kind=="task":
            task = db.execute("SELECT envelope FROM tasks WHERE tenant_id=? AND project_id=? AND task_id=?",(*key,ident)).fetchone()
            if task is None:
                raise NotFound("source unavailable")
            parent = json.loads(task[0]).get("parent_task_id")
            if parent:
                floor=max(floor,_floor(db,*key,"task",parent,seen))
    return floor


def source_payload(db, store, principal, project, kind, ident, version, classification):
    if kind not in ("context","handoff","task"):
        raise ValueError("unsupported source kind")
    _identifier(ident,"source_id")
    if type(version) is not int or not 1<=version<2**63-1:
        raise ValueError("positive source revision required")
    store._authorize(db,principal,project,operation=kind+".read")
    # Some API deployments do not initialize the optional task subsystem.
    required={"context":("context_revisions",),"handoff":("handoffs","handoff_context_refs"),
              "task":("tasks","task_context_refs")}[kind]
    for table in required:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            raise NotFound("source unavailable")
    enforce(db,principal,project,kind,ident)
    key=(principal.tenant_id,project)
    policy=db.execute("SELECT classification FROM project_access_policies WHERE tenant_id=? AND project_id=?",key).fetchone()
    if max(_floor(db,*key,kind,ident),policy[0] if policy else 0)>classification:
        raise AccessDenied("source classification exceeds namespace")
    if kind=="context":
        row=db.execute("""SELECT summary,content,content_hash FROM context_revisions
            WHERE tenant_id=? AND project_id=? AND context_id=? AND version=?""",(*key,ident,version)).fetchone()
        if row is None: raise NotFound("source unavailable")
        _verify_content(row["content"],row["content_hash"],expected_type=str)
        title,content=row["summary"],row["content"]
    elif kind=="handoff":
        row=db.execute("SELECT summary FROM handoffs WHERE tenant_id=? AND project_id=? AND handoff_id=?",(*key,ident)).fetchone()
        if row is None or version!=1: raise NotFound("source unavailable")
        title,content="Handoff summary",row["summary"]
    else:
        row=db.execute("""SELECT status,revision,result FROM tasks WHERE tenant_id=? AND project_id=? AND task_id=?""",(*key,ident)).fetchone()
        if row is None or row["status"] not in ("completed","artifact_stored") or row["revision"]!=version or not row["result"]:
            raise NotFound("completed source revision unavailable")
        result=json.loads(row["result"])
        title,content="Completed task result",result.get("text") if isinstance(result,dict) else None
    _text(title,"source title",4096); _text(content,"source content",262144)
    store._check_content(db,principal,project,title,content)
    return title,content,digest([kind,ident,version,title,content])


def live(db, store, principal, project, key, ident, classification):
    policy=db.execute("""SELECT expires_at,purged FROM knowledge_retention WHERE tenant_id=? AND project_id=?
        AND namespace_id=? AND knowledge_id=?""",(*key,ident)).fetchone()
    if policy and (policy["purged"] or time.time()>=policy["expires_at"]):
        return False
    source=db.execute("""SELECT * FROM knowledge_sources WHERE tenant_id=? AND project_id=?
        AND namespace_id=? AND knowledge_id=?""",(*key,ident)).fetchone()
    if source is None: return True
    try:
        _,_,binding=source_payload(db,store,principal,project,source["kind"],source["source_id"],
                                   source["source_version"],classification)
        return binding==source["binding"]
    except (AccessDenied,NotFound,IntegrityError,ContentRejected,ValueError,TypeError):
        return False


class KnowledgeLifecycle:
    def __init__(self,kb):
        self.kb,self.store=kb,kb.store

    def ingest(self,principal,project,namespace,kind,source_id,source_version,request_key,*,consent):
        """Import only selected safe fields into one's private namespace."""
        from .knowledge_store import _digest,_now
        if consent is not True: raise ValueError("explicit ingestion consent required")
        _identifier(request_key,"request_key")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            key,ns=self.kb._authorize(db,principal,project,namespace,write=True)
            self.kb._authorize(db,principal,project,namespace)
            self.store._authorize(db,principal,project,write=True,operation="knowledge.ingest")
            if ns["kind"]!="private": raise AccessDenied("ingestion requires private namespace")
            title,content,binding=source_payload(db,self.store,principal,project,kind,source_id,source_version,ns["classification"])
            self.store._check_content(db,principal,project,request_key)
            request_hash=digest(["ingest",binding])
            if db.execute("SELECT 1 FROM knowledge_erased_keys WHERE tenant_id=? AND project_id=? AND namespace_id=? AND key_hash=?",
                          (*key,key_hash(principal.user_id,request_key))).fetchone():
                raise Conflict("request key retired")
            prior=db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=? AND namespace_id=?
                AND author=? AND request_key=?""",(*key,principal.user_id,request_key)).fetchone()
            if prior and prior["request_hash"]!=request_hash: raise Conflict("request key already used")
            source=db.execute("""SELECT * FROM knowledge_sources WHERE tenant_id=? AND project_id=? AND namespace_id=?
                AND kind=? AND source_id=? AND source_version=?""",(*key,kind,source_id,source_version)).fetchone()
            if source:
                if source["binding"]!=binding or not live(db,self.store,principal,project,key,source["knowledge_id"],ns["classification"]):
                    raise NotFound("source import unavailable")
                ident=source["knowledge_id"]
                if not prior:
                    # Deduplicate without silently treating an unbound key as an idempotency receipt.
                    raise Conflict("source already imported; reuse original request key")
            else:
                if prior: raise Conflict("source import unavailable")
                ident=str(uuid4())
                db.execute("INSERT INTO knowledge_items VALUES (?,?,?,?)",(*key,ident))
                db.execute("INSERT INTO knowledge_revisions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                           (*key,ident,1,principal.user_id,title,content,_digest(content),_now(),request_key,request_hash))
                db.execute("INSERT INTO knowledge_sources VALUES (?,?,?,?,?,?,?,?)",(*key,ident,kind,source_id,source_version,binding))
                self.kb._audit(db,key,principal.user_id,"knowledge.ingest",ident,1)
            row=db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND knowledge_id=? AND version=1""",(*key,ident)).fetchone()
            return self.kb._record(row,ns)|{"source":{"kind":kind,"id":source_id,"version":source_version,"binding":binding}}

    def configure(self,tenant,project,namespace,ident,*,days,expected_revision):
        """Trusted operator only; expiry begins at configuration, not publication."""
        from .knowledge_store import _revision
        _revision(expected_revision)
        for value in (namespace,ident): _identifier(value,"identifier")
        if type(days) is not int or not 1<=days<=3650: raise ValueError("retention days must be 1–3650")
        key=(tenant,project,namespace)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.kb._project(db,tenant,project)
            if not db.execute("SELECT 1 FROM knowledge_revisions WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident)).fetchone():
                raise NotFound("knowledge unavailable")
            row=db.execute("SELECT * FROM knowledge_retention WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident)).fetchone()
            if (row["revision"] if row else 0)!=expected_revision or (row and (row["purged"] or time.time()>=row["expires_at"])):
                raise Conflict("retention changed or already expired")
            expires=time.time()+days*86400
            db.execute("""INSERT INTO knowledge_retention VALUES (?,?,?,?,?,?,0) ON CONFLICT
                (tenant_id,project_id,namespace_id,knowledge_id) DO UPDATE SET expires_at=excluded.expires_at,revision=excluded.revision""",
                (*key,ident,expires,expected_revision+1))
            self.kb._audit(db,key,"knowledge-operator","knowledge.retention",ident,expected_revision+1)
            return {"revision":expected_revision+1,"expires_at":expires}

    def purge(self,tenant,project,namespace,ident,*,expected_revision,execute=False):
        """Trusted operator; explicit project hold policy and elapsed item TTL required."""
        from .knowledge_store import _revision
        _revision(expected_revision)
        for value in (namespace,ident): _identifier(value,"identifier")
        if type(execute) is not bool: raise ValueError("explicit execute flag required")
        key=(tenant,project,namespace)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.kb._project(db,tenant,project)
            hold=db.execute("SELECT hold FROM project_retention WHERE tenant_id=? AND project_id=?",key[:2]).fetchone()
            row=db.execute("SELECT * FROM knowledge_retention WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident)).fetchone()
            if hold is None or hold["hold"] or row is None or row["purged"] or row["revision"]!=expected_revision or time.time()<row["expires_at"]:
                raise Conflict("retention/hold/revision prevents purge")
            refs=db.execute("""SELECT * FROM knowledge_promotions WHERE tenant_id=? AND project_id=?
                AND source_namespace=? AND source_id=?""",(*key,ident)).fetchall()
            revisions=db.execute("SELECT author,request_key FROM knowledge_revisions WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident)).fetchall()
            vectors=db.execute("""SELECT count(*) FROM knowledge_vectors WHERE tenant_id=? AND project_id=?
                AND ((namespace_id=? AND knowledge_id=?) OR EXISTS (SELECT 1 FROM knowledge_promotions p
                WHERE p.tenant_id=knowledge_vectors.tenant_id AND p.project_id=knowledge_vectors.project_id
                AND p.target_namespace=knowledge_vectors.namespace_id AND p.promotion_id=knowledge_vectors.knowledge_id
                AND p.source_namespace=? AND p.source_id=?))""",(*key,ident,namespace,ident)).fetchone()[0]
            org_count=db.execute("""SELECT count(*) FROM organization_exports e JOIN organization_collections c
                USING(tenant_id,project_id,collection_id) WHERE e.tenant_id=? AND e.project_id=?
                AND c.namespace_id=? AND e.source_id=?""",(*key,ident)).fetchone()[0]
            if execute:
                db.execute("""DELETE FROM organization_exports WHERE tenant_id=? AND project_id=? AND source_id=?
                    AND collection_id IN (SELECT collection_id FROM organization_collections
                    WHERE tenant_id=? AND project_id=? AND namespace_id=?)""",(*key[:2],ident,*key))
                for ref in refs:
                    target=(*key[:2],ref["target_namespace"])
                    db.execute("DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*target,ref["promotion_id"]))
                    self.kb._audit(db,target,"knowledge-operator","promotion.source_purged",ref["promotion_id"],ref["revision"])
                db.execute("DELETE FROM knowledge_promotions WHERE tenant_id=? AND project_id=? AND source_namespace=? AND source_id=?",(*key,ident))
                db.execute("DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident))
                db.executemany("INSERT OR IGNORE INTO knowledge_erased_keys VALUES (?,?,?,?)",
                               [(*key,key_hash(r["author"],r["request_key"])) for r in revisions])
                db.execute("DELETE FROM knowledge_sources WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident))
                db.execute("DELETE FROM knowledge_revisions WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident))
                db.execute("UPDATE knowledge_retention SET purged=1,revision=revision+1 WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",(*key,ident))
                self.kb._audit(db,key,"knowledge-operator","knowledge.purged",ident,expected_revision+1)
            return {"executed":execute,"revisions":len(revisions),"promotions":len(refs),"vectors":vectors,
                    "revision":expected_revision+int(execute),"organization_exports":org_count}
