"""Opt-in, same-tenant organization collections of pinned native shared revisions.

Only trusted operators can provision, export or grant access. No content copies,
private re-export, cross-tenant sharing, or model-callable administration.
"""
import json
from uuid import uuid4

from .access_policy import _LEVELS, enforce_project_policy
from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier, _text
from .knowledge_lifecycle import live

SCHEMA = """
CREATE TABLE IF NOT EXISTS organization_collections (
    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, collection_id TEXT NOT NULL,
    namespace_id TEXT NOT NULL, curator TEXT NOT NULL, title TEXT NOT NULL,
    classification INTEGER NOT NULL CHECK(classification BETWEEN 0 AND 3),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), revision INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,project_id,collection_id), UNIQUE(tenant_id,collection_id),
    FOREIGN KEY(tenant_id,project_id,namespace_id)
        REFERENCES knowledge_namespaces(tenant_id,project_id,namespace_id)
);
CREATE TABLE IF NOT EXISTS organization_grants (
    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, collection_id TEXT NOT NULL,
    recipient_project TEXT NOT NULL, principal_id TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), revision INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,project_id,collection_id,recipient_project,principal_id),
    FOREIGN KEY(tenant_id,project_id,collection_id)
        REFERENCES organization_collections(tenant_id,project_id,collection_id),
    FOREIGN KEY(tenant_id,recipient_project) REFERENCES projects(tenant_id,project_id)
);
CREATE TABLE IF NOT EXISTS organization_exports (
    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, collection_id TEXT NOT NULL,
    export_id TEXT NOT NULL, source_id TEXT NOT NULL, source_version INTEGER NOT NULL,
    binding TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), revision INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,project_id,collection_id,export_id),
    UNIQUE(tenant_id,project_id,collection_id,source_id,source_version),
    FOREIGN KEY(tenant_id,project_id,collection_id)
        REFERENCES organization_collections(tenant_id,project_id,collection_id)
);
CREATE INDEX IF NOT EXISTS organization_recipient_lookup
    ON organization_grants(tenant_id,recipient_project,principal_id,enabled,collection_id);
"""


def _revision(value):
    if type(value) is not int or not 0 <= value < 2**63-1:
        raise ValueError("invalid revision")


def _page(limit,after):
    if type(limit) is not int or not 1<=limit<=50:
        raise ValueError("limit must be 1–50")
    if after is not None:
        _identifier(after,"cursor")


def _classification(value):
    return next(k for k,v in _LEVELS.items() if v==value)


class OrganizationKnowledge:
    def __init__(self,kb):
        self.kb,self.store=kb,kb.store

    @staticmethod
    def _key(row):
        return (row["tenant_id"],row["project_id"],row["collection_id"])

    def _floor(self,db,tenant,project):
        row=db.execute("SELECT classification FROM project_access_policies WHERE tenant_id=? AND project_id=?",
                       (tenant,project)).fetchone()
        return row[0] if row else 0

    def _curator(self,db,row):
        actor=Principal(row["tenant_id"],row["curator"])
        project=row["project_id"]
        key,ns=self.kb._authorize(db,actor,project,row["namespace_id"],write=True)
        self.kb._authorize(db,actor,project,row["namespace_id"])
        self.store._authorize(db,actor,project,write=True,operation="knowledge.organization.export")
        subject=self.kb._subject(db,*key[:2],actor.user_id)
        if (ns["kind"]!="shared" or subject["subject_type"]!="human"
                or subject["clearance"]<row["classification"]
                or max(ns["classification"],self._floor(db,*key[:2]))>row["classification"]):
            raise AccessDenied("collection unavailable")
        self.store._check_content(db,actor,project,row["title"])
        return actor,key,ns

    def _recipient(self,db,principal,project,row):
        self.store._authorize(db,principal,project,operation="knowledge.read")
        self.store._authorize(db,principal,project,operation="knowledge.organization.read")
        subject=self.kb._subject(db,principal.tenant_id,project,principal.user_id)
        if principal.tenant_id!=row["tenant_id"] or subject["clearance"]<row["classification"]:
            raise AccessDenied("collection unavailable")
        # A service must retain its own enabled project-private identity.
        if subject["subject_type"]=="service":
            own=db.execute("""SELECT namespace_id FROM knowledge_namespaces WHERE tenant_id=? AND project_id=?
                AND kind='private' AND owner_principal=? AND enabled=1""",
                (principal.tenant_id,project,principal.user_id)).fetchone()
            if own is None:
                raise AccessDenied("dedicated receiving identity required")
            self.kb._authorize(db,principal,project,own[0])
        # Explicit export grants substitute for SOURCE membership only for this
        # dedicated read operation. An enabled source policy can veto it.
        enforce_project_policy(db,principal,row["project_id"],"knowledge.organization.consume","viewer")
        self.store._check_content(db,principal,project,row["title"])

    def _collection(self,db,tenant,collection):
        _identifier(collection,"collection_id")
        row=db.execute("SELECT * FROM organization_collections WHERE tenant_id=? AND collection_id=? AND enabled=1",
                       (tenant,collection)).fetchone()
        if row is None:
            raise NotFound("collection unavailable")
        return row

    def _audit(self,db,row,operation,resource,revision):
        self.kb._audit(db,(row["tenant_id"],row["project_id"],row["namespace_id"]),
                       "knowledge-operator",operation,resource,revision)

    def provision(self,tenant,project,namespace,curator,title,*,classification,consent):
        """Trusted operator: explicitly opt source project into one collection."""
        if consent is not True or classification not in _LEVELS:
            raise ValueError("explicit consent and classification required")
        _identifier(namespace,"namespace");_identifier(curator,"curator");_text(title,"title",512)
        row={"tenant_id":tenant,"project_id":project,"namespace_id":namespace,
             "curator":curator,"title":title,"classification":_LEVELS[classification],
             "collection_id":str(uuid4())}
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._curator(db,row)
            db.execute("INSERT INTO organization_collections VALUES (?,?,?,?,?,?,?,1,1)",
                       (*self._key(row),namespace,curator,title,row["classification"]))
            self._audit(db,row,"organization.provision",row["collection_id"],1)
        return row["collection_id"]

    def set_grant(self,tenant,collection,recipient_project,user,enabled,*,expected_revision,consent=False):
        """Trusted operator: receiving-project and principal opt-in, read-only."""
        _revision(expected_revision);_identifier(recipient_project,"project");_identifier(user,"principal")
        if type(enabled) is not bool or (enabled and consent is not True):
            raise ValueError("explicit receiving consent required")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._collection(db,tenant,collection);key=self._key(row)
            if enabled:
                self._curator(db,row)
                self._recipient(db,Principal(tenant,user),recipient_project,row)
            current=db.execute("""SELECT revision FROM organization_grants WHERE tenant_id=? AND project_id=?
                AND collection_id=? AND recipient_project=? AND principal_id=?""",(*key,recipient_project,user)).fetchone()
            if (current[0] if current else 0)!=expected_revision:
                raise Conflict("organization grant revision changed")
            db.execute("""INSERT INTO organization_grants VALUES (?,?,?,?,?,?,?) ON CONFLICT
                (tenant_id,project_id,collection_id,recipient_project,principal_id) DO UPDATE SET
                enabled=excluded.enabled,revision=excluded.revision""",
                (*key,recipient_project,user,int(enabled),expected_revision+1))
            self._audit(db,row,"organization.grant",collection,expected_revision+1)
            return expected_revision+1

    def _source(self,db,row,ident,version):
        from .knowledge_store import _digest
        actor,key,ns=self._curator(db,row)
        if not live(db,self.store,actor,row["project_id"],key,ident,ns["classification"]):
            raise NotFound("source unavailable")
        # Only native shared entries, never private promotions or imports.
        if db.execute("SELECT 1 FROM knowledge_sources WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?",
                      (*key,ident)).fetchone():
            raise AccessDenied("source-bound re-export denied")
        source=db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
            AND namespace_id=? AND knowledge_id=? AND version=?""",(*key,ident,version)).fetchone()
        if source is None:
            raise NotFound("native shared revision unavailable")
        item=self.kb._record(source,ns)
        self.store._check_content(db,actor,row["project_id"],item["title"],item["content"])
        binding=_digest(json.dumps([*self._key(row),row["namespace_id"],ident,version,
            ns["classification"],row["classification"],item["title"],item["content_hash"]],
            ensure_ascii=False,separators=(",",":")))
        return item,binding

    def preview(self,tenant,collection,ident,version):
        _identifier(ident,"knowledge_id");_revision(version)
        if version==0:raise ValueError("positive revision required")
        with self.store._connect() as db:
            db.execute("BEGIN")
            row=self._collection(db,tenant,collection)
            item,binding=self._source(db,row,ident,version)
            return {"title":item["title"],"content":item["content"],"binding":binding,"source_version":version}

    def export(self,tenant,collection,ident,version,*,binding,consent):
        """Trusted operator approves exact preview; no source data copied."""
        _identifier(ident,"knowledge_id");_revision(version)
        if version==0 or consent is not True or not isinstance(binding,str):
            raise ValueError("explicit exact-revision export required")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._collection(db,tenant,collection);key=self._key(row)
            _,actual=self._source(db,row,ident,version)
            if actual!=binding:
                raise Conflict("source binding changed")
            prior=db.execute("""SELECT export_id FROM organization_exports WHERE tenant_id=? AND project_id=?
                AND collection_id=? AND source_id=? AND source_version=?""",(*key,ident,version)).fetchone()
            if prior:
                raise Conflict("source revision already reserved")
            export_id=str(uuid4())
            db.execute("INSERT INTO organization_exports VALUES (?,?,?,?,?,?,?,1,1)",(*key,export_id,ident,version,binding))
            self._audit(db,row,"organization.export",export_id,1)
            return export_id

    def revoke(self,tenant,collection,*,expected_revision,export_id=None):
        """Trusted operator permanent collection or individual export revocation."""
        _revision(expected_revision)
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._collection(db,tenant,collection);key=self._key(row)
            if export_id is None:
                result=db.execute("""UPDATE organization_collections SET enabled=0,revision=revision+1
                    WHERE tenant_id=? AND project_id=? AND collection_id=? AND enabled=1 AND revision=?""",(*key,expected_revision))
            else:
                _identifier(export_id,"export_id")
                result=db.execute("""UPDATE organization_exports SET enabled=0,revision=revision+1
                    WHERE tenant_id=? AND project_id=? AND collection_id=? AND export_id=? AND enabled=1 AND revision=?""",
                    (*key,export_id,expected_revision))
            if result.rowcount!=1:
                raise Conflict("organization revision changed")
            self._audit(db,row,"organization.revoke",export_id or collection,expected_revision+1)
            return expected_revision+1

    def _authorize(self,db,principal,project,collection):
        self.store._authorize(db,principal,project,operation="knowledge.organization.read")
        row=self._collection(db,principal.tenant_id,collection);key=self._key(row)
        if not db.execute("""SELECT 1 FROM organization_grants WHERE tenant_id=? AND project_id=?
            AND collection_id=? AND recipient_project=? AND principal_id=? AND enabled=1""",
            (*key,project,principal.user_id)).fetchone():
            raise AccessDenied("collection unavailable")
        self._recipient(db,principal,project,row)
        self._curator(db,row)
        return row

    def _visible(self,db,principal,project,row,export):
        try:
            item,binding=self._source(db,row,export["source_id"],export["source_version"])
            if binding!=export["binding"]:
                return None
            self.store._check_content(db,principal,project,item["title"],item["content"])
            return {"collection_id":row["collection_id"],"export_id":export["export_id"],
                "title":item["title"],"content":item["content"],"content_hash":item["content_hash"],
                "source_version":export["source_version"],"binding":binding,
                "classification":_classification(row["classification"]),"trust_level":"untrusted"}
        except (AccessDenied,NotFound,ContentRejected,IntegrityError):
            return None

    def collections(self,principal,project,*,limit=20,after=None):
        _page(limit,after)
        with self.store._connect() as db:
            db.execute("BEGIN")
            self.store._authorize(db,principal,project,operation="knowledge.organization.read")
            rows=db.execute("""SELECT collection_id FROM organization_grants WHERE tenant_id=?
                AND recipient_project=? AND principal_id=? AND enabled=1 AND collection_id>? ORDER BY collection_id""",
                (principal.tenant_id,project,principal.user_id,after or ""))
            items=[]
            for candidate in rows:
                try:row=self._authorize(db,principal,project,candidate[0])
                except (AccessDenied,NotFound,ContentRejected):continue
                items.append({"collection_id":row["collection_id"],"title":row["title"],
                              "classification":_classification(row["classification"])})
                if len(items)>limit:break
            return {"items":items[:limit],"next_cursor":items[limit-1]["collection_id"] if len(items)>limit else None}

    def search(self,principal,project,collection,query,*,limit=20,after=None):
        _text(query,"query",1024);_page(limit,after)
        with self.store._connect() as db:
            db.execute("BEGIN")
            row=self._authorize(db,principal,project,collection);key=self._key(row)
            self.store._check_content(db,principal,project,query)
            rows=db.execute("""SELECT * FROM organization_exports WHERE tenant_id=? AND project_id=?
                AND collection_id=? AND enabled=1 AND export_id>? ORDER BY export_id""",(*key,after or ""))
            items=[]
            for candidate in rows:
                item=self._visible(db,principal,project,row,candidate)
                if item is None:continue
                if db.execute("SELECT instr(lower(?),lower(?))>0 OR instr(lower(?),lower(?))>0",
                              (item["title"],query,item["content"],query)).fetchone()[0]:
                    items.append({k:v for k,v in item.items() if k!="content"})
                    if len(items)>limit:break
            return {"items":items[:limit],"next_cursor":items[limit-1]["export_id"] if len(items)>limit else None}

    def get(self,principal,project,collection,export_id):
        _identifier(export_id,"export_id")
        with self.store._connect() as db:
            db.execute("BEGIN")
            row=self._authorize(db,principal,project,collection);key=self._key(row)
            export=db.execute("""SELECT * FROM organization_exports WHERE tenant_id=? AND project_id=?
                AND collection_id=? AND export_id=? AND enabled=1""",(*key,export_id)).fetchone()
            item=self._visible(db,principal,project,row,export) if export else None
            if item is None:raise NotFound("export unavailable")
            return item
