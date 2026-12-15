"""Same-tenant, pinned native shared exports. Trusted administration is separate."""
import json
from contextlib import contextmanager
from uuid import uuid4

from .access_policy import _LEVELS
from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier, _text
from .postgres_authorization import authorize_project, _policy_allows
from .postgres_knowledge_authorization import authorize_namespace, _subject, _audit, _revision
from .postgres_knowledge_retention import ensure_live
from .postgres_knowledge_sources import lineage
from .postgres_knowledge_store import PostgresKnowledgeStore, _digest, _record, _SELECT, _dlp, _limit, _version
from .postgres_persistence import SchemaMigrator, PersistenceError

_FIELDS=("project_id","collection_id","namespace_id","curator","title","classification")
_SCOPE="tenant_id=%s AND project_id=%s AND collection_id=%s"
_HIDDEN=(AccessDenied,NotFound,ContentRejected,IntegrityError,Conflict)


def _collection(conn,tenant,collection):
    _identifier(collection,"collection_id")
    row=conn.execute("SELECT "+", ".join(_FIELDS)+""" FROM uai_persistence.organization_collections
        WHERE tenant_id=%s AND collection_id=%s AND enabled=1""",(tenant,collection)).fetchone()
    if row is None:
        raise NotFound("collection unavailable")
    result=dict(zip(_FIELDS,row,strict=True))
    if type(result["classification"]) is not int or not 0<=result["classification"]<=3:
        raise AccessDenied("collection unavailable")
    result["tenant_id"]=tenant
    return result


def _key(row):
    return row["tenant_id"],row["project_id"],row["collection_id"]


def _namespace(row):
    return row["tenant_id"],row["project_id"],row["namespace_id"]


def _classification(row):
    return next(k for k,v in _LEVELS.items() if v==row["classification"])


def _policy(conn,tenant,project):
    return conn.execute("""SELECT classification,permissions,subject_types
        FROM uai_persistence.project_access_policies WHERE tenant_id=%s AND project_id=%s""",
        (tenant,project)).fetchone()


def _curator(conn,row):
    tenant,project,namespace=_namespace(row)
    actor=Principal(tenant,row["curator"])
    key,ns=authorize_namespace(conn,actor,project,namespace,write=True)
    authorize_namespace(conn,actor,project,namespace)
    authorize_project(conn,actor,project,operation="knowledge.organization.export")
    subject=_subject(conn,tenant,project,actor.user_id)
    policy=_policy(conn,tenant,project)
    level=row["classification"]
    if (ns["kind"]!="shared" or subject[1]!="human" or subject[0]<level
            or ns["classification"]>level
            or (policy is not None and (type(policy[0]) is not int or not 0<=policy[0]<=level))):
        raise AccessDenied("collection unavailable")
    _dlp(conn,key,row["title"])
    return key,ns


def _recipient(conn,principal,project,row):
    authorize_project(conn,principal,project,operation="knowledge.read")
    authorize_project(conn,principal,project,operation="knowledge.organization.read")
    if principal.tenant_id!=row["tenant_id"]:
        raise AccessDenied("collection unavailable")
    clearance,kind,_=_subject(conn,principal.tenant_id,project,principal.user_id)
    if clearance<row["classification"]:
        raise AccessDenied("collection unavailable")
    if kind=="service":
        own=conn.execute("""SELECT namespace_id FROM uai_persistence.knowledge_namespaces
            WHERE tenant_id=%s AND project_id=%s AND owner_principal=%s AND kind='private' AND enabled=1""",
            (principal.tenant_id,project,principal.user_id)).fetchone()
        if own is None:
            raise AccessDenied("dedicated receiving identity required")
        authorize_namespace(conn,principal,project,own[0])
    # Virtual viewer is scoped to this export only. No source membership granted.
    policy=_policy(conn,row["tenant_id"],row["project_id"])
    if policy is not None and not _policy_allows(policy,(clearance,kind),"knowledge.organization.consume","viewer"):
        raise AccessDenied("collection unavailable")
    _dlp(conn,(principal.tenant_id,project),row["title"])


def _source(conn,row,ident,version):
    key,ns=_curator(conn,row)
    ensure_live(conn,key,ident)
    if lineage(conn,key,ident) is not None:
        raise AccessDenied("source-bound re-export denied")
    stored=conn.execute("SELECT "+_SELECT+""" FROM uai_persistence.knowledge_revisions
        WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s AND version=%s""",
        (*key,ident,version)).fetchone()
    if stored is None:
        raise NotFound("native shared revision unavailable")
    item=_record(stored,ns)
    _dlp(conn,key,item["title"],item["content"])
    binding=_digest(json.dumps([*_key(row),row["namespace_id"],ident,version,
        ns["classification"],row["classification"],item["title"],item["content_hash"]],
        ensure_ascii=False,separators=(",",":")))
    return item,binding


def _audit_org(conn,row,operation,ident,revision):
    _audit(conn,_namespace(row),operation,ident,revision)


class OrganizationKnowledgeAdmin:
    """Owner-only operator interface. Independent consent established outside API."""
    def __init__(self,database,*,schema_version=None,recovery_activation=None):
        if schema_version is not None and (type(schema_version) is not int or schema_version!=19):
            raise ValueError("explicit reviewed v19 admin schema required")
        from .postgres_v19_fresh_scope import validate_recovery_activation
        validate_recovery_activation(schema_version,recovery_activation)
        self._recovery_activation=recovery_activation
        self._schema_version=schema_version
        self._tx=PostgresKnowledgeStore(database)._transaction

    @contextmanager
    def _transaction(self,tenant,*,read_only=False):
        _identifier(tenant,"tenant")
        with self._tx(read_only=read_only) as conn:
            if self._schema_version==19:
                from .postgres_v19_fresh_scope import verify_v19_owner_activation
                verify_v19_owner_activation(conn,self._recovery_activation)
            elif SchemaMigrator._ledger(conn) not in (7,8,9,10,11,12,13,14,15,16,17,18):
                raise PersistenceError("version-7 through version-18 schema required")
            yield conn

    def _fresh(self,conn,tenant,project):
        from .postgres_v19_fresh_scope import verify_v19_project_scope
        verify_v19_project_scope(conn,tenant,project,self._recovery_activation)

    def provision(self,tenant,project,namespace,curator,title,*,classification,consent):
        if consent is not True or not isinstance(classification,str) or classification not in _LEVELS:
            raise ValueError("explicit consent and classification required")
        _identifier(namespace,"namespace")
        _identifier(curator,"curator")
        _text(title,"title",512)
        if "\x00" in title:
            raise ValueError("invalid title")
        row=dict(tenant_id=tenant,project_id=project,collection_id=str(uuid4()),namespace_id=namespace,
                 curator=curator,title=title,classification=_LEVELS[classification])
        with self._transaction(tenant) as conn:
            self._fresh(conn,tenant,project)
            _curator(conn,row)
            conn.execute("""INSERT INTO uai_persistence.organization_collections
                (tenant_id,project_id,collection_id,namespace_id,curator,title,classification,enabled,revision)
                VALUES (%s,%s,%s,%s,%s,%s,%s,1,1)""",(*_key(row),namespace,curator,title,row["classification"]))
            _audit_org(conn,row,"organization.provision",row["collection_id"],1)
        return row["collection_id"]

    def set_grant(self,tenant,collection,recipient_project,user,enabled,*,expected_revision,consent=False):
        _revision(expected_revision)
        _identifier(recipient_project,"recipient_project")
        _identifier(user,"principal")
        if type(enabled) is not bool or (enabled and consent is not True):
            raise ValueError("explicit receiving consent required")
        with self._transaction(tenant) as conn:
            row=_collection(conn,tenant,collection)
            self._fresh(conn,tenant,row["project_id"])
            self._fresh(conn,tenant,recipient_project)
            key=_key(row)
            if enabled:
                _curator(conn,row)
                _recipient(conn,Principal(tenant,user),recipient_project,row)
            prior=conn.execute("SELECT revision FROM uai_persistence.organization_grants WHERE "+_SCOPE+
                " AND recipient_project=%s AND principal_id=%s",(*key,recipient_project,user)).fetchone()
            if (prior[0] if prior else 0)!=expected_revision:
                raise Conflict("organization grant revision changed")
            revision=expected_revision+1
            if prior is None:
                conn.execute("""INSERT INTO uai_persistence.organization_grants
                    (tenant_id,project_id,collection_id,recipient_project,principal_id,enabled,revision)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)""",(*key,recipient_project,user,int(enabled),revision))
            else:
                updated=conn.execute("UPDATE uai_persistence.organization_grants SET enabled=%s,revision=%s WHERE "+
                    _SCOPE+" AND recipient_project=%s AND principal_id=%s AND revision=%s",
                    (int(enabled),revision,*key,recipient_project,user,expected_revision))
                if updated.rowcount!=1:
                    raise Conflict("organization grant revision changed")
            _audit_org(conn,row,"organization.grant",collection,revision)
        return revision

    def preview(self,tenant,collection,ident,version):
        _identifier(ident,"knowledge_id")
        _version(version)
        with self._transaction(tenant,read_only=True) as conn:
            row=_collection(conn,tenant,collection)
            self._fresh(conn,tenant,row["project_id"])
            item,binding=_source(conn,row,ident,version)
            result={"title":item["title"],"content":item["content"],"binding":binding,"source_version":version}
        return result

    def export(self,tenant,collection,ident,version,*,binding,consent):
        _identifier(ident,"knowledge_id")
        _version(version)
        if consent is not True or not isinstance(binding,str):
            raise ValueError("explicit exact-revision export required")
        with self._transaction(tenant) as conn:
            row=_collection(conn,tenant,collection)
            self._fresh(conn,tenant,row["project_id"])
            _,actual=_source(conn,row,ident,version)
            if actual!=binding:
                raise Conflict("source binding changed")
            if conn.execute("SELECT 1 FROM uai_persistence.organization_exports WHERE "+_SCOPE+
                " AND source_id=%s AND source_version=%s",(*_key(row),ident,version)).fetchone():
                raise Conflict("source revision already reserved")
            export_id=str(uuid4())
            conn.execute("""INSERT INTO uai_persistence.organization_exports
                (tenant_id,project_id,collection_id,namespace_id,export_id,source_id,source_version,binding,enabled,revision)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1,1)""",(*_key(row),row["namespace_id"],export_id,ident,version,binding))
            _audit_org(conn,row,"organization.export",export_id,1)
        return export_id

    def revoke(self,tenant,collection,*,expected_revision,export_id=None):
        _revision(expected_revision)
        if export_id is not None:
            _identifier(export_id,"export_id")
        with self._transaction(tenant) as conn:
            row=_collection(conn,tenant,collection)
            self._fresh(conn,tenant,row["project_id"])
            if export_id is None:
                result=conn.execute("UPDATE uai_persistence.organization_collections SET enabled=0,revision=revision+1 WHERE "+
                    _SCOPE+" AND enabled=1 AND revision=%s",(*_key(row),expected_revision))
            else:
                result=conn.execute("UPDATE uai_persistence.organization_exports SET enabled=0,revision=revision+1 WHERE "+
                    _SCOPE+" AND export_id=%s AND enabled=1 AND revision=%s",(*_key(row),export_id,expected_revision))
            if result.rowcount!=1:
                raise Conflict("organization revision changed")
            _audit_org(conn,row,"organization.revoke",export_id or collection,expected_revision+1)
        return expected_revision+1


def _authorize(conn,principal,project,collection):
    authorize_project(conn,principal,project,operation="knowledge.organization.read")
    row=_collection(conn,principal.tenant_id,collection)
    if not conn.execute("SELECT 1 FROM uai_persistence.organization_grants WHERE "+_SCOPE+
        " AND recipient_project=%s AND principal_id=%s AND enabled=1",(*_key(row),project,principal.user_id)).fetchone():
        raise AccessDenied("collection unavailable")
    _recipient(conn,principal,project,row)
    _curator(conn,row)
    return row


def _visible(conn,principal,project,row,export):
    try:
        ident,source,version,binding=export
        item,actual=_source(conn,row,source,version)
        if binding!=actual:
            return None
        _dlp(conn,(principal.tenant_id,project),item["title"],item["content"])
        return dict(collection_id=row["collection_id"],export_id=ident,title=item["title"],
            content=item["content"],content_hash=item["content_hash"],source_version=version,
            binding=binding,classification=_classification(row),trust_level="untrusted")
    except _HIDDEN:
        return None


def _page_args(limit,after):
    _limit(limit)
    if after is not None:
        _identifier(after,"cursor")


def _batch(conn,sql,params,after):
    cursor=after or ""
    while True:
        rows=conn.execute(sql,(*params,cursor,64)).fetchall()
        for row in rows:
            yield row
        if len(rows)<64:
            return
        cursor=rows[-1][0]


def _page(items,limit,field):
    return {"items":items[:limit],"next_cursor":items[limit-1][field] if len(items)>limit else None}


class PostgresOrganizationKnowledge:
    """Read facade requiring verified OrganizationRuntimeRole, no mutations."""
    def __init__(self,database):
        self._tx=PostgresKnowledgeStore(database)._transaction

    def collections(self,principal,project,*,limit=20,after=None):
        _page_args(limit,after)
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="knowledge.organization.read")
            items=[]
            for (ident,) in _batch(conn,"""SELECT collection_id FROM uai_persistence.organization_grants
                WHERE tenant_id=%s AND recipient_project=%s AND principal_id=%s AND enabled=1
                  AND collection_id>%s ORDER BY collection_id LIMIT %s""",
                (principal.tenant_id,project,principal.user_id),after):
                try:
                    row=_authorize(conn,principal,project,ident)
                except _HIDDEN:
                    continue
                items.append(dict(collection_id=ident,title=row["title"],classification=_classification(row)))
                if len(items)>limit:
                    break
            result=_page(items,limit,"collection_id")
        return result

    def get(self,principal,project,collection,export_id):
        _identifier(export_id,"export_id")
        with self._tx(read_only=True) as conn:
            row=_authorize(conn,principal,project,collection)
            export=conn.execute("SELECT export_id,source_id,source_version,binding FROM uai_persistence.organization_exports WHERE "+
                _SCOPE+" AND export_id=%s AND enabled=1",(*_key(row),export_id)).fetchone()
            result=_visible(conn,principal,project,row,export) if export else None
            if result is None:
                raise NotFound("export unavailable")
        return result

    def search(self,principal,project,collection,query,*,limit=20,after=None):
        _text(query,"query",1024)
        if "\x00" in query:
            raise ValueError("invalid query")
        _page_args(limit,after)
        fold=str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")
        with self._tx(read_only=True) as conn:
            row=_authorize(conn,principal,project,collection)
            _dlp(conn,(principal.tenant_id,project),query)
            items=[]
            for export in _batch(conn,"SELECT export_id,source_id,source_version,binding FROM uai_persistence.organization_exports WHERE "+
                _SCOPE+" AND enabled=1 AND export_id>%s ORDER BY export_id LIMIT %s",_key(row),after):
                item=_visible(conn,principal,project,row,export)
                if item is None:
                    continue
                if any(query.translate(fold) in item[field].translate(fold) for field in ("title","content")):
                    items.append({k:v for k,v in item.items() if k!="content"})
                    if len(items)>limit:
                        break
            result=_page(items,limit,"export_id")
        return result
