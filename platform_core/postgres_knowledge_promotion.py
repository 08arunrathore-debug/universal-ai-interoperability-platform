"""Version-6 private-to-shared promotion workflow, separate trusted service.

Only native authored sources. Review and approved reads are deliberate
reference disclosures, not access to the source namespace.
"""
import json
import time
from datetime import datetime, timezone
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier, _text
from .content_policy import ContentRejected
from .postgres_authorization import authorize_project
from .postgres_knowledge_retention import ensure_live, check_request_key, LIVE_SQL
from .postgres_knowledge_sources import ensure_source
from .postgres_knowledge_authorization import KnowledgeNamespaceAdmin, authorize_namespace, _subject, _audit, _revision
from .postgres_knowledge_store import (
    PostgresKnowledgeStore, _digest, _dlp, _record, _SELECT, _version, _LEVELS,
    _SCOPE, _METADATA, _LATEST, _MATCH, _metadata, _limit, _page, _visible_native,
)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _audit_actor(conn,key,actor,operation,resource,revision):
    conn.execute("""INSERT INTO uai_persistence.knowledge_audit
        (tenant_id,project_id,namespace_id,event_id,actor_id,operation,
         resource_id,resource_version,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (*key,str(uuid4()),actor,operation,resource,revision,_now()))


class PromotionAdmin(KnowledgeNamespaceAdmin):
    _schema_versions = (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)

    def set_approver(self,tenant,project,target,user,enabled,*,expected_revision):
        _identifier(target,"namespace")
        _identifier(user,"principal")
        _revision(expected_revision)
        if type(enabled) is not bool:
            raise ValueError("explicit boolean required")
        key=(tenant,project,target)
        with self._transaction(tenant,project) as conn:
            ns=conn.execute("""SELECT 1 FROM uai_persistence.knowledge_namespaces
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND kind='shared'""",key).fetchone()
            if ns is None:
                raise NotFound("shared namespace unavailable")
            if enabled:
                actor=Principal(tenant,user)
                authorize_namespace(conn,actor,project,target,write=True)
                authorize_project(conn,actor,project,operation="knowledge.approve")
                if _subject(conn,tenant,project,user)[1]!="human":
                    raise AccessDenied("human reviewer required")
            row=conn.execute("""SELECT revision FROM uai_persistence.knowledge_approvers
                WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s AND principal_id=%s""",(*key,user)).fetchone()
            if (row[0] if row else 0)!=expected_revision:
                raise Conflict("reviewer revision changed")
            revision=expected_revision+1
            if row is None:
                conn.execute("""INSERT INTO uai_persistence.knowledge_approvers
                    (tenant_id,project_id,target_namespace,principal_id,enabled,revision)
                    VALUES (%s,%s,%s,%s,%s,%s)""",(*key,user,int(enabled),revision))
            else:
                updated=conn.execute("""UPDATE uai_persistence.knowledge_approvers
                    SET enabled=%s,revision=%s WHERE tenant_id=%s AND project_id=%s
                    AND target_namespace=%s AND principal_id=%s AND revision=%s""",
                    (int(enabled),revision,*key,user,expected_revision))
                if updated.rowcount!=1:
                    raise Conflict("reviewer revision changed")
            _audit(conn,key,"promotion.approver",user,revision)
        return revision


_FIELDS=("promotion_id","source_namespace","source_id","source_version","binding_hash",
         "requester","classification","created_at")
_COLUMNS=", ".join(_FIELDS)


class PostgresKnowledgePromotion:
    """Use a separately verified PromotionRuntimeRole connection, not owner."""

    def __init__(self,database):
        # Reuse transaction/error handling without inheriting authored writes.
        self._transaction=PostgresKnowledgeStore(database)._transaction

    @staticmethod
    def _target(conn,principal,project,target,*,write=False):
        key,ns=authorize_namespace(conn,principal,project,target,write=write)
        if ns["kind"]!="shared":
            raise AccessDenied("shared target required")
        return key,ns

    def _reviewer(self,conn,principal,project,target,requester):
        key,_=self._target(conn,principal,project,target,write=True)
        authorize_namespace(conn,principal,project,target)
        authorize_project(conn,principal,project,operation="knowledge.approve")
        if principal.user_id==requester or _subject(conn,*key[:2],principal.user_id)[1]!="human":
            raise AccessDenied("independent human reviewer required")
        if not conn.execute("""SELECT 1 FROM uai_persistence.knowledge_approvers
            WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s
              AND principal_id=%s AND enabled=1""",(*key,principal.user_id)).fetchone():
            raise AccessDenied("reviewer unavailable")
        return key

    def _source(self,conn,principal,project,source,ident,version,target):
        authorize_project(conn,principal,project,operation="knowledge.share")
        key,ns=authorize_namespace(conn,principal,project,source,write=True)
        authorize_namespace(conn,principal,project,source)
        _,dest=self._target(conn,principal,project,target,write=True)
        if ns["kind"]!="private" or ns["classification"]>dest["classification"]:
            raise AccessDenied("promotion classification or namespace denied")
        ensure_live(conn,key,ident)
        row=conn.execute("SELECT "+_SELECT+""" FROM uai_persistence.knowledge_revisions
            WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s
              AND knowledge_id=%s AND version=%s""",(*key,ident,version)).fetchone()
        if row is None:
            raise NotFound("source unavailable")
        record=_record(row,ns)
        ensure_source(conn,principal,key,ident,ns["classification"])
        _dlp(conn,key,record["title"],record["content"])
        binding=_digest(json.dumps([*key,ident,version,target,ns["classification"],
            dest["classification"],record["title"],record["content_hash"]],
            ensure_ascii=False,separators=(",",":")))
        return record,binding,dest["classification"]

    @staticmethod
    def _load(conn,key,ident):
        row=conn.execute("SELECT "+_COLUMNS+""" FROM uai_persistence.knowledge_promotions
            WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s AND promotion_id=%s""",
            (*key,ident)).fetchone()
        if row is None:
            raise NotFound("promotion unavailable")
        result=dict(zip(_FIELDS,row,strict=True))
        events=conn.execute("""SELECT revision,status,actor_id,created_at
            FROM uai_persistence.knowledge_promotion_events
            WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s AND promotion_id=%s
            ORDER BY revision""",(*key,ident)).fetchall()
        result.update(status="pending",revision=1,approver=None,decided_at=None)
        for revision,status,actor,created in events:
            if revision!=result["revision"]+1 or result["status"] not in ("pending","approved"):
                raise IntegrityError("invalid promotion history")
            if status not in ("approved","rejected","revoked") or (result["status"]=="approved" and status!="revoked"):
                raise IntegrityError("invalid promotion transition")
            if status in ("approved","rejected"):
                if actor==result["requester"]:
                    raise IntegrityError("invalid independent decision")
                result.update(approver=actor,decided_at=created)
            result.update(status=status,revision=revision)
        return result

    @staticmethod
    def _summary(key,row):
        return {"promotion_id":row["promotion_id"],"namespace_id":key[2],
                "status":row["status"],"revision":row["revision"],"binding_hash":row["binding_hash"]}

    def _bound(self,conn,key,row,reader=None):
        record,binding,level=self._source(conn,Principal(key[0],row["requester"]),key[1],
            row["source_namespace"],row["source_id"],row["source_version"],key[2])
        if binding!=row["binding_hash"] or level!=row["classification"]:
            raise Conflict("promotion binding changed")
        if reader is not None:
            ensure_source(conn,reader,(*key[:2],row["source_namespace"]),row["source_id"],level)
        return record

    def request_promotion(self,principal,project,source_namespace,knowledge_id,source_version,target_namespace,request_key):
        for value in (source_namespace,knowledge_id,target_namespace,request_key):
            _identifier(value,"identifier")
        _version(source_version)
        with self._transaction(read_only=False) as conn:
            _,binding,level=self._source(conn,principal,project,source_namespace,knowledge_id,source_version,target_namespace)
            key=(principal.tenant_id,project,target_namespace)
            _dlp(conn,key,request_key)
            check_request_key(conn,key,principal.user_id,request_key,"promotion")
            prior=conn.execute("""SELECT target_namespace,promotion_id,binding_hash
                FROM uai_persistence.knowledge_promotions WHERE tenant_id=%s AND project_id=%s
                AND requester=%s AND request_key=%s""",(*key[:2],principal.user_id,request_key)).fetchone()
            if prior:
                if prior[0]!=target_namespace or prior[2]!=binding:
                    raise Conflict("request key already used")
                ident=prior[1]
            else:
                ident=str(uuid4())
                conn.execute("""INSERT INTO uai_persistence.knowledge_promotions
                    (tenant_id,project_id,target_namespace,promotion_id,source_namespace,source_id,
                     source_version,binding_hash,requester,request_key,classification,created_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (*key,ident,source_namespace,knowledge_id,source_version,binding,
                     principal.user_id,request_key,level,_now()))
                _audit_actor(conn,key,principal.user_id,"promotion.request",ident,1)
            result=self._summary(key,self._load(conn,key,ident))
        return result

    def review_promotion(self,principal,project,target,promotion_id):
        _identifier(promotion_id,"promotion_id")
        with self._transaction(read_only=True) as conn:
            key=self._reviewer(conn,principal,project,target,None)
            row=self._load(conn,key,promotion_id)
            if row["status"]!="pending":
                raise NotFound("pending promotion unavailable")
            self._reviewer(conn,principal,project,target,row["requester"])
            source=self._bound(conn,key,row,principal)
            result=self._summary(key,row)|{"title":source["title"],"content":source["content"],
                "source_version":row["source_version"],"content_hash":source["content_hash"],"trust_level":"untrusted"}
        return result

    def _event(self,conn,key,row,actor,status):
        rev=row["revision"]+1
        conn.execute("""INSERT INTO uai_persistence.knowledge_promotion_events
            (tenant_id,project_id,target_namespace,promotion_id,revision,status,actor_id,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,row["promotion_id"],rev,status,actor,_now()))
        _audit_actor(conn,key,actor,"promotion."+status,row["promotion_id"],rev)
        return self._summary(key,self._load(conn,key,row["promotion_id"]))

    def decide_promotion(self,principal,project,target,promotion_id,approved,*,expected_revision,binding_hash):
        _identifier(promotion_id,"promotion_id")
        _revision(expected_revision)
        if type(approved) is not bool or not isinstance(binding_hash,str):
            raise ValueError("explicit decision and binding required")
        with self._transaction(read_only=False) as conn:
            key=self._reviewer(conn,principal,project,target,None)
            row=self._load(conn,key,promotion_id)
            self._reviewer(conn,principal,project,target,row["requester"])
            if row["status"]!="pending" or row["revision"]!=expected_revision or row["binding_hash"]!=binding_hash:
                raise Conflict("promotion decision changed")
            if approved:
                self._bound(conn,key,row,principal)
            result=self._event(conn,key,row,principal.user_id,"approved" if approved else "rejected")
        return result

    def revoke_promotion(self,principal,project,target,promotion_id,*,expected_revision):
        _identifier(promotion_id,"promotion_id")
        _identifier(target,"namespace")
        _revision(expected_revision)
        with self._transaction(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="knowledge.share")
            key=(principal.tenant_id,project,target)
            row=self._load(conn,key,promotion_id)
            if row["requester"]!=principal.user_id:
                self._reviewer(conn,principal,project,target,row["requester"])
            if row["revision"]!=expected_revision or row["status"] not in ("pending","approved"):
                raise Conflict("promotion state changed")
            result=self._event(conn,key,row,principal.user_id,"revoked")
        return result

    def _approved_record(self,conn,key,promotion_id,principal):
        """Caller has authorized the target; never return a hidden reference."""
        try:
            row=self._load(conn,key,promotion_id)
            if row["status"]!="approved" or not row["approver"]:
                return None
            self._reviewer(conn,Principal(key[0],row["approver"]),key[1],key[2],row["requester"])
            source=self._bound(conn,key,row,Principal(key[0],row["approver"]))
            ensure_source(conn,principal,(*key[:2],row["source_namespace"]),row["source_id"],row["classification"])
        except (AccessDenied,NotFound,ContentRejected,IntegrityError,Conflict):
            return None
        return {"namespace_id":key[2],"knowledge_id":promotion_id,"version":1,
                "author":"approved-promotion","title":source["title"],"content":source["content"],
                "content_hash":source["content_hash"],"created_at":row["decided_at"],
                "classification":next(k for k,v in _LEVELS.items() if v==row["classification"]),
                "trust_level":"untrusted","source_version":row["source_version"],
                "promotion_binding":row["binding_hash"]}

    def get_approved(self,principal,project,target,promotion_id):
        """Explicit approved reference read; not a private namespace grant."""
        _identifier(promotion_id,"promotion_id")
        with self._transaction(read_only=True) as conn:
            key,_=self._target(conn,principal,project,target)
            result=self._approved_record(conn,key,promotion_id,principal)
            if result is None:
                raise NotFound("promotion unavailable")
        return result

    @staticmethod
    def _native_exists(conn,key,ident):
        return conn.execute("SELECT 1 FROM uai_persistence.knowledge_items WHERE "
            +_SCOPE+" AND knowledge_id=%s",(*key,ident)).fetchone() is not None

    @staticmethod
    def _without_body(record):
        return {name:value for name,value in record.items() if name!="content"}

    def get(self,principal,project,namespace,knowledge_id,*,version=None):
        """Unified read: native revisions or an approved reference at version 1."""
        _identifier(knowledge_id,"knowledge_id")
        if version is not None:
            _version(version)
        with self._transaction(read_only=True) as conn:
            key,ns=authorize_namespace(conn,principal,project,namespace)
            sql=("SELECT "+_SELECT+" FROM uai_persistence.knowledge_revisions WHERE "
                 +_SCOPE+" AND knowledge_id=%s")
            args=(*key,knowledge_id)
            if version is not None:
                sql+=" AND version=%s"
                args+=(version,)
            row=conn.execute(sql+" ORDER BY version DESC LIMIT 1",args).fetchone()
            if row is not None:
                ensure_live(conn,key,knowledge_id)
                result=_record(row,ns)
                provenance=ensure_source(conn,principal,key,knowledge_id,ns["classification"])
                if provenance is not None:
                    result["source"]=provenance
            elif (ns["kind"]=="shared" and version in (None,1)
                  and not self._native_exists(conn,key,knowledge_id)):
                result=self._approved_record(conn,key,knowledge_id,principal)
                if result is None:
                    raise NotFound("knowledge unavailable")
            else:
                raise NotFound("knowledge unavailable")
        return result

    def history(self,principal,project,namespace,knowledge_id,*,limit=20,after=0):
        _identifier(knowledge_id,"knowledge_id")
        _limit(limit)
        if type(after) is not int or not 0<=after<2**63:
            raise ValueError("invalid revision cursor")
        with self._transaction(read_only=True) as conn:
            key,ns=authorize_namespace(conn,principal,project,namespace)
            if self._native_exists(conn,key,knowledge_id):
                ensure_live(conn,key,knowledge_id)
                ensure_source(conn,principal,key,knowledge_id,ns["classification"])
                rows=conn.execute("SELECT "+_METADATA+" FROM uai_persistence.knowledge_revisions r"
                    " WHERE r.tenant_id=%s AND r.project_id=%s AND r.namespace_id=%s"
                    " AND r.knowledge_id=%s AND r.version>%s ORDER BY r.version LIMIT %s",
                    (*key,knowledge_id,after,limit+1)).fetchall()
                result=_page(rows,ns,limit,"version")
            else:
                record=self._approved_record(conn,key,knowledge_id,principal) if ns["kind"]=="shared" else None
                if record is None:
                    raise NotFound("knowledge unavailable")
                result={"items":[self._without_body(record)] if after==0 else [],"next_cursor":None}
        return result

    @staticmethod
    def _candidates(conn,key,after,*,pending,requester=None):
        # Fixed-size internal pages. Hidden IDs are never returned as client cursors.
        # Explicit source and reviewer validation is still required for each candidate.
        sql="""SELECT p.promotion_id FROM uai_persistence.knowledge_promotions p
            WHERE p.tenant_id=%s AND p.project_id=%s AND p.target_namespace=%s"""
        if pending:
            sql+=""" AND p.requester<>%s AND NOT EXISTS (
                SELECT 1 FROM uai_persistence.knowledge_promotion_events e
                WHERE e.tenant_id=p.tenant_id AND e.project_id=p.project_id
                  AND e.target_namespace=p.target_namespace AND e.promotion_id=p.promotion_id)"""
            params=(*key,requester)
        else:
            sql+=""" AND EXISTS (SELECT 1 FROM uai_persistence.knowledge_promotion_events e
                WHERE e.tenant_id=p.tenant_id AND e.project_id=p.project_id
                  AND e.target_namespace=p.target_namespace AND e.promotion_id=p.promotion_id
                  AND e.revision=2 AND e.status='approved')
                AND NOT EXISTS (SELECT 1 FROM uai_persistence.knowledge_promotion_events e
                WHERE e.tenant_id=p.tenant_id AND e.project_id=p.project_id
                  AND e.target_namespace=p.target_namespace AND e.promotion_id=p.promotion_id
                  AND e.status='revoked')
                AND NOT EXISTS (SELECT 1 FROM uai_persistence.knowledge_items i
                WHERE i.tenant_id=p.tenant_id AND i.project_id=p.project_id
                  AND i.namespace_id=p.target_namespace AND i.knowledge_id=p.promotion_id)"""
            params=key
        while True:
            rows=conn.execute(sql+" AND p.promotion_id>%s ORDER BY p.promotion_id LIMIT %s",
                (*params,after or "",64)).fetchall()
            for row in rows:
                yield row[0]
            if len(rows)<64:
                return
            after=rows[-1][0]

    def pending_promotions(self,principal,project,target,*,limit=20,after=None):
        """Only live, independently reviewable requests; metadata and visible cursors."""
        _limit(limit)
        if after is not None:
            _identifier(after,"cursor")
        with self._transaction(read_only=True) as conn:
            key=self._reviewer(conn,principal,project,target,None)
            items=[]
            for ident in self._candidates(conn,key,after,pending=True,requester=principal.user_id):
                try:
                    row=self._load(conn,key,ident)
                    if row["status"]!="pending":
                        continue
                    self._reviewer(conn,principal,project,target,row["requester"])
                    self._bound(conn,key,row,principal)
                except (AccessDenied,NotFound,ContentRejected,IntegrityError,Conflict):
                    continue
                items.append(self._summary(key,row))
                if len(items)>limit:
                    break
            result={"items":items[:limit],
                    "next_cursor":items[limit-1]["promotion_id"] if len(items)>limit else None}
        return result

    def _discover(self,principal,project,namespace,*,query,limit,after):
        _limit(limit)
        if after is not None:
            _identifier(after,"cursor")
        with self._transaction(read_only=True) as conn:
            key,ns=authorize_namespace(conn,principal,project,namespace)
            items=_visible_native(conn,principal,key,ns,query,limit,after)
            if ns["kind"]=="shared":
                for ident in self._candidates(conn,key,after,pending=False):
                    # Candidate order and C-collated native IDs share UTF-8 order.
                    # No candidate after the existing lookahead can change this page.
                    if len(items)>limit and ident>items[-1]["knowledge_id"]:
                        break
                    record=self._approved_record(conn,key,ident,principal)
                    if record is None:
                        continue
                    # Match the same fixed ASCII folding as native C collation.
                    if query is not None:
                        fold=str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")
                        if not any(query.translate(fold) in record[field].translate(fold)
                                   for field in ("title","content")):
                            continue
                    items.append(self._without_body(record))
                    items.sort(key=lambda item:item["knowledge_id"])
                    items=items[:limit+1]
            result={"items":items[:limit],
                    "next_cursor":items[limit-1]["knowledge_id"] if len(items)>limit else None}
        return result

    def browse(self,principal,project,namespace,*,limit=20,after=None):
        return self._discover(principal,project,namespace,query=None,limit=limit,after=after)

    def search(self,principal,project,namespace,query,*,limit=20,after=None):
        _text(query,"query",1024)
        if "\x00" in query:
            raise ValueError("PostgreSQL text cannot contain NUL")
        return self._discover(principal,project,namespace,query=query,limit=limit,after=after)
