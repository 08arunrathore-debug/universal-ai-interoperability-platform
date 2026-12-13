"""Version-5 knowledge expiry and operator-only logical purge."""
import hashlib
import json
import math
import time

from .context_store import Conflict, NotFound, _identifier
from .postgres_knowledge_authorization import KnowledgeNamespaceAdmin, _audit, _revision

LIVE_SQL = """NOT EXISTS (SELECT 1 FROM uai_persistence.knowledge_retention k
    WHERE k.tenant_id=r.tenant_id AND k.project_id=r.project_id
      AND k.namespace_id=r.namespace_id AND k.knowledge_id=r.knowledge_id
      AND (k.purged<>0 OR k.expires_at<=%s))"""


def _key_hash(actor,request_key):
    payload=json.dumps([actor,request_key],ensure_ascii=False,separators=(",",":"))
    return "sha256:"+hashlib.sha256(payload.encode("utf-8")).hexdigest()


def check_request_key(conn,key,actor,request_key,purpose):
    if conn.execute("""SELECT 1 FROM uai_persistence.knowledge_erased_keys
        WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND purpose=%s AND key_hash=%s""",
        (*key,purpose,_key_hash(actor,request_key))).fetchone():
        raise Conflict("request key retired")


def _policy(conn,key,ident):
    return conn.execute("""SELECT expires_at,revision,purged FROM uai_persistence.knowledge_retention
        WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s""",
        (*key,ident)).fetchone()


def _active(row,now):
    return (row is None or (type(row[0]) in (int,float) and math.isfinite(row[0])
            and row[0]>now and row[2]==0))


def ensure_live(conn,key,ident):
    if not _active(_policy(conn,key,ident),time.time()):
        raise NotFound("knowledge unavailable")


def _retire(conn,key,purpose,actor,request_key):
    conn.execute("""INSERT INTO uai_persistence.knowledge_erased_keys
        (tenant_id,project_id,namespace_id,purpose,key_hash)
        VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
        (*key,purpose,_key_hash(actor,request_key)))


class KnowledgeRetentionAdmin(KnowledgeNamespaceAdmin):
    """Trusted version-5 owner only, with no user-facing destructive endpoint."""
    _schema_versions=(9, 10, 11, 12, 13, 14, 15, 16, 17, 18)

    def configure(self,tenant,project,namespace,ident,*,days,expected_revision):
        _revision(expected_revision)
        _identifier(namespace,"namespace")
        _identifier(ident,"knowledge_id")
        if type(days) is not int or not 1<=days<=3650:
            raise ValueError("retention days must be 1–3650")
        key=(tenant,project,namespace)
        with self._transaction(tenant,project) as conn:
            row=_policy(conn,key,ident)
            now=time.time()
            if (row[1] if row else 0)!=expected_revision or not _active(row,now):
                raise Conflict("retention changed or already expired")
            if not conn.execute("""SELECT 1 FROM uai_persistence.knowledge_revisions
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s LIMIT 1""",
                (*key,ident)).fetchone():
                raise NotFound("knowledge unavailable")
            expires=now+days*86400
            revision=expected_revision+1
            if row is None:
                conn.execute("""INSERT INTO uai_persistence.knowledge_retention
                    (tenant_id,project_id,namespace_id,knowledge_id,expires_at,revision,purged)
                    VALUES (%s,%s,%s,%s,%s,%s,0)""",(*key,ident,expires,revision))
            else:
                updated=conn.execute("""UPDATE uai_persistence.knowledge_retention SET expires_at=%s,revision=%s
                    WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s
                    AND revision=%s AND purged=0""",(expires,revision,*key,ident,expected_revision))
                if updated.rowcount!=1:
                    raise Conflict("retention changed")
            _audit(conn,key,"knowledge.retention",ident,revision)
        return {"expires_at":expires,"revision":revision}

    def purge(self,tenant,project,namespace,ident,*,expected_revision,execute=False):
        _revision(expected_revision)
        _identifier(namespace,"namespace")
        _identifier(ident,"knowledge_id")
        if type(execute) is not bool:
            raise ValueError("explicit execute flag required")
        key=(tenant,project,namespace)
        with self._transaction(tenant,project) as conn:
            hold=conn.execute("""SELECT hold FROM uai_persistence.project_retention
                WHERE tenant_id=%s AND project_id=%s""",key[:2]).fetchone()
            row=_policy(conn,key,ident)
            if (hold is None or type(hold[0]) is not int or hold[0]!=0
                    or row is None or row[2]!=0 or row[1]!=expected_revision
                    or type(row[0]) not in (int,float) or not math.isfinite(row[0])
                    or time.time()<row[0]):
                raise Conflict("retention/hold/revision prevents purge")
            revisions=conn.execute("""SELECT author,request_key FROM uai_persistence.knowledge_revisions
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s""",
                (*key,ident)).fetchall()
            refs=conn.execute("""SELECT target_namespace,promotion_id,requester,request_key
                FROM uai_persistence.knowledge_promotions WHERE tenant_id=%s AND project_id=%s
                AND source_namespace=%s AND source_id=%s""",(*key,ident)).fetchall()
            exports=conn.execute("""SELECT collection_id,export_id FROM uai_persistence.organization_exports
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND source_id=%s""",(*key,ident)).fetchall()
            vector_count=conn.execute("""SELECT count(*) FROM uai_persistence.knowledge_vectors
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s
                AND record_kind='native'""",(*key,ident)).fetchone()[0]
            for target,promotion,_,_ in refs:
                vector_count+=conn.execute("""SELECT count(*) FROM uai_persistence.knowledge_vectors
                    WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s
                    AND record_kind='promotion'""",(*key[:2],target,promotion)).fetchone()[0]
            if execute:
                conn.execute("""DELETE FROM uai_persistence.knowledge_vectors
                    WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s
                    AND record_kind='native'""",(*key,ident))
                for collection,export in exports:
                    conn.execute("""DELETE FROM uai_persistence.organization_exports
                        WHERE tenant_id=%s AND project_id=%s AND collection_id=%s AND export_id=%s""",
                        (*key[:2],collection,export))
                    _audit(conn,key,"organization.source_purged",export,None)
                for target,promotion,actor,request_key in refs:
                    dest=(*key[:2],target)
                    conn.execute("""DELETE FROM uai_persistence.knowledge_vectors
                        WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s
                        AND record_kind='promotion'""",(*dest,promotion))
                    _retire(conn,dest,"promotion",actor,request_key)
                    conn.execute("""DELETE FROM uai_persistence.knowledge_promotion_events
                        WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s AND promotion_id=%s""",
                        (*dest,promotion))
                    conn.execute("""DELETE FROM uai_persistence.knowledge_promotions
                        WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s AND promotion_id=%s""",
                        (*dest,promotion))
                    _audit(conn,dest,"promotion.source_purged",promotion,None)
                for actor,request_key in revisions:
                    _retire(conn,key,"publish",actor,request_key)
                conn.execute("""DELETE FROM uai_persistence.knowledge_derived_sources
                    WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s""",(*key,ident))
                conn.execute("""DELETE FROM uai_persistence.knowledge_sources
                    WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s""",(*key,ident))
                conn.execute("""DELETE FROM uai_persistence.knowledge_revisions
                    WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND knowledge_id=%s""",
                    (*key,ident))
                updated=conn.execute("""UPDATE uai_persistence.knowledge_retention
                    SET purged=1,revision=revision+1 WHERE tenant_id=%s AND project_id=%s
                    AND namespace_id=%s AND knowledge_id=%s AND revision=%s AND purged=0""",
                    (*key,ident,expected_revision))
                if updated.rowcount!=1:
                    raise Conflict("retention changed")
                _audit(conn,key,"knowledge.purged",ident,expected_revision+1)
            result={"executed":execute,"revisions":len(revisions),"promotions":len(refs),
                    "revision":expected_revision+int(execute),"organization_exports":len(exports),"vectors":vector_count}
        return result
