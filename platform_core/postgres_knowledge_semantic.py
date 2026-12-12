"""Explicit pgvector semantic retrieval for current authorized knowledge.

The operator supplies a trusted local embedder and verified SemanticRuntimeRole.
No model calls happen inside a database transaction; no cloud fallback.
"""
import json
import math
from datetime import datetime, timezone
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier, _text
from .content_policy import ContentRejected
from .semantic_memory import EmbeddingUnavailable, _chunks, _vector
from .postgres_knowledge_store import PostgresKnowledgeStore, _digest, _dlp, _record, _SELECT, _SCOPE, _limit
from .postgres_knowledge_authorization import authorize_namespace
from .postgres_knowledge_promotion import PostgresKnowledgePromotion
from .postgres_knowledge_retention import ensure_live
from .postgres_knowledge_sources import ensure_source

MAX_VISIBLE_CHUNKS=10000
_HIDDEN=(AccessDenied,NotFound,ContentRejected,IntegrityError,Conflict)
_VECTOR_SCOPE=_SCOPE+" AND knowledge_id=%s AND record_kind=%s AND version=%s AND fingerprint=%s AND binding=%s"
_FOLD=str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz")


def _encode(vector):
    return json.dumps(vector,separators=(",",":"),allow_nan=False)


def _binding(kind,item):
    return _digest(json.dumps([kind,item["version"],item["title"],item["content_hash"],
        item["classification"],item.get("promotion_binding"),item.get("source")],
        ensure_ascii=False,separators=(",",":"),sort_keys=True))


class PostgresKnowledgeSemantic:
    def __init__(self,database,embedder):
        fp=getattr(embedder,"fingerprint",None)
        if not isinstance(fp,str) or not 1<=len(fp)<=512 or not callable(getattr(embedder,"embed",None)):
            raise ValueError("trusted local embedder with stable fingerprint required")
        self._tx=PostgresKnowledgeStore(database)._transaction
        self._promotion=PostgresKnowledgePromotion(database)
        self._embedder=embedder
        self._configured=fp
        self.fingerprint="postgres-knowledge-v1:"+_digest(fp)

    def _embed(self,texts):
        if self._embedder.fingerprint!=self._configured:
            raise EmbeddingUnavailable("embedding configuration changed")
        batch=self._embedder.embed(texts)
        if (self._embedder.fingerprint!=self._configured or not isinstance(batch,list)
                or len(batch)!=len(texts)):
            raise EmbeddingUnavailable("invalid embedding batch or model changed")
        vectors=[_vector(v) for v in batch]
        if len({len(v) for v in vectors})!=1:
            raise EmbeddingUnavailable("embedding dimensions changed")
        return vectors

    def _resolve(self,conn,principal,project,key,ns,ident):
        row=conn.execute("SELECT "+_SELECT+" FROM uai_persistence.knowledge_revisions WHERE "+
            _SCOPE+" AND knowledge_id=%s ORDER BY version DESC LIMIT 1",(*key,ident)).fetchone()
        if row is not None:
            ensure_live(conn,key,ident)
            item=_record(row,ns)
            source=ensure_source(conn,principal,key,ident,ns["classification"])
            if source is not None:
                item["source"]=source
            kind="native"
        elif ns["kind"]=="shared" and not self._promotion._native_exists(conn,key,ident):
            item=self._promotion._approved_record(conn,key,ident,principal)
            kind="promotion"
        else:
            item=None
            kind=None
        if item is None:
            raise NotFound("knowledge unavailable")
        _dlp(conn,key,item["title"],item["content"])
        return kind,item

    def _authorized(self,conn,principal,project,namespace,ident,*,write=False):
        if write:
            authorize_namespace(conn,principal,project,namespace,write=True)
        key,ns=authorize_namespace(conn,principal,project,namespace)
        kind,item=self._resolve(conn,principal,project,key,ns,ident)
        return key,kind,item

    def index(self,principal,project,namespace,knowledge_id):
        _identifier(knowledge_id,"knowledge_id")
        with self._tx(read_only=True) as conn:
            key,kind,item=self._authorized(conn,principal,project,namespace,knowledge_id,write=True)
        binding=_binding(kind,item)
        chunks=_chunks(item["title"]+"\n"+item["content"])
        vectors=[]
        for offset in range(0,len(chunks),16):
            with self._tx(read_only=True) as conn:
                _,current_kind,current=self._authorized(conn,principal,project,namespace,knowledge_id,write=True)
                if _binding(current_kind,current)!=binding:
                    raise Conflict("knowledge changed during indexing")
            vectors.extend(self._embed(chunks[offset:offset+16]))
        if not vectors or len({len(v) for v in vectors})!=1 or self._embedder.fingerprint!=self._configured:
            raise EmbeddingUnavailable("embedding dimensions or configuration changed")
        params=(*key,knowledge_id,kind,item["version"],self.fingerprint,binding)
        with self._tx(read_only=False) as conn:
            _,current_kind,current=self._authorized(conn,principal,project,namespace,knowledge_id,write=True)
            if _binding(current_kind,current)!=binding or self._embedder.fingerprint!=self._configured:
                raise Conflict("knowledge or embedding configuration changed")
            prior=conn.execute("SELECT chunk_index,uai_persistence.vector_dims(embedding) FROM uai_persistence.knowledge_vectors WHERE "+
                _VECTOR_SCOPE+" ORDER BY chunk_index LIMIT 129",params).fetchall()
            if prior:
                # Immutable identical binding: no replacement or duplicate audit.
                if prior!=[(i,len(v)) for i,v in enumerate(vectors)]:
                    raise IntegrityError("stored embedding incomplete; operator inspection required")
            else:
                for i,vector in enumerate(vectors):
                    conn.execute("""INSERT INTO uai_persistence.knowledge_vectors
                        (tenant_id,project_id,namespace_id,knowledge_id,record_kind,version,fingerprint,binding,chunk_index,embedding)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,CAST(%s AS uai_persistence.vector))""",
                        (*params,i,_encode(vector)))
                conn.execute("""INSERT INTO uai_persistence.knowledge_audit
                    (tenant_id,project_id,namespace_id,event_id,actor_id,operation,resource_id,resource_version,created_at)
                    VALUES (%s,%s,%s,%s,%s,'knowledge.index',%s,%s,%s)""",
                    (*key,str(uuid4()),principal.user_id,knowledge_id,item["version"],datetime.now(timezone.utc).isoformat()))
        return dict(namespace_id=namespace,knowledge_id=knowledge_id,version=item["version"],
                    chunks=len(chunks),model=self.fingerprint)

    def search(self,principal,project,namespace,query,*,limit=10,mode="semantic"):
        _text(query,"query",4096)
        if "\x00" in query or mode not in ("semantic","hybrid"):
            raise ValueError("invalid query or search mode")
        _limit(limit)
        with self._tx(read_only=True) as conn:
            key,_=authorize_namespace(conn,principal,project,namespace)
            _dlp(conn,key,query)
        query_vector=self._embed([query])[0]
        encoded=_encode(query_vector)
        with self._tx(read_only=True) as conn:
            key,ns=authorize_namespace(conn,principal,project,namespace)
            _dlp(conn,key,query)
            if self._embedder.fingerprint!=self._configured:
                raise Conflict("embedding configuration changed")
            results=[]
            cursor=""
            visible_chunks=0
            while True:
                candidates=conn.execute("SELECT DISTINCT knowledge_id FROM uai_persistence.knowledge_vectors WHERE "+
                    _SCOPE+" AND fingerprint=%s AND knowledge_id>%s ORDER BY knowledge_id LIMIT %s",
                    (*key,self.fingerprint,cursor,64)).fetchall()
                for (ident,) in candidates:
                    # Authorization is complete BEFORE vector evaluation or counting.
                    try:
                        kind,item=self._resolve(conn,principal,project,key,ns,ident)
                    except _HIDDEN:
                        continue
                    params=(*key,ident,kind,item["version"],self.fingerprint,_binding(kind,item))
                    counts=conn.execute("SELECT chunk_index,uai_persistence.vector_dims(embedding) FROM uai_persistence.knowledge_vectors WHERE "+
                        _VECTOR_SCOPE+" ORDER BY chunk_index LIMIT 129",params).fetchall()
                    if not counts:
                        continue
                    expected=len(_chunks(item["title"]+"\n"+item["content"]))
                    if counts!=[(i,len(query_vector)) for i in range(expected)] or not expected:
                        raise IntegrityError("stored embedding incomplete or dimension mismatch")
                    visible_chunks+=len(counts)
                    if visible_chunks>MAX_VISIBLE_CHUNKS:
                        raise ValueError("visible knowledge exceeds semantic search capacity")
                    rows=conn.execute("""SELECT chunk_index,
                        1.0-uai_persistence.cosine_distance(embedding,CAST(%s AS uai_persistence.vector))
                        FROM uai_persistence.knowledge_vectors WHERE """+_VECTOR_SCOPE+
                        " ORDER BY chunk_index LIMIT 129",(encoded,*params)).fetchall()
                    if (len(rows)!=expected or any(i!=row[0] or type(row[1]) not in (int,float)
                            or not math.isfinite(row[1]) for i,row in enumerate(rows))):
                        raise IntegrityError("stored embedding score invalid")
                    score=max(max(-1.0,min(1.0,row[1])) for row in rows)
                    if mode=="hybrid":
                        match=any(query.translate(_FOLD) in item[field].translate(_FOLD) for field in ("title","content"))
                        score=.8*((score+1)/2)+.2*int(match)
                    result={k:v for k,v in item.items() if k not in ("content","source")}
                    result["score"]=score
                    results.append(result)
                    results.sort(key=lambda r:(-r["score"],r["knowledge_id"]))
                    del results[limit:]
                if len(candidates)<64:
                    break
                cursor=candidates[-1][0]
            result={"items":results,"model":self.fingerprint,"mode":mode,
                    "coverage":"explicitly indexed current authorized knowledge only"}
        return result
