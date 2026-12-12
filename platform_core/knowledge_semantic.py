"""Explicit local embeddings for authorized knowledge. No provider or cloud fallback."""
import json
from .context_store import AccessDenied, Conflict, NotFound, _identifier, _text
from .content_policy import ContentRejected
from .knowledge_store import KnowledgeStore, _digest
from .semantic_memory import EmbeddingUnavailable, _chunks, _vector

MAX_CHUNKS = 10000
MAX_DIMENSIONS = 4096


class KnowledgeSemantic:
    def __init__(self, store, embedder):
        self.kb = KnowledgeStore(store)
        self.store = store
        fingerprint = getattr(embedder,"fingerprint",None)
        if not isinstance(fingerprint,str) or not 1 <= len(fingerprint) <= 512 or not callable(getattr(embedder,"embed",None)):
            raise ValueError("trusted embedder with stable fingerprint required")
        self.embedder = embedder
        self.fingerprint = "knowledge-v1:" + _digest(fingerprint)

    def _embed(self, texts):
        if self.fingerprint != "knowledge-v1:" + _digest(self.embedder.fingerprint):
            raise EmbeddingUnavailable("Embedding configuration changed")
        batch = self.embedder.embed(texts)
        if not isinstance(batch,list) or len(batch) != len(texts):
            raise EmbeddingUnavailable("Invalid embedding batch")
        vectors = [_vector(v) for v in batch]
        if self.fingerprint != "knowledge-v1:" + _digest(self.embedder.fingerprint):
            raise EmbeddingUnavailable("Embedding configuration changed")
        if len({len(v) for v in vectors}) != 1:
            raise EmbeddingUnavailable("Embedding dimensions changed")
        return vectors

    def _record(self, db, principal, project, key, ns, ident):
        row = db.execute("""SELECT * FROM knowledge_revisions WHERE tenant_id=? AND project_id=?
            AND namespace_id=? AND knowledge_id=? ORDER BY version DESC LIMIT 1""",(*key,ident)).fetchone()
        if row is not None:
            from .knowledge_lifecycle import live
            if not live(db,self.store,principal,project,key,ident,ns["classification"]):
                return None
            return self.kb._record(row,ns)
        if ns["kind"] == "shared":
            return self.kb._promoted_record(db,principal,project,key,ident)
        return None

    @staticmethod
    def _binding(item):
        return _digest(json.dumps([item["version"],item["title"],item["content_hash"],
                                   item.get("promotion_binding"),item["classification"]],
                                   ensure_ascii=False,separators=(",",":")))

    def _authorized_record(self, db, principal, project, namespace, ident, *, write=False):
        if write:
            self.kb._authorize(db,principal,project,namespace,write=True)
        key, ns = self.kb._authorize(db,principal,project,namespace)
        item = self._record(db,principal,project,key,ns,ident)
        if item is None:
            raise NotFound("knowledge unavailable")
        self.store._check_content(db,principal,project,item["title"],item["content"])
        return key,item

    def index(self, principal, project, namespace, knowledge_id):
        _identifier(knowledge_id,"knowledge_id")
        with self.store._connect() as db:
            db.execute("BEGIN")
            key,item = self._authorized_record(db,principal,project,namespace,knowledge_id,write=True)
        binding = self._binding(item)
        chunks = _chunks(item["title"]+"\n"+item["content"])
        vectors = []
        for offset in range(0,len(chunks),16):
            # Recheck before each batch, not just before committing.
            with self.store._connect() as db:
                db.execute("BEGIN")
                _,current = self._authorized_record(db,principal,project,namespace,knowledge_id,write=True)
                if self._binding(current) != binding:
                    raise Conflict("knowledge changed during indexing")
            vectors.extend(self._embed(chunks[offset:offset+16]))
        if not vectors or len({len(v) for v in vectors}) != 1:
            raise EmbeddingUnavailable("Embedding dimensions changed")
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            _,current = self._authorized_record(db,principal,project,namespace,knowledge_id,write=True)
            if self._binding(current) != binding:
                raise Conflict("knowledge changed during indexing")
            db.execute("""DELETE FROM knowledge_vectors WHERE tenant_id=? AND project_id=?
                AND namespace_id=? AND knowledge_id=? AND fingerprint=?""",(*key,knowledge_id,self.fingerprint))
            db.executemany("INSERT INTO knowledge_vectors VALUES (?,?,?,?,?,?,?,?,?)",
                [(*key,knowledge_id,item["version"],self.fingerprint,binding,i,json.dumps(v))
                 for i,v in enumerate(vectors)])
            self.kb._audit(db,key,principal.user_id,"knowledge.index",knowledge_id,item["version"])
        return {"namespace_id":namespace,"knowledge_id":knowledge_id,"version":item["version"],
                "chunks":len(chunks),"model":self.fingerprint}

    def search(self, principal, project, namespace, query, *, limit=10, mode="semantic"):
        _text(query,"query",4096)
        if type(limit) is not int or not 1 <= limit <= 50 or mode not in ("semantic","hybrid"):
            raise ValueError("invalid search mode or limit")
        with self.store._connect() as db:
            db.execute("BEGIN")
            self.kb._authorize(db,principal,project,namespace)
            self.store._check_content(db,principal,project,query)
        query_vector = self._embed([query])[0]
        with self.store._connect() as db:
            db.execute("BEGIN")
            key,ns = self.kb._authorize(db,principal,project,namespace)
            self.store._check_content(db,principal,project,query)
            candidates = db.execute("""SELECT DISTINCT knowledge_id FROM knowledge_vectors
                WHERE tenant_id=? AND project_id=? AND namespace_id=? AND fingerprint=? ORDER BY knowledge_id""",
                (*key,self.fingerprint))
            results = []
            visible_chunks = 0
            for candidate in candidates:
                ident = candidate[0]
                # Authorize source/reference before reading vectors, parsing,
                # counting toward search capacity, or computing any score.
                item = self._record(db,principal,project,key,ns,ident)
                if item is None:
                    continue
                try:
                    self.store._check_content(db,principal,project,item["title"],item["content"])
                except ContentRejected:
                    continue
                binding = self._binding(item)
                rows = db.execute("""SELECT chunk_index,vector FROM knowledge_vectors
                    WHERE tenant_id=? AND project_id=? AND namespace_id=? AND knowledge_id=?
                    AND fingerprint=? AND version=? AND binding=? ORDER BY chunk_index LIMIT 129""",
                    (*key,ident,self.fingerprint,item["version"],binding)).fetchall()
                if not rows:
                    continue
                chunks = _chunks(item["title"]+"\n"+item["content"])
                if len(rows) != len(chunks) or any(row["chunk_index"] != i for i,row in enumerate(rows)):
                    raise EmbeddingUnavailable("Stored embedding incomplete; reindex required")
                visible_chunks += len(rows)
                if visible_chunks > MAX_CHUNKS:
                    raise ValueError("knowledge exceeds local semantic search capacity")
                scores = []
                for row in rows:
                    try:
                        vector = _vector(json.loads(row["vector"]))
                    except (ValueError,TypeError,RecursionError):
                        raise EmbeddingUnavailable("Stored embedding invalid") from None
                    if len(vector) != len(query_vector):
                        raise EmbeddingUnavailable("Embedding dimensions changed; reindex required")
                    scores.append(max(-1.0,min(1.0,sum(a*b for a,b in zip(vector,query_vector)))))
                score = max(scores)
                if mode == "hybrid":
                    lexical = db.execute("SELECT instr(lower(?),lower(?))>0 OR instr(lower(?),lower(?))>0",
                        (item["title"],query,item["content"],query)).fetchone()[0]
                    score = .8*((score+1)/2)+.2*lexical
                result = {k:v for k,v in item.items() if k != "content"} | {"score":score}
                results.append(result)
                results.sort(key=lambda r:(-r["score"],r["knowledge_id"]))
                del results[limit:]
            return {"items":results,"model":self.fingerprint,"mode":mode,
                    "coverage":"explicitly indexed current authorized knowledge only"}
