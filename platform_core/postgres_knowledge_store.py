"""Opt-in native PostgreSQL knowledge publication and retrieval.

Native authored and context-derived revisions; schema version 6 required. No
promotion, vector indexing, transport wiring or backend switch.
Use the verified knowledge runtime role, never a caller-supplied DB connection.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import time
from uuid import uuid4

from .access_policy import _LEVELS
from .content_policy import check_content
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier, _text, _verify_content
from .postgres_authorization import authorize_project
from .postgres_context_store import _read_dlp_mode, _checked_read, _SCAN_LIMIT
from .postgres_knowledge_authorization import authorize_namespace, _subject
from .postgres_persistence import PersistenceError, PostgresDatabase
from .postgres_knowledge_retention import ensure_live, check_request_key, LIVE_SQL
from .postgres_knowledge_sources import lineage, source_payload, derived_payload, ensure_source

_COLUMNS = ("namespace_id", "knowledge_id", "version", "author", "title",
            "content", "content_hash", "created_at")
_SELECT = ", ".join(_COLUMNS) + ", request_hash"
_SCOPE = "tenant_id=%s AND project_id=%s AND namespace_id=%s"
_META_COLUMNS = tuple(name for name in _COLUMNS if name != "content")
_METADATA = ", ".join("r." + name for name in _META_COLUMNS)
_LATEST = """r.version=(SELECT MAX(v.version)
    FROM uai_persistence.knowledge_revisions v
    WHERE v.tenant_id=r.tenant_id AND v.project_id=r.project_id
      AND v.namespace_id=r.namespace_id AND v.knowledge_id=r.knowledge_id)"""
# Version-3 title/body columns use the database default collation. Apply C
# explicitly before lower() so literal ASCII folding matches the SQLite contract.
_MATCH = """(pg_catalog.strpos(pg_catalog.lower(r.title COLLATE "C"),
        pg_catalog.lower(CAST(%s AS text) COLLATE "C"))>0 OR
    pg_catalog.strpos(pg_catalog.lower(r.content COLLATE "C"),
        pg_catalog.lower(CAST(%s AS text) COLLATE "C"))>0)"""


def _digest(value):
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _version(value, *, expected=False):
    if type(value) is not int or not (0 if expected else 1) <= value < 2**63 - (1 if expected else 0):
        raise ValueError("invalid knowledge version")


def _payload(title, content):
    _text(title, "title", 4096)
    _text(content, "content", 262144)
    if "\x00" in title or "\x00" in content:
        raise ValueError("PostgreSQL text cannot contain NUL")


def _record(row, namespace):
    result = dict(zip(_COLUMNS, row[:-1], strict=True))
    try:
        _version(result["version"])
    except ValueError:
        raise IntegrityError("invalid stored knowledge revision") from None
    _verify_content(result["content"], result["content_hash"], expected_type=str)
    result["classification"] = next(k for k,v in _LEVELS.items() if v == namespace["classification"])
    result["trust_level"] = "untrusted"
    return result


def _metadata(row, namespace):
    result = dict(zip(_META_COLUMNS, row, strict=True))
    try:
        _version(result["version"])
    except ValueError:
        raise IntegrityError("invalid stored knowledge revision") from None
    result["classification"] = next(k for k,v in _LEVELS.items() if v == namespace["classification"])
    result["trust_level"] = "untrusted"
    return result


def _limit(limit):
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("limit must be 1–50")


def _page(rows, ns, limit, cursor):
    items = [_metadata(row, ns) for row in rows[:limit]]
    return {"items": items,
            "next_cursor": items[-1][cursor] if len(rows)>limit else None}


def _dlp(conn, key, *values):
    row = conn.execute("""SELECT personal_data FROM uai_persistence.project_dlp_policies
        WHERE tenant_id=%s AND project_id=%s""", key[:2]).fetchone()
    if row is not None and (type(row[0]) is not int or row[0] not in (0,1)):
        raise AccessDenied("knowledge access unavailable")
    check_content(*values, personal_data=bool(row and row[0]))


def _visible_native(conn,principal,key,ns,query,limit,after):
    """Bounded batches; hidden source rows never become public cursors."""
    sql=("SELECT "+_METADATA+", r.content FROM uai_persistence.knowledge_revisions r"
         " WHERE r.tenant_id=%s AND r.project_id=%s AND r.namespace_id=%s AND "
         +_LATEST+" AND "+LIVE_SQL)
    params=[*key,time.time()]
    if query is not None:
        _dlp(conn,key,query)
        sql+=" AND "+_MATCH
        params.extend((query,query))
    items=[]
    cursor=after or ""
    personal_data=_read_dlp_mode(conn,key)
    scanned=0
    while True:
        rows=conn.execute(sql+" AND r.knowledge_id>%s ORDER BY r.knowledge_id LIMIT %s",
                          (*params,cursor,64)).fetchall()
        for row in rows:
            scanned+=1
            if scanned>_SCAN_LIMIT:
                raise PersistenceError("knowledge discovery scan exceeds bound")
            item=_metadata(row[:-1],ns)
            try:
                _verify_content(row[-1],item["content_hash"],expected_type=str)
                _checked_read(item["title"],row[-1],personal_data)
                ensure_source(conn,principal,key,item["knowledge_id"],ns["classification"])
            except (NotFound,IntegrityError):
                continue
            items.append(item)
            if len(items)>limit:
                return items
        if len(rows)<64:
            return items
        cursor=rows[-1][1]


def _visible_history(conn,key,ns,knowledge_id,limit,after):
    """Scan immutable revisions independently; never return hidden cursors."""
    personal_data=_read_dlp_mode(conn,key)
    cursor=after
    items=[]
    scanned=0
    while True:
        rows=conn.execute("SELECT "+_METADATA+", r.content FROM uai_persistence.knowledge_revisions r"
            " WHERE r.tenant_id=%s AND r.project_id=%s AND r.namespace_id=%s"
            " AND r.knowledge_id=%s AND r.version>%s ORDER BY r.version LIMIT %s",
            (*key,knowledge_id,cursor,32)).fetchall()
        for row in rows:
            scanned+=1
            if scanned>_SCAN_LIMIT:
                raise PersistenceError("knowledge history scan exceeds bound")
            item=_metadata(row[:-1],ns)
            try:
                _verify_content(row[-1],item["content_hash"],expected_type=str)
                _checked_read(item["title"],row[-1],personal_data)
            except (NotFound,IntegrityError):
                continue
            items.append(item)
            if len(items)>limit:
                return {"items":items[:limit],"next_cursor":items[limit-1]["version"]}
        if len(rows)<32:
            return {"items":items,"next_cursor":None}
        cursor=rows[-1][2]


class PostgresKnowledgeStore:
    """Same-transaction namespace checks, immutable revisions and scoped audit."""

    def __init__(self, database):
        if not isinstance(database, PostgresDatabase):
            raise TypeError("PostgresDatabase required")
        self.database = database

    @contextmanager
    def _transaction(self, *, read_only):
        try:
            with self.database.transaction(read_only=read_only) as conn:
                yield conn
        except (AccessDenied, Conflict, IntegrityError, NotFound, PersistenceError, ValueError):
            raise
        except Exception as exc:
            if getattr(exc, "sqlstate", None) in ("40001", "40P01", "23505"):
                raise Conflict("knowledge transaction conflicted; inspect state before retrying") from None
            raise PersistenceError("PostgreSQL knowledge transaction failed or outcome unknown") from None

    def publish(self, principal, project, namespace, title, content, request_key, *,
                knowledge_id=None, expected_version=0):
        _payload(title, content)
        _identifier(request_key, "request_key")
        _version(expected_version, expected=True)
        if knowledge_id is not None:
            _identifier(knowledge_id, "knowledge_id")
        elif expected_version != 0:
            raise ValueError("new knowledge requires version zero")
        request_hash = _digest(json.dumps([knowledge_id,expected_version,title,content],
                                          ensure_ascii=False,separators=(",",":")))
        with self._transaction(read_only=False) as conn:
            key, ns = authorize_namespace(conn, principal, project, namespace, write=True)
            _dlp(conn, key, title, content, request_key)
            check_request_key(conn,key,principal.user_id,request_key,"publish")
            if knowledge_id is not None:
                ensure_live(conn,key,knowledge_id)
                if lineage(conn,key,knowledge_id) is not None:
                    raise Conflict("source-bound knowledge is immutable")
            prior = conn.execute("SELECT " + _SELECT + " FROM uai_persistence.knowledge_revisions WHERE "
                + _SCOPE + " AND author=%s AND request_key=%s",
                (*key, principal.user_id, request_key)).fetchone()
            if prior is not None:
                if prior[-1] != request_hash:
                    raise Conflict("request key already used")
                result = _record(prior, ns)
                ensure_live(conn,key,result["knowledge_id"])
                if lineage(conn,key,result["knowledge_id"]) is not None:
                    raise Conflict("source-bound knowledge is immutable")
                # Check the stored payload as well as the incoming request.
                if (result["title"] != title or result["content"] != content
                        or result["version"] != expected_version + 1
                        or (knowledge_id is not None and result["knowledge_id"] != knowledge_id)):
                    raise IntegrityError("stored request binding mismatch")
            else:
                if knowledge_id is None:
                    knowledge_id = str(uuid4())
                    conn.execute("""INSERT INTO uai_persistence.knowledge_items
                        (tenant_id,project_id,namespace_id,knowledge_id) VALUES (%s,%s,%s,%s)""",
                                 (*key,knowledge_id))
                    current = 0
                else:
                    found = conn.execute("SELECT 1 FROM uai_persistence.knowledge_items WHERE "
                        + _SCOPE + " AND knowledge_id=%s", (*key,knowledge_id)).fetchone()
                    if found is None:
                        raise NotFound("knowledge unavailable")
                    current = conn.execute("SELECT MAX(version) FROM uai_persistence.knowledge_revisions WHERE "
                        + _SCOPE + " AND knowledge_id=%s", (*key,knowledge_id)).fetchone()[0]
                    try:
                        _version(current)
                    except ValueError:
                        raise IntegrityError("invalid stored knowledge revision") from None
                if current != expected_version:
                    raise Conflict("knowledge version changed")
                version = current + 1
                created = datetime.now(timezone.utc).isoformat()
                digest = _digest(content)
                conn.execute("""INSERT INTO uai_persistence.knowledge_revisions
                    (tenant_id,project_id,namespace_id,knowledge_id,version,author,title,
                     content,content_hash,created_at,request_key,request_hash)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (*key,knowledge_id,version,principal.user_id,title,content,digest,created,request_key,request_hash))
                conn.execute("""INSERT INTO uai_persistence.knowledge_audit
                    (tenant_id,project_id,namespace_id,event_id,actor_id,operation,
                     resource_id,resource_version,created_at)
                    VALUES (%s,%s,%s,%s,%s,'knowledge.publish',%s,%s,%s)""",
                    (*key,str(uuid4()),principal.user_id,knowledge_id,version,created))
                result = _record((namespace,knowledge_id,version,principal.user_id,title,content,
                                  digest,created,request_hash), ns)
        return result

    def get(self, principal, project, namespace, knowledge_id, *, version=None):
        _identifier(knowledge_id, "knowledge_id")
        if version is not None:
            _version(version)
        with self._transaction(read_only=True) as conn:
            key, ns = authorize_namespace(conn,principal,project,namespace)
            ensure_live(conn,key,knowledge_id)
            sql = ("SELECT " + _SELECT + " FROM uai_persistence.knowledge_revisions WHERE "
                   + _SCOPE + " AND knowledge_id=%s")
            args = (*key,knowledge_id)
            if version is not None:
                sql += " AND version=%s"
                args += (version,)
            row = conn.execute(sql + " ORDER BY version DESC LIMIT 1",args).fetchone()
            if row is None:
                raise NotFound("knowledge unavailable")
            result = _record(row,ns)
            _checked_read(result["title"],result["content"],_read_dlp_mode(conn,key))
            provenance=ensure_source(conn,principal,key,knowledge_id,ns["classification"])
            if provenance is not None:
                result["source"]=provenance
        return result

    def namespaces(self, principal, project):
        """Return only currently readable shared and caller-owned private metadata."""
        with self._transaction(read_only=True) as conn:
            authorize_project(conn, principal, project, operation="knowledge.read")
            _subject(conn, principal.tenant_id, project, principal.user_id)
            rows = conn.execute("""SELECT namespace_id FROM uai_persistence.knowledge_namespaces
                WHERE tenant_id=%s AND project_id=%s AND enabled=1
                  AND (owner_principal=%s OR kind='shared') ORDER BY namespace_id""",
                (principal.tenant_id,project,principal.user_id)).fetchall()
            # Schema permits at most one shared and one private binding for an owner.
            if len(rows)>2:
                raise IntegrityError("unexpected namespace bindings")
            items = []
            for row in rows:
                try:
                    _, ns = authorize_namespace(conn,principal,project,row[0])
                except AccessDenied:
                    continue
                items.append({"namespace_id": ns["namespace_id"], "kind": ns["kind"],
                              "classification": next(k for k,v in _LEVELS.items()
                                                     if v == ns["classification"])})
        return {"items": items}

    def _discover(self, principal, project, namespace, *, query, limit, after):
        _limit(limit)
        if after is not None:
            _identifier(after, "cursor")
        with self._transaction(read_only=True) as conn:
            key, ns = authorize_namespace(conn,principal,project,namespace)
            items=_visible_native(conn,principal,key,ns,query,limit,after)
            result={"items":items[:limit],
                    "next_cursor":items[limit-1]["knowledge_id"] if len(items)>limit else None}
        return result

    def browse(self, principal, project, namespace, *, limit=20, after=None):
        """Latest authorized metadata, ordered by stable knowledge ID."""
        return self._discover(principal,project,namespace,query=None,limit=limit,after=after)

    def search(self, principal, project, namespace, query, *, limit=20, after=None):
        """Literal latest-revision search, no snippets, totals or global scope."""
        _text(query,"query",1024)
        if "\x00" in query:
            raise ValueError("PostgreSQL text cannot contain NUL")
        return self._discover(principal,project,namespace,query=query,limit=limit,after=after)

    def history(self, principal, project, namespace, knowledge_id, *, limit=20, after=0):
        """Metadata-only immutable revision history; ascending numeric keyset."""
        _identifier(knowledge_id,"knowledge_id")
        if type(after) is not int or not 0 <= after < 2**63:
            raise ValueError("invalid revision cursor")
        _limit(limit)
        with self._transaction(read_only=True) as conn:
            key, ns = authorize_namespace(conn,principal,project,namespace)
            ensure_live(conn,key,knowledge_id)
            ensure_source(conn,principal,key,knowledge_id,ns["classification"])
            exists = conn.execute("SELECT 1 FROM uai_persistence.knowledge_items WHERE "
                + _SCOPE + " AND knowledge_id=%s",(*key,knowledge_id)).fetchone()
            if exists is None:
                raise NotFound("knowledge unavailable")
            result=_visible_history(conn,key,ns,knowledge_id,limit,after)
        return result


    def ingest_context(self,principal,project,namespace,source_id,source_version,request_key,*,consent):
        return self._ingest(principal,project,namespace,"context",source_id,source_version,request_key,consent=consent)

    def ingest_handoff(self,principal,project,namespace,handoff_id,request_key,*,consent):
        return self._ingest(principal,project,namespace,"handoff",handoff_id,1,request_key,consent=consent)

    def ingest_task_result(self,principal,project,namespace,task_id,request_key,*,consent):
        return self._ingest(principal,project,namespace,"task",task_id,1,request_key,consent=consent)

    def _ingest(self,principal,project,namespace,kind,source_id,source_version,request_key,*,consent):
        """Requires the separately verified IngestionRuntimeRole for writes."""
        if consent is not True:
            raise ValueError("explicit ingestion consent required")
        _identifier(source_id,"source_id")
        _identifier(request_key,"request_key")
        _version(source_version)
        with self._transaction(read_only=False) as conn:
            key,ns=authorize_namespace(conn,principal,project,namespace,write=True)
            authorize_namespace(conn,principal,project,namespace)
            authorize_project(conn,principal,project,operation="knowledge.ingest")
            if ns["kind"]!="private":
                raise AccessDenied("ingestion requires private namespace")
            if kind=="context":
                title,content,digest,binding=source_payload(conn,principal,project,source_id,
                                                            source_version,ns["classification"])
            else:
                title,content,digest,binding=derived_payload(conn,principal,project,kind,source_id,ns["classification"])
            _dlp(conn,key,request_key)
            check_request_key(conn,key,principal.user_id,request_key,"publish")
            request_hash=_digest(json.dumps(["ingest",binding],separators=(",",":")))
            prior=conn.execute("SELECT "+_SELECT+" FROM uai_persistence.knowledge_revisions WHERE "
                +_SCOPE+" AND author=%s AND request_key=%s",(*key,principal.user_id,request_key)).fetchone()
            if kind=="context":
                existing=conn.execute("SELECT knowledge_id FROM uai_persistence.knowledge_sources WHERE "
                    +_SCOPE+" AND source_id=%s AND source_version=%s",(*key,source_id,source_version)).fetchone()
            else:
                column="handoff_id" if kind=="handoff" else "task_id"
                existing=conn.execute("SELECT knowledge_id FROM uai_persistence.knowledge_derived_sources WHERE "+
                    _SCOPE+" AND "+column+"=%s",(*key,source_id)).fetchone()
            if prior is not None:
                if prior[-1]!=request_hash or existing is None or prior[1]!=existing[0]:
                    raise Conflict("request key already used")
                ident=existing[0]
                ensure_live(conn,key,ident)
                result=_record(prior,ns)
            elif existing is not None:
                raise Conflict("source already imported; reuse original request key")
            else:
                ident=str(uuid4())
                created=datetime.now(timezone.utc).isoformat()
                conn.execute("""INSERT INTO uai_persistence.knowledge_items
                    (tenant_id,project_id,namespace_id,knowledge_id) VALUES (%s,%s,%s,%s)""",(*key,ident))
                conn.execute("""INSERT INTO uai_persistence.knowledge_revisions
                    (tenant_id,project_id,namespace_id,knowledge_id,version,author,title,
                     content,content_hash,created_at,request_key,request_hash)
                    VALUES (%s,%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s)""",
                    (*key,ident,principal.user_id,title,content,digest,created,request_key,request_hash))
                if kind=="context":
                    conn.execute("""INSERT INTO uai_persistence.knowledge_sources
                        (tenant_id,project_id,namespace_id,knowledge_id,source_id,source_version,binding_hash)
                        VALUES (%s,%s,%s,%s,%s,%s,%s)""",(*key,ident,source_id,source_version,binding))
                else:
                    conn.execute("""INSERT INTO uai_persistence.knowledge_derived_sources
                        (tenant_id,project_id,namespace_id,knowledge_id,handoff_id,task_id,binding_hash)
                        VALUES (%s,%s,%s,%s,%s,%s,%s)""",(*key,ident,
                        source_id if kind=="handoff" else None,source_id if kind=="task" else None,binding))
                conn.execute("""INSERT INTO uai_persistence.knowledge_audit
                    (tenant_id,project_id,namespace_id,event_id,actor_id,operation,resource_id,resource_version,created_at)
                    VALUES (%s,%s,%s,%s,%s,'knowledge.ingest',%s,1,%s)""",
                    (*key,str(uuid4()),principal.user_id,ident,created))
                result=_record((namespace,ident,1,principal.user_id,title,content,digest,created,request_hash),ns)
            result["source"]=ensure_source(conn,principal,key,ident,ns["classification"])
        return result
