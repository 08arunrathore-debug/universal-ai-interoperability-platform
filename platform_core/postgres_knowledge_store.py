"""Opt-in native PostgreSQL knowledge publication and retrieval.

Only native authored revisions in schema version 3 are supported. No imports,
promotion, retention, vector indexing, transport wiring or backend switch.
Use the verified knowledge runtime role, never a caller-supplied DB connection.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from uuid import uuid4

from .access_policy import _LEVELS
from .content_policy import check_content
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier, _text, _verify_content
from .postgres_knowledge_authorization import authorize_namespace
from .postgres_persistence import PersistenceError, PostgresDatabase

_COLUMNS = ("namespace_id", "knowledge_id", "version", "author", "title",
            "content", "content_hash", "created_at")
_SELECT = ", ".join(_COLUMNS) + ", request_hash"
_SCOPE = "tenant_id=%s AND project_id=%s AND namespace_id=%s"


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


def _dlp(conn, key, *values):
    row = conn.execute("""SELECT personal_data FROM uai_persistence.project_dlp_policies
        WHERE tenant_id=%s AND project_id=%s""", key[:2]).fetchone()
    if row is not None and (type(row[0]) is not int or row[0] not in (0,1)):
        raise AccessDenied("knowledge access unavailable")
    check_content(*values, personal_data=bool(row and row[0]))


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
            prior = conn.execute("SELECT " + _SELECT + " FROM uai_persistence.knowledge_revisions WHERE "
                + _SCOPE + " AND author=%s AND request_key=%s",
                (*key, principal.user_id, request_key)).fetchone()
            if prior is not None:
                if prior[-1] != request_hash:
                    raise Conflict("request key already used")
                result = _record(prior, ns)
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
        return result
