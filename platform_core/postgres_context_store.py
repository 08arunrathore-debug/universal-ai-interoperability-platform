"""Opt-in native PostgreSQL context storage on the version-2 schema.

This store is not wired into API/MCP. The trusted caller supplies a verified
PostgresDatabase using the restricted context runtime role and authenticated
Principals. All authorization, data and audit SQL share one transaction.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier, _text, _verify_content
from .postgres_authorization import authorize_context, authorize_project, authorize_publication
from .content_policy import check_content, ContentRejected
from .postgres_persistence import PersistenceError, PostgresDatabase

_COLUMNS = ("tenant_id", "project_id", "context_id", "version", "author",
            "summary", "content_hash", "created_at")
_METADATA = ", ".join("r." + column for column in _COLUMNS)
# Same context label restriction as authorize_context. Apply before LIMIT and
# before releasing even metadata. Schema CHECKs bound classification/clearance.
_VISIBLE = """NOT EXISTS (
    SELECT 1 FROM uai_persistence.document_labels d
    WHERE d.tenant_id=r.tenant_id AND d.project_id=r.project_id
      AND d.kind='context' AND d.resource_id=r.context_id
      AND NOT EXISTS (
          SELECT 1 FROM uai_persistence.principal_attributes a
          WHERE a.tenant_id=r.tenant_id AND a.user_id=%s
            AND a.clearance>=d.classification
      )
)"""
_LATEST = """r.version=(SELECT MAX(r2.version)
    FROM uai_persistence.context_revisions r2
    WHERE r2.tenant_id=r.tenant_id AND r2.project_id=r.project_id
      AND r2.context_id=r.context_id)"""
_SEARCH = """(pg_catalog.strpos(pg_catalog.lower(r.summary),
        pg_catalog.lower(CAST(%s AS text) COLLATE "C"))>0 OR
    pg_catalog.strpos(pg_catalog.lower(r.content),
        pg_catalog.lower(CAST(%s AS text) COLLATE "C"))>0)"""


_SCAN_LIMIT = 1024


def _read_dlp_mode(conn,key):
    row=conn.execute("""SELECT personal_data FROM uai_persistence.project_dlp_policies
        WHERE tenant_id=%s AND project_id=%s""",key[:2]).fetchone()
    if row is not None and (type(row[0]) is not int or row[0] not in (0,1)):
        raise AccessDenied("content unavailable")
    return bool(row and row[0])


def _checked_read(summary,content,personal_data):
    """Hide rejected historical bodies and metadata without revealing matches."""
    try:
        check_content(summary,content,personal_data=personal_data)
    except (ContentRejected,ValueError,TypeError):
        raise NotFound("content unavailable") from None


def _version(value, *, allow_zero=False):
    if type(value) is not int or not (0 if allow_zero else 1) <= value < 2**63:
        raise ValueError("invalid context revision")
    return value


def _record(row, *, include_content=False):
    result = dict(zip(_COLUMNS + (("content",) if include_content else ()), row, strict=True))
    try:
        version = _version(result["version"])
    except ValueError:
        raise IntegrityError("invalid stored context revision") from None
    result["previous_version"] = version - 1 or None
    if include_content:
        _verify_content(result["content"], result["content_hash"], expected_type=str)
    return result


def _pg_text(value, name, limit):
    _text(value, name, limit)
    if "\x00" in value:
        raise ValueError("PostgreSQL text cannot contain NUL")
    return value


class PostgresContextStore:
    """Immutable context revisions, scoped retrieval and append-only write audit."""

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
            # A serialization failure or revision uniqueness race is a conflict.
            # No automatic replay, including ambiguous commit failures.
            if getattr(exc, "sqlstate", None) in ("40001", "40P01", "23505"):
                raise Conflict("context transaction conflicted; re-read before retrying") from None
            raise PersistenceError("PostgreSQL context transaction failed or outcome unknown") from None

    def publish(self, principal, project_id, summary, content, *, context_id=None, expected_version=0):
        _pg_text(summary, "summary", 4096)
        _pg_text(content, "content", 1024 * 1024)
        _version(expected_version, allow_zero=True)
        if expected_version == 2**63 - 1:
            raise ValueError("context revision exhausted")
        if context_id is not None:
            _identifier(context_id, "context_id")
        elif expected_version != 0:
            raise ValueError("new contexts require expected_version=0")
        with self._transaction(read_only=False) as conn:
            authorize_publication(conn, principal, project_id, summary, content,
                                  context_id=context_id)
            tenant = principal.tenant_id
            if context_id is None:
                context_id = str(uuid4())
                conn.execute("""INSERT INTO uai_persistence.contexts
                    (tenant_id,project_id,context_id) VALUES (%s,%s,%s)""",
                             (tenant, project_id, context_id))
                current = 0
            else:
                exists = conn.execute("""SELECT 1 FROM uai_persistence.contexts
                    WHERE tenant_id=%s AND project_id=%s AND context_id=%s""",
                                      (tenant, project_id, context_id)).fetchone()
                if not exists:
                    raise NotFound("context not found")
                current = conn.execute("""SELECT MAX(version) FROM uai_persistence.context_revisions
                    WHERE tenant_id=%s AND project_id=%s AND context_id=%s""",
                                       (tenant, project_id, context_id)).fetchone()[0]
                if type(current) is not int or not 1 <= current < 2**63:
                    raise IntegrityError("invalid stored context revision")
            if current != expected_version:
                raise Conflict("context revision changed")
            version = current + 1
            result = self._insert_revision(conn,principal,project_id,context_id,version,summary,content)
        return result  # commit must succeed before exposing the result

    @staticmethod
    def _insert_revision(conn, principal, project_id, context_id, version, summary, content):
        tenant = principal.tenant_id
        digest = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
        created = datetime.now(timezone.utc).isoformat()
        conn.execute("""INSERT INTO uai_persistence.context_revisions
            (tenant_id,project_id,context_id,version,author,summary,content,content_hash,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                     (tenant, project_id, context_id, version, principal.user_id,
                      summary, content, digest, created))
        conn.execute("""INSERT INTO uai_persistence.audit_events
            (event_id,tenant_id,project_id,actor_id,operation,resource_id,
             resource_version,outcome,created_at)
            VALUES (%s,%s,%s,%s,'context.publish',%s,%s,'success',%s)""",
                     (str(uuid4()), tenant, project_id, principal.user_id,
                      context_id, version, created))
        result = _record((tenant, project_id, context_id, version, principal.user_id,
                          summary, digest, created, content), include_content=True)
        return result

    def _publish_once(self, principal, project_id, context_id, summary, content, *, guard_context=None):
        """Internal deterministic creation, never exposed by the generic context API.

        Return the exact original revision on an explicit replay; do not
        auto-retry a conflict or ambiguous commit. A same-ID different
        author, marker or body is a conflict. All writes and audit are atomic.
        """
        _identifier(context_id, "context_id")
        _pg_text(summary, "summary", 4096)
        _pg_text(content, "content", 1024 * 1024)
        key = (principal.tenant_id,project_id,context_id)
        with self._transaction(read_only=False) as conn:
            authorize_publication(conn,principal,project_id,summary,content)
            if guard_context is not None:
                authorize_context(conn,principal,project_id,guard_context)
            exists = conn.execute("""SELECT 1 FROM uai_persistence.contexts
                WHERE tenant_id=%s AND project_id=%s AND context_id=%s""",key).fetchone()
            if exists:
                authorize_context(conn,principal,project_id,context_id)
                row = conn.execute("SELECT "+_METADATA+", r.content FROM uai_persistence.context_revisions r"
                    " WHERE r.tenant_id=%s AND r.project_id=%s AND r.context_id=%s AND r.version=%s",
                    (*key,1)).fetchone()
                if row is None:
                    raise IntegrityError("deterministic context revision unavailable")
                result = _record(row,include_content=True)
                _checked_read(result["summary"],result["content"],_read_dlp_mode(conn,key[:2]))
                if (result["author"] != principal.user_id or result["summary"] != summary
                        or result["content"] != content):
                    raise Conflict("deterministic context identity already used")
            else:
                conn.execute("""INSERT INTO uai_persistence.contexts
                    (tenant_id,project_id,context_id) VALUES (%s,%s,%s)""",key)
                result = self._insert_revision(conn,principal,project_id,context_id,1,summary,content)
        return result

    def get(self, principal, project_id, context_id, *, version=None):
        _identifier(context_id, "context_id")
        if version is not None:
            _version(version)
        with self._transaction(read_only=True) as conn:
            authorize_context(conn, principal, project_id, context_id)
            args = [principal.tenant_id, project_id, context_id]
            sql = ("SELECT " + _METADATA + ", r.content FROM uai_persistence.context_revisions r"
                   " WHERE r.tenant_id=%s AND r.project_id=%s AND r.context_id=%s")
            if version is not None:
                sql += " AND r.version=%s"
                args.append(version)
            row = conn.execute(sql + " ORDER BY r.version DESC LIMIT 1", args).fetchone()
            if row is None:
                raise NotFound("context not found")
            result = _record(row, include_content=True)
            _checked_read(result["summary"],result["content"],
                          _read_dlp_mode(conn,(principal.tenant_id,project_id)))
        return result

    def _discover(self, principal, project_id, *, limit, after=None, query=None, paged):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if after is not None:
            _identifier(after, "after")
        if query is not None:
            _pg_text(query, "query", 256)
        with self._transaction(read_only=True) as conn:
            authorize_project(conn, principal, project_id, operation="context.read")
            personal_data=_read_dlp_mode(conn,(principal.tenant_id,project_id))
            sql = ("SELECT " + _METADATA + ", r.content FROM uai_persistence.context_revisions r"
                   " WHERE r.tenant_id=%s AND r.project_id=%s AND " + _VISIBLE
                   + " AND " + _LATEST)
            args = [principal.tenant_id, project_id, principal.user_id]
            if query is not None:
                check_content(query,personal_data=personal_data)
                sql += " AND " + _SEARCH
                args.extend((query, query))
            items=[]
            scanned=0
            anchor=after
            wanted=limit+1 if paged else limit
            while len(items)<wanted:
                predicate=""
                params=list(args)
                if anchor is not None:
                    if paged:
                        predicate=" AND r.context_id>%s"
                        params.append(anchor)
                    else:
                        predicate=" AND (r.created_at<%s OR (r.created_at=%s AND r.context_id>%s))"
                        params.extend((anchor[0],anchor[0],anchor[1]))
                order=" ORDER BY r.context_id" if paged else " ORDER BY r.created_at DESC,r.context_id"
                rows=conn.execute(sql+predicate+order+" LIMIT %s",(*params,32)).fetchall()
                for row in rows:
                    scanned+=1
                    if scanned>_SCAN_LIMIT:
                        raise PersistenceError("context discovery scan exceeds bound")
                    try:
                        record=_record(row,include_content=True)
                        _checked_read(record["summary"],record["content"],personal_data)
                    except (NotFound,IntegrityError):
                        continue
                    del record["content"]
                    items.append(record)
                    if len(items)>=wanted:
                        break
                if len(rows)<32 or len(items)>=wanted:
                    break
                anchor=rows[-1][2] if paged else (rows[-1][7],rows[-1][2])
            result = ({"items":items[:limit],"next_cursor":items[limit-1]["context_id"]
                       if len(items)>limit else None} if paged else items)
        return result

    def list_latest(self, principal, project_id, *, limit=100):
        return self._discover(principal, project_id, limit=limit, paged=False)

    def list_latest_page(self, principal, project_id, *, limit=100, after=None):
        return self._discover(principal, project_id, limit=limit, after=after, paged=True)

    def search(self, principal, project_id, query, *, limit=100):
        _pg_text(query, "query", 256)
        return self._discover(principal, project_id, query=query, limit=limit, paged=False)

    def search_page(self, principal, project_id, query, *, limit=100, after=None):
        _pg_text(query, "query", 256)
        return self._discover(principal, project_id, query=query, limit=limit, after=after, paged=True)

