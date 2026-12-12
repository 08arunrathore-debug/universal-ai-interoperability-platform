"""Native immutable PostgreSQL artifacts and pinned-context handoffs.

Trusted callers supply authenticated Principals and a verified DocumentRuntimeRole.
Every operation uses one serializable transaction. No backend or transport switch.
"""
from datetime import datetime, timezone
import hashlib
import json
from uuid import uuid4

from .context_store import AccessDenied, IntegrityError, NotFound, _identifier, _verify_content
from .content_policy import check_content, ContentRejected
from .postgres_authorization import authorize_project, authorize_context
from .postgres_context_store import PostgresContextStore, _pg_text, _version

_SCOPE="tenant_id=%s AND project_id=%s"
_ARTIFACT=("tenant_id","project_id","artifact_id","author","title","content_hash","created_at")
_HANDOFF=("tenant_id","project_id","handoff_id","author","summary","created_at")
_MAX_BYTES=1048576


def _now():
    return datetime.now(timezone.utc).isoformat()


def _digest(body):
    return "sha256:"+hashlib.sha256(body).hexdigest()


def _dlp(conn,key,*values):
    row=conn.execute("SELECT personal_data FROM uai_persistence.project_dlp_policies WHERE "+_SCOPE,key).fetchone()
    if row is not None and (type(row[0]) is not int or row[0] not in (0,1)):
        raise AccessDenied("document unavailable")
    check_content(*values,personal_data=bool(row and row[0]))


def _label(conn,principal,project,kind,ident):
    row=conn.execute("SELECT classification FROM uai_persistence.document_labels WHERE "+_SCOPE+
        " AND kind=%s AND resource_id=%s",(principal.tenant_id,project,kind,ident)).fetchone()
    if row is not None:
        subject=conn.execute("""SELECT clearance FROM uai_persistence.principal_attributes
            WHERE tenant_id=%s AND user_id=%s""",(principal.tenant_id,principal.user_id)).fetchone()
        if (type(row[0]) is not int or not 0<=row[0]<=3 or subject is None
                or type(subject[0]) is not int or not row[0]<=subject[0]<=3):
            raise AccessDenied("document unavailable")


def _audit(conn,key,principal,operation,ident,created):
    conn.execute("""INSERT INTO uai_persistence.audit_events
        (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,1,'success',%s)""",
        (str(uuid4()),*key,principal.user_id,operation,ident,created))


def _context_refs(conn,principal,project,refs):
    """Recheck current context authority and exact pinned body integrity."""
    key=(principal.tenant_id,project)
    bindings=[]
    for context,version in refs:
        authorize_context(conn,principal,project,context)
        row=conn.execute("""SELECT summary,content,content_hash FROM uai_persistence.context_revisions
            WHERE tenant_id=%s AND project_id=%s AND context_id=%s AND version=%s""",
            (*key,context,version)).fetchone()
        if row is None:
            raise NotFound("context revision unavailable")
        _verify_content(row[1],row[2],expected_type=str)
        _dlp(conn,key,row[0],row[1])
        bindings.append([context,version,row[0],row[2]])
    return bindings


def _binding(key,ident,author,summary,instructions,created,bindings):
    return _digest(json.dumps([*key,ident,author,summary,instructions,created,bindings],
        ensure_ascii=False,separators=(",",":")).encode("utf-8"))


def _refs(value):
    if not isinstance(value,list) or len(value)>100:
        raise ValueError("context_refs must be a list of at most 100 references")
    refs=[]
    for ref in value:
        if not isinstance(ref,dict) or set(ref)!={"context_id","version"}:
            raise ValueError("invalid context reference")
        _identifier(ref["context_id"],"context_id")
        _version(ref["version"])
        refs.append((ref["context_id"],ref["version"]))
    if len(refs)!=len(set(refs)):
        raise ValueError("duplicate context reference")
    return refs


def _read_refs(conn,key,ident):
    rows=conn.execute("""SELECT position,context_id,version FROM uai_persistence.handoff_context_refs
        WHERE tenant_id=%s AND project_id=%s AND handoff_id=%s ORDER BY position LIMIT 101""",
        (*key,ident)).fetchall()
    if len(rows)>100 or any(row[0]!=i for i,row in enumerate(rows)):
        raise IntegrityError("invalid handoff reference ordering")
    try:
        return _refs([dict(context_id=row[1],version=row[2]) for row in rows])
    except ValueError:
        raise IntegrityError("invalid handoff references") from None


def _handoff_record(conn,principal,project,row):
    result=dict(zip(_HANDOFF+("instructions","binding_hash"),row,strict=True))
    key=(principal.tenant_id,project)
    ident=result["handoff_id"]
    _label(conn,principal,project,"handoff",ident)
    refs=_read_refs(conn,key,ident)
    bindings=_context_refs(conn,principal,project,refs)
    _dlp(conn,key,result["summary"],result["instructions"])
    if _binding(key,ident,result["author"],result["summary"],result["instructions"],
                result["created_at"],bindings)!=result["binding_hash"]:
        raise IntegrityError("handoff binding mismatch")
    result["context_refs"]=[dict(context_id=cid,version=version) for cid,version in refs]
    return result


class _DocumentStore:
    def __init__(self,database):
        self._transaction=PostgresContextStore(database)._transaction

    def _list(self,principal,project,*,kind,limit,cursor):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("limit must be between 1 and 100")
        if cursor is not None:
            _identifier(cursor,"cursor")
        # All identifiers are fixed by the two concrete callers, not user input.
        table,ident,columns=(
            ("artifacts","artifact_id",_ARTIFACT) if kind=="artifact"
            else ("handoffs","handoff_id",_HANDOFF))
        selected=", ".join(columns)
        if kind=="handoff":
            selected+=", instructions, binding_hash"
        elif kind=="artifact":
            selected+=", content"
        sql="SELECT "+selected+" FROM uai_persistence."+table+" WHERE "+_SCOPE
        with self._transaction(read_only=True) as conn:
            authorize_project(conn,principal,project,operation=kind+".read")
            key=(principal.tenant_id,project)
            anchor=None
            if cursor is not None:
                row=conn.execute(sql+" AND "+ident+"=%s",(*key,cursor)).fetchone()
                if row is None:
                    raise ValueError("invalid cursor")
                try:
                    self._visible(conn,principal,project,row)
                except (AccessDenied,NotFound,IntegrityError,ContentRejected):
                    raise ValueError("invalid cursor") from None
                anchor=(row[6] if kind=="artifact" else row[5],cursor)
            items=[]
            while True:
                predicate=""
                args=list(key)
                if anchor is not None:
                    predicate=" AND (created_at<%s OR (created_at=%s AND "+ident+"<%s))"
                    args.extend((anchor[0],anchor[0],anchor[1]))
                rows=conn.execute(sql+predicate+" ORDER BY created_at DESC, "+ident+" DESC LIMIT %s",
                    (*args,32)).fetchall()
                for row in rows:
                    try:
                        self._visible(conn,principal,project,row)
                    except (AccessDenied,NotFound,IntegrityError,ContentRejected):
                        continue
                    items.append(dict(zip(columns,row[:len(columns)],strict=True)))
                    if len(items)>limit:
                        break
                if len(items)>limit or len(rows)<32:
                    break
                anchor=(rows[-1][6] if kind=="artifact" else rows[-1][5],rows[-1][2])
            result={"items":items[:limit],"next_cursor":items[limit-1][ident] if len(items)>limit else None}
        return result


class PostgresArtifactStore(_DocumentStore):
    """Bounded immutable bytea artifacts, current access checks and integrity."""

    @staticmethod
    def _visible(conn,principal,project,row):
        result=dict(zip(_ARTIFACT+("content",),row,strict=True))
        _label(conn,principal,project,"artifact",result["artifact_id"])
        _verify_content(result["content"],result["content_hash"],expected_type=bytes)
        _dlp(conn,(principal.tenant_id,project),result["title"],result["content"])
        return result

    def publish(self,principal,project_id,title,content):
        _pg_text(title,"title",4096)
        if not isinstance(content,bytes) or not 1<=len(content)<=_MAX_BYTES:
            raise ValueError("content must be nonempty bytes of at most 1048576 bytes")
        with self._transaction(read_only=False) as conn:
            authorize_project(conn,principal,project_id,operation="artifact.write")
            key=(principal.tenant_id,project_id)
            _dlp(conn,key,title,content)
            ident,created,digest=str(uuid4()),_now(),_digest(content)
            conn.execute("""INSERT INTO uai_persistence.artifacts
                (tenant_id,project_id,artifact_id,author,title,content,content_hash,created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,ident,principal.user_id,title,content,digest,created))
            _audit(conn,key,principal,"artifact.publish",ident,created)
            result=dict(zip(_ARTIFACT+("content",),(*key,ident,principal.user_id,title,digest,created,content),strict=True))
        return result

    def get(self,principal,project_id,artifact_id):
        _identifier(artifact_id,"artifact_id")
        with self._transaction(read_only=True) as conn:
            authorize_project(conn,principal,project_id,operation="artifact.read")
            row=conn.execute("SELECT "+", ".join(_ARTIFACT)+", content FROM uai_persistence.artifacts WHERE "+
                _SCOPE+" AND artifact_id=%s",(principal.tenant_id,project_id,artifact_id)).fetchone()
            if row is None:
                raise NotFound("artifact unavailable")
            result=self._visible(conn,principal,project_id,row)
        return result

    def list(self,principal,project_id,*,limit=50,cursor=None):
        return self._list(principal,project_id,kind="artifact",limit=limit,cursor=cursor)


class PostgresHandoffStore(_DocumentStore):
    """Immutable handoffs bind the exact ordered context revisions and their content."""

    _visible=staticmethod(_handoff_record)

    def create(self,principal,project_id,summary,instructions,context_refs):
        _pg_text(summary,"summary",4096)
        _pg_text(instructions,"instructions",65536)
        refs=_refs(context_refs)
        with self._transaction(read_only=False) as conn:
            authorize_project(conn,principal,project_id,operation="handoff.write")
            key=(principal.tenant_id,project_id)
            _dlp(conn,key,summary,instructions)
            bindings=_context_refs(conn,principal,project_id,refs)
            ident,created=str(uuid4()),_now()
            binding=_binding(key,ident,principal.user_id,summary,instructions,created,bindings)
            conn.execute("""INSERT INTO uai_persistence.handoffs
                (tenant_id,project_id,handoff_id,author,summary,instructions,created_at,binding_hash)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,ident,principal.user_id,summary,instructions,created,binding))
            for i,(context,version) in enumerate(refs):
                conn.execute("""INSERT INTO uai_persistence.handoff_context_refs
                    (tenant_id,project_id,handoff_id,position,context_id,version)
                    VALUES (%s,%s,%s,%s,%s,%s)""",(*key,ident,i,context,version))
            _audit(conn,key,principal,"handoff.create",ident,created)
            result=dict(zip(_HANDOFF+("instructions","binding_hash"),
                (*key,ident,principal.user_id,summary,created,instructions,binding),strict=True))
            result["context_refs"]=[dict(context_id=cid,version=version) for cid,version in refs]
        return result

    def get(self,principal,project_id,handoff_id):
        _identifier(handoff_id,"handoff_id")
        with self._transaction(read_only=True) as conn:
            authorize_project(conn,principal,project_id,operation="handoff.read")
            row=conn.execute("SELECT "+", ".join(_HANDOFF)+", instructions, binding_hash FROM uai_persistence.handoffs WHERE "+
                _SCOPE+" AND handoff_id=%s",(principal.tenant_id,project_id,handoff_id)).fetchone()
            if row is None:
                raise NotFound("handoff unavailable")
            result=self._visible(conn,principal,project_id,row)
        return result

    def list(self,principal,project_id,*,limit=50,cursor=None):
        return self._list(principal,project_id,kind="handoff",limit=limit,cursor=cursor)
