"""Context-only provenance helpers. Call inside the authorized transaction."""
import hashlib
import json

from .content_policy import check_content, ContentRejected
from .context_store import AccessDenied, IntegrityError, NotFound, _identifier, _text, _verify_content
from .postgres_authorization import authorize_context


def lineage(conn,key,ident):
    return conn.execute("""SELECT source_id,source_version,binding_hash
        FROM uai_persistence.knowledge_sources WHERE tenant_id=%s AND project_id=%s
          AND namespace_id=%s AND knowledge_id=%s""",(*key,ident)).fetchone()


def source_payload(conn,principal,project,source_id,version,classification):
    _identifier(source_id,"source_id")
    if type(version) is not int or not 1<=version<2**63:
        raise ValueError("positive source revision required")
    authorize_context(conn,principal,project,source_id)
    key=(principal.tenant_id,project)
    label=conn.execute("""SELECT classification FROM uai_persistence.document_labels
        WHERE tenant_id=%s AND project_id=%s AND kind='context' AND resource_id=%s""",
        (*key,source_id)).fetchone()
    policy=conn.execute("""SELECT classification FROM uai_persistence.project_access_policies
        WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
    for level in (label,policy):
        if level is not None and (type(level[0]) is not int or not 0<=level[0]<=classification):
            raise AccessDenied("source classification exceeds namespace")
    row=conn.execute("""SELECT summary,content,content_hash FROM uai_persistence.context_revisions
        WHERE tenant_id=%s AND project_id=%s AND context_id=%s AND version=%s""",
        (*key,source_id,version)).fetchone()
    if row is None:
        raise NotFound("source unavailable")
    title,content,digest=row
    _verify_content(content,digest,expected_type=str)
    _text(title,"source title",4096)
    _text(content,"source content",262144)
    if "\x00" in title or "\x00" in content:
        raise ValueError("invalid source text")
    dlp=conn.execute("""SELECT personal_data FROM uai_persistence.project_dlp_policies
        WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
    if dlp is not None and (type(dlp[0]) is not int or dlp[0] not in (0,1)):
        raise AccessDenied("source unavailable")
    check_content(title,content,personal_data=bool(dlp and dlp[0]))
    binding="sha256:"+hashlib.sha256(json.dumps([*key,"context",source_id,version,title,digest],
        ensure_ascii=False,separators=(",",":")).encode()).hexdigest()
    return title,content,digest,binding


def ensure_source(conn,principal,key,ident,classification):
    """Validate current source access and the immutable imported copy, or hide it.

    The caller must authorize the knowledge namespace separately. For promotion
    review/read, principal may be a reviewer or reader of the underlying context,
    not an owner of the private namespace.
    """
    row=lineage(conn,key,ident)
    if row is None:
        return None
    try:
        source_id,version,binding=row
        title,body,digest,actual=source_payload(conn,principal,key[1],source_id,version,classification)
        stored=conn.execute("""SELECT version,title,content,content_hash
            FROM uai_persistence.knowledge_revisions WHERE tenant_id=%s AND project_id=%s
              AND namespace_id=%s AND knowledge_id=%s ORDER BY version DESC LIMIT 1""",
            (*key,ident)).fetchone()
        if principal.tenant_id!=key[0] or binding!=actual or stored!=(1,title,body,digest):
            raise IntegrityError("source binding changed")
        return {"kind":"context","id":source_id,"version":version,"binding":binding}
    except (AccessDenied,NotFound,IntegrityError,ContentRejected,ValueError,TypeError):
        raise NotFound("knowledge unavailable") from None
