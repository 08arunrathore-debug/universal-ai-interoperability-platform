"""Revision-bound provenance helpers. Call inside the authorized transaction."""
import hashlib
import json

from .content_policy import check_content, ContentRejected
from .context_store import AccessDenied, IntegrityError, NotFound, _identifier, _text, _verify_content
from .postgres_authorization import authorize_context


def lineage(conn,key,ident):
    context=conn.execute("""SELECT source_id,source_version,binding_hash
        FROM uai_persistence.knowledge_sources WHERE tenant_id=%s AND project_id=%s
          AND namespace_id=%s AND knowledge_id=%s""",(*key,ident)).fetchone()
    derived=conn.execute("""SELECT handoff_id,task_id,binding_hash
        FROM uai_persistence.knowledge_derived_sources WHERE tenant_id=%s AND project_id=%s
          AND namespace_id=%s AND knowledge_id=%s""",(*key,ident)).fetchone()
    if context is not None and derived is not None:
        raise IntegrityError("multiple source bindings")
    if context is not None:
        return ("context",*context)
    if derived is None:
        return None
    handoff,task,binding=derived
    if (handoff is None)==(task is None):
        raise IntegrityError("invalid derived source binding")
    return ("handoff",handoff,1,binding) if handoff is not None else ("task",task,1,binding)


def _classification(conn,key,kind,ident,classification):
    label=conn.execute("""SELECT classification FROM uai_persistence.document_labels
        WHERE tenant_id=%s AND project_id=%s AND kind=%s AND resource_id=%s""",
        (*key,kind,ident)).fetchone()
    policy=conn.execute("""SELECT classification FROM uai_persistence.project_access_policies
        WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
    for level in (label,policy):
        if level is not None and (type(level[0]) is not int or not 0<=level[0]<=classification):
            raise AccessDenied("source classification exceeds namespace")


def derived_payload(conn,principal,project,kind,ident,classification):
    # Import lazily to keep storage helpers independent of service construction.
    from datetime import timedelta
    from .postgres_document_store import _HANDOFF, _handoff_record, _dlp
    from .postgres_authorization import authorize_project
    from .postgres_task_intents import PostgresTaskIntentStore
    from .postgres_execution_attempts import _claim, _attempt, _outcome, _instant
    _identifier(ident,"source_id")
    key=(principal.tenant_id,project)
    if kind=="handoff":
        authorize_project(conn,principal,project,operation="handoff.read")
        row=conn.execute("SELECT "+", ".join(_HANDOFF)+", instructions,binding_hash FROM uai_persistence.handoffs "
            "WHERE tenant_id=%s AND project_id=%s AND handoff_id=%s",(*key,ident)).fetchone()
        if row is None:
            raise NotFound("handoff unavailable")
        item=_handoff_record(conn,principal,project,row)
        title,body=item["summary"],item["instructions"]
        pinned=item["binding_hash"]
    elif kind=="task":
        item,_=PostgresTaskIntentStore._load(conn,principal,project,ident)
        if item["status"]!="approved" or item["revision"]!=2:
            raise NotFound("completed task source unavailable")
        claim=_claim(conn,key,ident)
        deadline=_instant(claim["claimed_at"])+timedelta(seconds=item["max_runtime_seconds"])
        attempt=_attempt(conn,key,ident,claim,item,deadline)
        outcome=_outcome(conn,key,ident,claim,attempt,deadline)
        if outcome is None or outcome["status"]!="completed":
            raise NotFound("completed task source unavailable")
        title="Task result: "+item["target_agent"]
        body=outcome["result"]
        pinned=[item["binding"],outcome["outcome_binding"]]
    else:
        raise ValueError("unsupported derived source")
    _classification(conn,key,kind,ident,classification)
    for ref in item["context_refs"]:
        _classification(conn,key,"context",ref["context_id"],classification)
    _text(title,"source title",4096)
    _text(body,"source content",262144)
    if "\x00" in title or "\x00" in body:
        raise ValueError("invalid source text")
    _dlp(conn,key,title,body)
    digest="sha256:"+hashlib.sha256(body.encode("utf-8")).hexdigest()
    binding="sha256:"+hashlib.sha256(json.dumps([*key,kind,ident,1,pinned,title,digest],
        ensure_ascii=False,separators=(",",":")).encode()).hexdigest()
    return title,body,digest,binding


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
    try:
        row=lineage(conn,key,ident)
        if row is None:
            return None
        kind,source_id,version,binding=row
        if kind=="context":
            title,body,digest,actual=source_payload(conn,principal,key[1],source_id,version,classification)
        else:
            title,body,digest,actual=derived_payload(conn,principal,key[1],kind,source_id,classification)
        stored=conn.execute("""SELECT version,title,content,content_hash
            FROM uai_persistence.knowledge_revisions WHERE tenant_id=%s AND project_id=%s
              AND namespace_id=%s AND knowledge_id=%s ORDER BY version DESC LIMIT 1""",
            (*key,ident)).fetchone()
        if principal.tenant_id!=key[0] or binding!=actual or stored!=(1,title,body,digest):
            raise IntegrityError("source binding changed")
        return {"kind":kind,"id":source_id,"version":version,"binding":binding}
    except (AccessDenied,NotFound,IntegrityError,ContentRejected,ValueError,TypeError):
        raise NotFound("knowledge unavailable") from None
