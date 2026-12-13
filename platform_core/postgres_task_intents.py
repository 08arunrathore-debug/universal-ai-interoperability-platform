"""Native durable task intents. No executable queue, dispatch, or worker claims.

Approval records consent to a pinned input only; it is not execution authority.
A later execution service must validate native agent/model and budget state.
"""
import json
from uuid import uuid4

from .agent_registry import _capabilities
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier
from .content_policy import ContentRejected
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore, _pg_text
from .postgres_document_store import _context_refs, _refs, _dlp, _label, _digest, _now
from .postgres_knowledge_authorization import _subject

_SCOPE="tenant_id=%s AND project_id=%s"
_FIELDS=("task_id","requester","request_key","binding","target_agent","objective",
         "capabilities","max_tokens","max_runtime_seconds","created_at")
_COLUMNS=", ".join(_FIELDS)
_HIDDEN=(AccessDenied,NotFound,IntegrityError,ContentRejected,Conflict)


def _revision(value):
    if type(value) is not int or not 1<=value<=3:
        raise ValueError("invalid expected revision")


def _budget(tokens,seconds):
    if type(tokens) is not int or not 1<=tokens<=4096 or type(seconds) is not int or not 1<=seconds<=90:
        raise ValueError("invalid task budget")


def _binding(key,actor,request_key,agent,objective,caps,tokens,seconds,bindings):
    return _digest(json.dumps([*key,actor,request_key,agent,objective,caps,tokens,seconds,bindings],
        ensure_ascii=False,separators=(",",":")).encode("utf-8"))


def _event(conn,key,ident,actor,revision,status):
    event_id,created=str(uuid4()),_now()
    conn.execute("""INSERT INTO uai_persistence.task_intent_events
        (tenant_id,project_id,task_id,revision,event_id,status,actor_id,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,ident,revision,event_id,status,actor,created))
    conn.execute("""INSERT INTO uai_persistence.audit_events
        (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,'success',%s)""",
        (str(uuid4()),*key,actor,"task.intent."+status,ident,revision,created))


def _events(conn,key,ident,requester):
    events=conn.execute("""SELECT revision,event_id,status,actor_id,created_at
        FROM uai_persistence.task_intent_events WHERE """+_SCOPE+
        " AND task_id=%s ORDER BY revision LIMIT 4",(*key,ident)).fetchall()
    state=None
    result=[]
    for i,(revision,event,status,actor,created) in enumerate(events,1):
        if (revision!=i or i>3 or
                (i==1 and (status!="approval" or actor!=requester)) or
                (i==2 and (state!="approval" or status not in ("approved","cancelled"))) or
                (i==3 and (state!="approved" or status!="cancelled")) or
                (status=="approved" and actor==requester)):
            raise IntegrityError("invalid task intent history")
        state=status
        result.append(dict(revision=revision,event_id=event,status=status,actor_id=actor,created_at=created))
    if not result:
        raise IntegrityError("missing task intent history")
    return result


class PostgresTaskIntentStore:
    """Separate trusted role. No execution authority or provider calls."""

    def __init__(self,database):
        self._tx=PostgresContextStore(database)._transaction

    @staticmethod
    def _load(conn,principal,project,ident):
        authorize_project(conn,principal,project,operation="task.read")
        key=(principal.tenant_id,project)
        _label(conn,principal,project,"task",ident)
        row=conn.execute("SELECT "+_COLUMNS+" FROM uai_persistence.task_intents WHERE "+
            _SCOPE+" AND task_id=%s",(*key,ident)).fetchone()
        if row is None:
            raise NotFound("task intent unavailable")
        item=dict(zip(_FIELDS,row,strict=True))
        refs=conn.execute("""SELECT context_id,version FROM uai_persistence.task_intent_refs WHERE """+
            _SCOPE+" AND task_id=%s ORDER BY context_id,version LIMIT 17",(*key,ident)).fetchall()
        try:
            if len(refs)>16:
                raise ValueError("too many references")
            refs=_refs([dict(context_id=r[0],version=r[1]) for r in refs])
            caps=_capabilities(json.loads(item["capabilities"]))
            _budget(item["max_tokens"],item["max_runtime_seconds"])
            _pg_text(item["objective"],"objective",16384)
            _identifier(item["request_key"],"request_key")
            _identifier(item["target_agent"],"target_agent")
        except (ValueError,TypeError,RecursionError):
            raise IntegrityError("invalid stored task intent") from None
        bindings=_context_refs(conn,principal,project,refs)
        _dlp(conn,key,item["objective"],item["request_key"],item["target_agent"])
        actual=_binding(key,item["requester"],item["request_key"],item["target_agent"],
            item["objective"],caps,item["max_tokens"],item["max_runtime_seconds"],bindings)
        if actual!=item["binding"]:
            raise IntegrityError("task input binding mismatch")
        events=_events(conn,key,ident,item["requester"])
        item["capabilities"]=caps
        item["context_refs"]=[dict(context_id=cid,version=v) for cid,v in refs]
        item.update(tenant_id=key[0],project_id=project,status=events[-1]["status"],
            revision=events[-1]["revision"],updated_at=events[-1]["created_at"],
            executable=False,approval_by=next((e["actor_id"] for e in events if e["status"]=="approved"),None))
        # Request keys are requester-scoped, not part of the public record.
        del item["request_key"]
        return item,events

    def submit(self,principal,project,target_agent,objective,request_key,capabilities,context_refs,
               *,max_tokens=256,max_runtime_seconds=60):
        _identifier(target_agent,"target_agent")
        _identifier(request_key,"request_key")
        _pg_text(objective,"objective",16384)
        _budget(max_tokens,max_runtime_seconds)
        caps=_capabilities(capabilities)
        if not isinstance(context_refs,list) or len(context_refs)>16:
            raise ValueError("at most 16 pinned references required")
        refs=sorted(_refs(context_refs))
        with self._tx(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="task.submit")
            authorize_project(conn,principal,project,operation="task.read")
            key=(principal.tenant_id,project)
            bindings=_context_refs(conn,principal,project,refs)
            _dlp(conn,key,objective,request_key,target_agent)
            digest=_binding(key,principal.user_id,request_key,target_agent,objective,caps,
                max_tokens,max_runtime_seconds,bindings)
            prior=conn.execute("SELECT task_id,binding FROM uai_persistence.task_intents WHERE "+
                _SCOPE+" AND requester=%s AND request_key=%s",(*key,principal.user_id,request_key)).fetchone()
            if prior is not None:
                if prior[1]!=digest:
                    raise Conflict("task request key already used")
                ident=prior[0]
            else:
                ident=str(uuid4())
                conn.execute("""INSERT INTO uai_persistence.task_intents
                    (tenant_id,project_id,task_id,requester,request_key,binding,target_agent,objective,
                    capabilities,max_tokens,max_runtime_seconds,created_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (*key,ident,principal.user_id,request_key,digest,target_agent,objective,
                     json.dumps(caps,separators=(",",":")),max_tokens,max_runtime_seconds,_now()))
                for cid,version in refs:
                    conn.execute("""INSERT INTO uai_persistence.task_intent_refs
                        (tenant_id,project_id,task_id,context_id,version) VALUES (%s,%s,%s,%s,%s)""",
                        (*key,ident,cid,version))
                _event(conn,key,ident,principal.user_id,1,"approval")
            result,_=self._load(conn,principal,project,ident)
        return result

    def get(self,principal,project,task_id):
        _identifier(task_id,"task_id")
        with self._tx(read_only=True) as conn:
            result,_=self._load(conn,principal,project,task_id)
        return result

    def events(self,principal,project,task_id):
        _identifier(task_id,"task_id")
        with self._tx(read_only=True) as conn:
            _,events=self._load(conn,principal,project,task_id)
        return events

    def decide(self,principal,project,task_id,approved,*,expected_revision,binding):
        _identifier(task_id,"task_id")
        _revision(expected_revision)
        if type(approved) is not bool or not isinstance(binding,str):
            raise ValueError("explicit decision and binding required")
        with self._tx(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="task.approve")
            item,_=self._load(conn,principal,project,task_id)
            key=(principal.tenant_id,project)
            if (principal.user_id==item["requester"] or
                    _subject(conn,*key,principal.user_id)[1]!="human"):
                raise AccessDenied("independent human reviewer required")
            if item["status"]!="approval" or item["revision"]!=expected_revision or item["binding"]!=binding:
                raise Conflict("task intent changed")
            if approved:
                requester=Principal(key[0],item["requester"])
                authorize_project(conn,requester,project,operation="task.submit")
                self._load(conn,requester,project,task_id)
            _event(conn,key,task_id,principal.user_id,expected_revision+1,"approved" if approved else "cancelled")
            result,_=self._load(conn,principal,project,task_id)
        return result

    def cancel(self,principal,project,task_id,*,expected_revision):
        _identifier(task_id,"task_id")
        _revision(expected_revision)
        with self._tx(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="task.cancel")
            item,_=self._load(conn,principal,project,task_id)
            key=(principal.tenant_id,project)
            if principal.user_id!=item["requester"] and _subject(conn,*key,principal.user_id)[1]!="human":
                raise AccessDenied("cancellation unavailable")
            if item["revision"]!=expected_revision or item["status"] not in ("approval","approved"):
                raise Conflict("task intent changed or terminal")
            _event(conn,key,task_id,principal.user_id,expected_revision+1,"cancelled")
            result,_=self._load(conn,principal,project,task_id)
        return result

    def list(self,principal,project,*,limit=50,after=None):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("limit must be 1–100")
        if after is not None:
            _identifier(after,"cursor")
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="task.read")
            key=(principal.tenant_id,project)
            cursor=after or ""
            items=[]
            while True:
                rows=conn.execute("SELECT task_id FROM uai_persistence.task_intents WHERE "+
                    _SCOPE+" AND task_id>%s ORDER BY task_id LIMIT %s",(*key,cursor,64)).fetchall()
                for (ident,) in rows:
                    try:
                        item,_=self._load(conn,principal,project,ident)
                    except _HIDDEN:
                        continue
                    items.append({k:v for k,v in item.items() if k not in ("objective","context_refs","binding")})
                    if len(items)>limit:
                        break
                if len(items)>limit or len(rows)<64:
                    break
                cursor=rows[-1][0]
            result={"items":items[:limit],"next_cursor":items[limit-1]["task_id"] if len(items)>limit else None}
        return result
