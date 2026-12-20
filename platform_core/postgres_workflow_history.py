"""Authorized project workflow discovery and bounded task execution history."""
from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier
from .postgres_authorization import authorize_project
from .postgres_execution_attempts import _claim, _clock, _deadline, _attempt, _outcome, _instant
from .postgres_knowledge_authorization import _subject
from .postgres_workflow_execution import _pin
from .postgres_workflow_monitor import PostgresWorkflowMonitor
from .postgres_workflow_registry import WORKFLOW_SUMMARY
from .postgres_workflow_scheduler import PostgresWorkflowScheduler

WORKFLOW_STATES=frozenset(("pending","in_progress","blocked","completed","closed"))
EVENT_KINDS=("intent.approval","intent.approved","intent.cancelled","execution.admitted",
             "execution.claimed","execution.started","execution.completed","execution.unknown")
_HIDDEN=(AccessDenied,NotFound,ContentRejected,IntegrityError,Conflict,ValueError,TypeError)


class PostgresWorkflowHistory(PostgresWorkflowMonitor):
    """Only metadata from visible pinned graphs and native append-only records."""

    def discover(self,principal,project,*,query=None,state=None,limit=10,after=None):
        if type(limit) is not int or not 1<=limit<=20:
            raise ValueError("bounded workflow page required")
        if query is not None:
            _identifier(query,"workflow ID search")
        if after is not None:
            _identifier(after,"after")
        if state is not None and state not in WORKFLOW_STATES:
            raise ValueError("invalid workflow state")
        key=(principal.tenant_id,project)
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="task.execution.recover")
            authorize_project(conn,principal,project,operation="task.read")
            authorize_project(conn,principal,project,operation="context.read")
            if _subject(conn,*key,principal.user_id)[1]!="human":
                raise AccessDenied("human recovery operator required")
            anchor=after or ""
            items=[]
            scanned=0
            while len(items)<=limit:
                sql="""SELECT context_id,content_hash,created_at FROM uai_persistence.context_revisions
                    WHERE tenant_id=%s AND project_id=%s AND version=1 AND summary=%s AND context_id>%s"""
                params=[*key,WORKFLOW_SUMMARY,anchor]
                if query is not None:
                    sql+=" AND pg_catalog.strpos(context_id,%s)>0"
                    params.append(query)
                rows=conn.execute(sql+" ORDER BY context_id LIMIT 16",tuple(params)).fetchall()
                for wid,digest,created in rows:
                    scanned+=1
                    if scanned>128:
                        # Do not expose a cursor pointing to an inaccessible row.
                        raise Conflict("workflow discovery scan exceeded; narrow workflow ID search")
                    try:
                        _pin(wid,digest)
                        snapshot=self._snapshot(conn,principal,project,wid,digest)
                        stamp=_instant(created).isoformat()
                    except _HIDDEN:
                        continue
                    if state is not None and snapshot["state"]!=state:
                        continue
                    items.append({k:snapshot[k] for k in ("workflow_id","content_hash","state",
                        "task_count","counts","ready_for_admission","quarantine_available","scheduling_closed")}
                        | {"created_at":stamp})
                    if len(items)>limit:
                        break
                if len(rows)<16 or len(items)>limit:
                    break
                anchor=rows[-1][0]
            return dict(items=items[:limit],next_cursor=items[limit-1]["workflow_id"] if len(items)>limit else None,
                        dispatch_enabled=False)

    def history(self,principal,project,workflow_id,*,expected_digest,task_id=None,event_kind=None):
        _pin(workflow_id,expected_digest)
        if task_id is not None:
            _identifier(task_id,"task_id")
        if event_kind is not None and event_kind not in EVENT_KINDS:
            raise ValueError("invalid event kind")
        key=(principal.tenant_id,project)
        with self._tx(read_only=True) as conn:
            graph=PostgresWorkflowScheduler._graph(conn,principal,project,workflow_id,expected_digest,
                operation="task.execution.recover",subject="human",allow_closed=True)
            if task_id is not None and not any(n["task_id"]==task_id for n in graph["tasks"]):
                raise NotFound("task not in pinned workflow")
            now=_clock(conn)
            timeline=[]
            for node in graph["tasks"]:
                task=node["task_id"]
                if task_id is not None and task!=task_id:
                    continue
                item,events=self._admission._intents._load(conn,principal,project,task)
                def add(kind,stamp):
                    when=_instant(stamp)
                    if when>now:
                        raise IntegrityError("execution event timestamp ahead of database clock")
                    if event_kind is None or event_kind==kind:
                        timeline.append((when,task,EVENT_KINDS.index(kind),
                            dict(task_id=task,agent_id=node["agent_id"],kind=kind,recorded_at=when.isoformat())))
                for event in events:
                    add("intent."+event["status"],event["created_at"])
                admitted=conn.execute("""SELECT created_at FROM uai_persistence.execution_admissions
                    WHERE tenant_id=%s AND project_id=%s AND task_id=%s""",(*key,task)).fetchone()
                if admitted is not None:
                    add("execution.admitted",admitted[0])
                try:
                    claim=_claim(conn,key,task)
                except NotFound:
                    continue
                add("execution.claimed",claim["claimed_at"])
                deadline=_deadline(claim,item,now)
                attempt=_attempt(conn,key,task,claim,item,deadline)
                if attempt is not None:
                    add("execution.started",attempt["started_at"])
                outcome=_outcome(conn,key,task,claim,attempt,deadline)
                if outcome is not None:
                    add("execution."+outcome["status"],outcome["recorded_at"])
            timeline.sort(key=lambda row:row[:3])
            return dict(workflow_id=workflow_id,content_hash=expected_digest,as_of=now.isoformat(),
                        events=[row[3] for row in timeline],dispatch_enabled=False,
                        history_basis="shared_native_task_records")
