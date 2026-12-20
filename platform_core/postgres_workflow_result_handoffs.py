"""Live, authorized result references for native local workflow dispatch.

Results are untrusted data, never instructions or execution permission.
Only the exact task's immutable predecessor context can designate sources.
No result copy, mutation, provider call or new grants are introduced here.
"""
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal
from .postgres_document_store import _digest, _dlp
from .postgres_execution_admission import _TASK
from .postgres_execution_attempts import _attempt, _claim, _deadline, _instant, _outcome
from .postgres_task_intents import PostgresTaskIntentStore
from .postgres_workflow_planner import require_completed_predecessors

_MAX_RESULT_BYTES = 16384


def _classification(conn, key, kind, ident):
    row = conn.execute("""SELECT classification FROM uai_persistence.document_labels
        WHERE tenant_id=%s AND project_id=%s AND kind=%s AND resource_id=%s""",
        (*key,kind,ident)).fetchone()
    if row is None:
        return 0
    value = row[0]
    if type(value) is not int or not 0 <= value <= 3:
        raise AccessDenied("document classification unavailable")
    return value


def _input_classification(conn,key,item):
    return max([_classification(conn,key,"task",item["task_id"])] +
        [_classification(conn,key,"context",ref["context_id"]) for ref in item["context_refs"]])


def collect_result_handoffs(conn, worker, reviewer, project, item, claim, now):
    """Revalidate explicit results and transitive sources in one dispatch snapshot.

    The requester, independent execution reviewer and destination worker must
    retain current read access to the entire prerequisite closure. Destination
    task classification must dominate source task and pinned input labels.
    Only results explicitly named in the destination graph are transferred.
    """
    key = (worker.tenant_id,project)
    requester = Principal(key[0],item["requester"])
    explicit,sources = require_completed_predecessors(conn,requester,project,item,collect=True)
    if not explicit:
        return []
    level = _classification(conn,key,"task",item["task_id"])
    if _input_classification(conn,key,item) > level:
        raise AccessDenied("destination task classification below input classification")
    admission = conn.execute("SELECT created_at FROM uai_persistence.execution_admissions WHERE "+_TASK,
        (*key,item["task_id"])).fetchone()
    if admission is None:
        raise NotFound("destination admission unavailable")
    admitted_at = _instant(admission[0])
    if admitted_at > _instant(claim["claimed_at"]):
        raise IntegrityError("destination admission chronology invalid")
    for ident,source in sources.items():
        for actor in (reviewer,worker):
            loaded,_ = PostgresTaskIntentStore._load(conn,actor,project,ident)
            if loaded["binding"] != source["binding"]:
                raise IntegrityError("predecessor binding changed")
        if _input_classification(conn,key,source) > level:
            raise AccessDenied("predecessor classification exceeds destination task")
    handoffs, total = [], 0
    for ident in explicit:
        source = sources[ident]
        source_claim = _claim(conn,key,ident)
        deadline = _deadline(source_claim,source,now)
        attempt = _attempt(conn,key,ident,source_claim,source,deadline)
        outcome = _outcome(conn,key,ident,source_claim,attempt,deadline)
        if outcome is None or outcome["status"] != "completed":
            raise Conflict("verified completed predecessor required")
        if _instant(outcome["recorded_at"]) > admitted_at:
            raise Conflict("predecessor completed after destination admission")
        body = outcome["result"]
        raw = body.encode("utf-8")
        total += len(raw)
        if total > _MAX_RESULT_BYTES:
            raise ValueError("workflow result handoff exceeds byte limit")
        _dlp(conn,key,body)
        handoffs.append(dict(source_task_id=ident,source_agent_id=source["target_agent"],
            outcome_binding=outcome["outcome_binding"],content_hash=_digest(raw),
            content_bytes=len(raw),trust_level="untrusted",content=body))
    return handoffs
