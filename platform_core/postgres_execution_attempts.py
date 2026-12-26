"""Claim-bound local action/attempt records and terminal outcome fencing.

No handler or model is invoked. Reported tokens are unverified measurements.
An unknown outcome retains its reservation and cannot be reopened.
"""
from datetime import datetime, timezone, timedelta
import json
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore, _pg_text
from .postgres_document_store import _digest, _dlp
from .postgres_execution_admission import PostgresExecutionAdmission, _TASK, _audit
from .postgres_knowledge_authorization import _subject

_ATTEMPT=("claim_id","attempt_id","action_id","capability","action_binding","started_at","deadline")
_OUTCOME=("claim_id","attempt_id","status","actor_id","result","reported_tokens","outcome_binding","recorded_at")


def _clock(conn):
    value=conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
    if not isinstance(value,datetime) or value.tzinfo is None:
        raise IntegrityError("database clock unavailable")
    return value.astimezone(timezone.utc)


def _instant(value):
    try:
        stamp=datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            raise ValueError()
        return stamp.astimezone(timezone.utc)
    except (ValueError,TypeError,OverflowError):
        raise IntegrityError("invalid execution timestamp") from None


def _hash(values):
    return _digest(json.dumps(values,ensure_ascii=False,separators=(",",":")).encode("utf-8"))


def _claim(conn,key,task):
    row=conn.execute("""SELECT c.claim_id,c.worker,c.binding,c.claimed_at,
            a.reviewer,a.worker,a.binding,a.deployment_binding,a.tokens
        FROM uai_persistence.execution_claims c JOIN uai_persistence.execution_admissions a
        ON c.tenant_id=a.tenant_id AND c.project_id=a.project_id AND c.task_id=a.task_id
        WHERE c.tenant_id=%s AND c.project_id=%s AND c.task_id=%s""",(*key,task)).fetchone()
    if row is None:
        raise NotFound("execution claim unavailable")
    claim,worker,binding,claimed,reviewer,aw,ab,deploy,tokens=row
    if worker!=aw or binding!=ab or type(tokens) is not int or not 1<=tokens<=4096:
        raise IntegrityError("claim binding invalid")
    return dict(claim_id=claim,worker=worker,binding=binding,claimed_at=claimed,
                reviewer=reviewer,deployment_binding=deploy,tokens=tokens)


def _deadline(claim,item,now):
    start=_instant(claim["claimed_at"])
    if start>now:
        raise IntegrityError("claim timestamp is ahead of database clock")
    return start+timedelta(seconds=item["max_runtime_seconds"])


def _action_binding(key,task,claim,record):
    return _hash([*key,task,claim["binding"],claim["worker"],
        *[record[k] for k in ("claim_id","attempt_id","action_id","capability","started_at","deadline")]])


def _attempt(conn,key,task,claim,item,deadline):
    row=conn.execute("SELECT "+", ".join(_ATTEMPT)+" FROM uai_persistence.execution_attempts WHERE "+
        _TASK,(*key,task)).fetchone()
    if row is None:
        return None
    record=dict(zip(_ATTEMPT,row,strict=True))
    if (record["claim_id"]!=claim["claim_id"] or record["capability"] not in item["capabilities"]
            or _instant(record["deadline"])!=deadline
            or not _instant(claim["claimed_at"])<=_instant(record["started_at"])<deadline
            or record["action_binding"]!=_action_binding(key,task,claim,record)):
        raise IntegrityError("attempt/action binding invalid")
    return record


def _outcome_binding(key,task,claim,attempt,record):
    return _hash([*key,task,claim["binding"],claim["claim_id"],
        attempt["action_binding"] if attempt else None,
        *[record[k] for k in ("attempt_id","status","actor_id","result","reported_tokens","recorded_at")]])


def _outcome(conn,key,task,claim,attempt,deadline):
    row=conn.execute("SELECT "+", ".join(_OUTCOME)+" FROM uai_persistence.execution_outcomes WHERE "+
        _TASK,(*key,task)).fetchone()
    if row is None:
        return None
    record=dict(zip(_OUTCOME,row,strict=True))
    if (record["claim_id"]!=claim["claim_id"]
            or record["attempt_id"]!=(attempt["attempt_id"] if attempt else None)
            or record["outcome_binding"]!=_outcome_binding(key,task,claim,attempt,record)):
        raise IntegrityError("outcome binding invalid")
    if record["status"]=="completed":
        if (attempt is None or record["actor_id"]!=claim["worker"]
                or type(record["reported_tokens"]) is not int
                or not 0<=record["reported_tokens"]<=claim["tokens"]
                or not _instant(attempt["started_at"])<=_instant(record["recorded_at"])<deadline):
            raise IntegrityError("invalid completed outcome")
        try:
            _pg_text(record["result"],"result",65536)
            if len(record["result"].encode("utf-8"))>65536:
                raise ValueError()
        except (ValueError,TypeError):
            raise IntegrityError("invalid stored result") from None
        _dlp(conn,key,record["result"])
    elif record["status"]!="unknown" or record["result"] is not None or record["reported_tokens"] is not None:
        raise IntegrityError("invalid terminal outcome")
    return record


class PostgresExecutionAttempts:
    """Immutable action intent + attempt + one terminal result; no dispatch."""
    def __init__(self,database,*,provenance=None):
        self._admission=PostgresExecutionAdmission(database,provenance=provenance)
        self._tx=PostgresContextStore(database)._transaction

    def _worker(self,conn,principal,project,task,claim_id):
        authorize_project(conn,principal,project,operation="task.execution.record")
        key=(principal.tenant_id,project)
        if _subject(conn,*key,principal.user_id)[1]!="service":
            raise AccessDenied("service worker required")
        claim=_claim(conn,key,task)
        if claim["worker"]!=principal.user_id or claim["claim_id"]!=claim_id:
            raise NotFound("claim unavailable")
        item,deploy,binding,_,_=self._admission._bound(conn,Principal(key[0],claim["reviewer"]),project,task,claim["worker"])
        if (binding!=claim["binding"] or deploy["binding"]!=claim["deployment_binding"]
                or item["max_tokens"]!=claim["tokens"]):
            raise Conflict("current admission invalid")
        now=_clock(conn)
        deadline=_deadline(claim,item,now)
        if now>=deadline:
            raise Conflict("claim expired; quarantine required")
        attempt=_attempt(conn,key,task,claim,item,deadline)
        if _outcome(conn,key,task,claim,attempt,deadline) is not None:
            raise Conflict("claim is terminal")
        return key,claim,item,attempt,deadline,now

    def _record_start(self,conn,key,claim,item,attempt,deadline,now,principal,task_id,capability):
        if attempt is not None:
            raise Conflict("attempt already recorded; no replay")
        if capability not in item["capabilities"]:
            raise AccessDenied("action not approved")
        record=dict(claim_id=claim["claim_id"],attempt_id=str(uuid4()),action_id=str(uuid4()),
            capability=capability,started_at=now.isoformat(),deadline=deadline.isoformat())
        record["action_binding"]=_action_binding(key,task_id,claim,record)
        conn.execute("""INSERT INTO uai_persistence.execution_attempts
            (tenant_id,project_id,task_id,claim_id,attempt_id,action_id,capability,action_binding,started_at,deadline)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,task_id,*(record[k] for k in _ATTEMPT)))
        _audit(conn,key,principal.user_id,"execution.attempt.start",task_id)
        return record

    def start(self,principal,project,task_id,claim_id,capability):
        _identifier(task_id,"task_id")
        _identifier(claim_id,"claim_id")
        if capability not in ("text.generate","plan","review"):
            raise ValueError("unsupported local action")
        with self._tx(read_only=False) as conn:
            state=self._worker(conn,principal,project,task_id,claim_id)
            record=self._record_start(conn,*state,principal,task_id,capability)
        return dict(record,task_id=task_id,dispatch_enabled=False)

    def _terminal(self,conn,key,task,claim,attempt,actor,status,now,*,result=None,tokens=None):
        record=dict(claim_id=claim["claim_id"],attempt_id=attempt["attempt_id"] if attempt else None,
            status=status,actor_id=actor,result=result,reported_tokens=tokens,recorded_at=now.isoformat())
        record["outcome_binding"]=_outcome_binding(key,task,claim,attempt,record)
        conn.execute("""INSERT INTO uai_persistence.execution_outcomes
            (tenant_id,project_id,task_id,claim_id,attempt_id,status,actor_id,result,reported_tokens,outcome_binding,recorded_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,task,*(record[k] for k in _OUTCOME)))
        _audit(conn,key,actor,"execution.attempt."+status,task)
        return dict(record,task_id=task,dispatch_enabled=False,trust_level="untrusted")

    def finish(self,principal,project,task_id,claim_id,attempt_id,*,action_binding,result,reported_tokens):
        for value,name in ((task_id,"task_id"),(claim_id,"claim_id"),(attempt_id,"attempt_id")):
            _identifier(value,name)
        _pg_text(result,"result",65536)
        if len(result.encode("utf-8"))>65536 or type(reported_tokens) is not int or not 0<=reported_tokens<=4096:
            raise ValueError("invalid bounded result or token report")
        with self._tx(read_only=False) as conn:
            key,claim,item,attempt,deadline,now=self._worker(conn,principal,project,task_id,claim_id)
            if attempt is None or attempt["attempt_id"]!=attempt_id or attempt["action_binding"]!=action_binding:
                raise Conflict("attempt/action changed")
            if reported_tokens>claim["tokens"]:
                raise ValueError("reported output exceeds reservation")
            _dlp(conn,key,result)
            # Recheck time immediately before recording a terminal result.
            now=_clock(conn)
            if not _instant(attempt["started_at"])<=now<deadline:
                raise Conflict("attempt deadline elapsed")
            response=self._terminal(conn,key,task_id,claim,attempt,principal.user_id,"completed",now,
                result=result,tokens=reported_tokens)
        return response

    def _recovery_scope(self,conn,principal,project,task_id):
        """Optional narrower authorization inside the quarantine transaction."""

    def recover_expired(self,principal,project,task_id,*,claim_id,consent):
        _identifier(task_id,"task_id")
        _identifier(claim_id,"claim_id")
        if consent is not True:
            raise ValueError("explicit quarantine consent required")
        with self._tx(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="task.execution.recover")
            key=(principal.tenant_id,project)
            if _subject(conn,*key,principal.user_id)[1]!="human":
                raise AccessDenied("human recovery operator required")
            self._recovery_scope(conn,principal,project,task_id)
            # Current visibility still required, but cancellation or a revoked
            # worker/deployment must not prevent authorized quarantine.
            item,_=self._admission._intents._load(conn,principal,project,task_id)
            claim=_claim(conn,key,task_id)
            if claim["claim_id"]!=claim_id:
                raise Conflict("claim changed")
            now=_clock(conn)
            deadline=_deadline(claim,item,now)
            if now<deadline:
                raise Conflict("claim deadline not elapsed")
            attempt=_attempt(conn,key,task_id,claim,item,deadline)
            if _outcome(conn,key,task_id,claim,attempt,deadline) is not None:
                raise Conflict("claim already terminal")
            response=self._terminal(conn,key,task_id,claim,attempt,principal.user_id,"unknown",now)
        return response

    def get(self,principal,project,task_id):
        _identifier(task_id,"task_id")
        with self._tx(read_only=True) as conn:
            key=(principal.tenant_id,project)
            item,_=self._admission._intents._load(conn,principal,project,task_id)
            claim=_claim(conn,key,task_id)
            now=_clock(conn)
            deadline=_deadline(claim,item,now)
            attempt=_attempt(conn,key,task_id,claim,item,deadline)
            outcome=_outcome(conn,key,task_id,claim,attempt,deadline)
            result=dict(task_id=task_id,attempt=attempt,outcome=outcome,deadline=deadline.isoformat(),
                status=outcome["status"] if outcome else ("expired" if now>=deadline else ("started" if attempt else "claimed")),
                dispatch_enabled=False,trust_level="untrusted")
        return result

