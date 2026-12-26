"""Explicitly approved external actions; trusted operator handlers only.

No model-generated automatic dispatch or replay.
An uncertain effect stays unknown, even after an operator records a finding.
"""
import asyncio
from dataclasses import dataclass
import hmac
import json
import math
import re
import time
from types import MappingProxyType
from uuid import uuid4

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore, _pg_text
from .postgres_document_store import _dlp, _digest, _label, _now
from .postgres_execution_admission import _audit
from .postgres_execution_attempts import _clock
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PersistenceError

_SCOPE="tenant_id=%s AND project_id=%s"
_ACTION=_SCOPE+" AND action_id=%s"
_FIELDS=("action_id","requester","request_key","kind","destination","config_digest","payload","binding","created_at")
_db_call=asyncio.to_thread
MAX_ACTION_PAGE = 50
MAX_ACTION_SCAN = 256


def _json(value,limit=65536):
    if not isinstance(value,dict):
        raise ValueError("object required")
    try:
        raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
        if len(raw.encode("utf-8"))>limit:
            raise ValueError()
        canonical=json.loads(raw)
    except (ValueError,TypeError,RecursionError,UnicodeError):
        raise ValueError("invalid bounded JSON object") from None
    return raw,canonical


def _scan(conn,key,value):
    raw,canonical=_json(value)
    _dlp(conn,key,raw)
    pending=[canonical]
    while pending:
        item=pending.pop()
        if isinstance(item,dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item,list):
            pending.extend(item)
        elif isinstance(item,str):
            _dlp(conn,key,item)
    return raw,canonical


def _hash(value):
    return _digest(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8"))


def _time(conn):
    return _clock(conn).timestamp()


def _stamp(value):
    if type(value) not in (int,float) or not math.isfinite(value) or value<=0:
        raise IntegrityError("invalid external action timestamp")
    return value


@dataclass(frozen=True)
class HandlerBinding:
    """Operator-attested immutable configuration identity, not a secret.

    Digest must change on implementation, destination, credential scope or
    other configuration change. Operator must keep underlying handler fixed.
    """
    destination: str
    config_digest: str
    handler: object

    def __post_init__(self):
        _pg_text(self.destination,"destination",512)
        if not isinstance(self.config_digest,str) or not re.fullmatch(r"[a-f0-9]{64}",self.config_digest):
            raise ValueError("pinned handler configuration digest required")
        if not callable(getattr(self.handler,"validate",None)) or not callable(getattr(self.handler,"execute",None)):
            raise ValueError("trusted handler must validate and execute")


class ExternalActionUnavailable(Exception):
    pass


class PostgresApprovedActions:
    def __init__(self,database,handlers):
        self._tx=PostgresContextStore(database)._transaction
        copied=dict(handlers)
        for key,handler in copied.items():
            if not isinstance(key,tuple) or len(key)!=3 or not isinstance(handler,HandlerBinding):
                raise ValueError("tenant/project/kind handler binding required")
            for value in key:
                _identifier(value,"handler binding")
        self._handlers=MappingProxyType(copied)
        self._slot=asyncio.Semaphore(1)

    def _handler(self,key,kind,destination=None,digest=None):
        binding=self._handlers.get((*key,kind))
        if binding is None or (destination is not None and
                (binding.destination!=destination or binding.config_digest!=digest)):
            raise Conflict("approved handler configuration unavailable")
        return binding

    def _check_handler(self,conn,key,kind,handler):
        """Trusted service specialization may impose additional current policy."""

    async def _invoke(self,handler,payload,worker,project,action,binding,ident):
        return await handler.execute(payload)

    def _load(self,conn,principal,project,action):
        authorize_project(conn,principal,project,operation="action.read")
        key=(principal.tenant_id,project)
        _label(conn,principal,project,"action",action)
        row=conn.execute("SELECT "+", ".join(_FIELDS)+" FROM uai_persistence.external_action_requests WHERE "+_ACTION,
            (*key,action)).fetchone()
        if row is None:
            raise NotFound("external action unavailable")
        item=dict(zip(_FIELDS,row,strict=True))
        try:
            raw,payload=_scan(conn,key,json.loads(item["payload"]))
        except (TypeError,RecursionError,json.JSONDecodeError):
            raise IntegrityError("invalid action payload") from None
        _dlp(conn,key,item["destination"],item["request_key"],item["kind"])
        actual=_hash([*key,item["requester"],item["request_key"],item["kind"],item["destination"],item["config_digest"],raw])
        if raw!=item["payload"] or actual!=item["binding"]:
            raise IntegrityError("action payload binding mismatch")
        item["payload"]=payload
        return key,item

    def submit(self,principal,project,kind,payload,request_key):
        _identifier(kind,"kind")
        _identifier(request_key,"request_key")
        with self._tx(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="action.submit")
            authorize_project(conn,principal,project,operation="action.read")
            key=(principal.tenant_id,project)
            handler=self._handler(key,kind)
            self._check_handler(conn,key,kind,handler)
            raw,canonical=_scan(conn,key,payload)
            _dlp(conn,key,kind,request_key,handler.destination)
            handler.handler.validate(json.loads(raw))
            binding=_hash([*key,principal.user_id,request_key,kind,handler.destination,handler.config_digest,raw])
            row=conn.execute("SELECT action_id,binding FROM uai_persistence.external_action_requests WHERE "+_SCOPE+
                " AND requester=%s AND request_key=%s",(*key,principal.user_id,request_key)).fetchone()
            if row:
                if row[1]!=binding:
                    raise Conflict("request key already reserved")
                ident=row[0]
            else:
                ident=str(uuid4())
                conn.execute("""INSERT INTO uai_persistence.external_action_requests
                    (tenant_id,project_id,action_id,requester,request_key,kind,destination,config_digest,payload,binding,created_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,ident,principal.user_id,request_key,kind,
                    handler.destination,handler.config_digest,raw,binding,_now()))
                _audit(conn,key,principal.user_id,"external_action.submit",ident)
            _,item=self._load(conn,principal,project,ident)
        item.pop("request_key")
        return item

    def _actors(self,conn,reviewer,project,action,worker):
        authorize_project(conn,reviewer,project,operation="action.approve")
        key,item=self._load(conn,reviewer,project,action)
        if reviewer.user_id==item["requester"] or _subject(conn,*key,reviewer.user_id)[1]!="human":
            raise AccessDenied("independent human reviewer required")
        requester=Principal(key[0],item["requester"])
        authorize_project(conn,requester,project,operation="action.submit")
        self._load(conn,requester,project,action)
        if worker in (item["requester"],reviewer.user_id):
            raise AccessDenied("separate service worker required")
        principal=Principal(key[0],worker)
        authorize_project(conn,principal,project,operation="action.execute")
        if _subject(conn,*key,worker)[1]!="service":
            raise AccessDenied("service worker required")
        self._load(conn,principal,project,action)
        handler=self._handler(key,item["kind"],item["destination"],item["config_digest"])
        self._check_handler(conn,key,item["kind"],handler)
        handler.handler.validate(json.loads(_json(item["payload"])[0]))
        return key,item,handler,_hash([*key,action,item["binding"],reviewer.user_id,worker,"external-action-v1"])

    def preview(self,reviewer,project,action,worker):
        _identifier(action,"action_id")
        _identifier(worker,"worker")
        with self._tx(read_only=True) as conn:
            _,item,_,binding=self._actors(conn,reviewer,project,action,worker)
            item.pop("request_key")
        return dict(action=item,worker=worker,approval_binding=binding,validity_seconds=600)

    def decide(self,reviewer,project,action,worker,*,approval_binding,approved):
        _identifier(action,"action_id")
        _identifier(worker,"worker")
        if type(approved) is not bool:
            raise ValueError("explicit decision required")
        with self._tx(read_only=False) as conn:
            key,_,_,binding=self._actors(conn,reviewer,project,action,worker)
            if binding!=approval_binding:
                raise Conflict("approval binding changed")
            if conn.execute("SELECT 1 FROM uai_persistence.external_action_decisions WHERE "+_ACTION,(*key,action)).fetchone():
                raise Conflict("action already decided")
            now=_time(conn)
            conn.execute("""INSERT INTO uai_persistence.external_action_decisions
                (tenant_id,project_id,action_id,reviewer,worker,binding,approved,decided_at,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,action,reviewer.user_id,worker,binding,int(approved),now,now+600))
            _audit(conn,key,reviewer.user_id,"external_action.approved" if approved else "external_action.rejected",action)
        return binding

    def _decision(self,conn,key,action,item):
        row=conn.execute("""SELECT reviewer,worker,binding,approved,decided_at,expires_at
            FROM uai_persistence.external_action_decisions WHERE """+_ACTION,(*key,action)).fetchone()
        if row is None:
            return None
        reviewer,worker,binding,approved,decided,expires=row
        if (type(approved) is not int or approved not in (0,1) or reviewer in (worker,item["requester"])
                or worker==item["requester"] or _stamp(expires)!=_stamp(decided)+600
                or binding!=_hash([*key,action,item["binding"],reviewer,worker,"external-action-v1"])):
            raise IntegrityError("invalid approval record")
        return row

    def _claim(self,conn,key,action,decision):
        row=conn.execute("""SELECT claim_id,worker,binding,claimed_at,deadline
            FROM uai_persistence.external_action_claims WHERE """+_ACTION,(*key,action)).fetchone()
        if row is not None:
            if (decision is None or decision[3]!=1 or row[1:3]!=decision[1:3]
                    or not decision[4]<=_stamp(row[3])<_stamp(row[4])<=min(row[3]+60,decision[5])):
                raise IntegrityError("invalid action claim")
        return row

    def _outcome(self,conn,key,action,claim):
        row=conn.execute("""SELECT claim_id,status,actor,result,recorded_at,binding
            FROM uai_persistence.external_action_outcomes WHERE """+_ACTION,(*key,action)).fetchone()
        if row is None:
            return None
        if (claim is None or row[0]!=claim[0] or row[5]!=_hash([*key,action,claim[2],*row[:5]])
                or (row[1]=="completed" and (row[2]!=claim[1] or not claim[3]<=_stamp(row[4])<claim[4]))
                or (row[1]=="unknown" and (_stamp(row[4])<claim[4] or row[3] is not None))
                or row[1] not in ("completed","unknown")):
            raise IntegrityError("invalid action outcome")
        if row[1]=="completed":
            raw,payload=_scan(conn,key,json.loads(row[3]))
            if raw!=row[3]:
                raise IntegrityError("invalid stored result")
        return row

    def _current(self,conn,worker,project,action,binding):
        authorize_project(conn,worker,project,operation="action.execute")
        key,item=self._load(conn,worker,project,action)
        decision=self._decision(conn,key,action,item)
        if decision is None or decision[3]!=1 or decision[1]!=worker.user_id:
            raise AccessDenied("approved assigned worker required")
        _,item,handler,actual=self._actors(conn,Principal(key[0],decision[0]),project,action,worker.user_id)
        if binding!=decision[2] or actual!=binding:
            raise Conflict("approval changed")
        now=_time(conn)
        if not decision[4]<=now<decision[5]:
            raise Conflict("approval expired")
        claim=self._claim(conn,key,action,decision)
        if self._outcome(conn,key,action,claim) is not None:
            raise Conflict("action is terminal")
        if claim and not claim[3]<=now<claim[4]:
            raise Conflict("action claim expired")
        return key,item,handler,decision,claim,now

    def _start(self,worker,project,action,binding):
        with self._tx(read_only=False) as conn:
            key,_,_,decision,claim,now=self._current(conn,worker,project,action,binding)
            if claim is not None:
                raise Conflict("action already claimed; no replay")
            ident=str(uuid4())
            deadline=min(now+60,decision[5])
            conn.execute("""INSERT INTO uai_persistence.external_action_claims
                (tenant_id,project_id,action_id,claim_id,worker,binding,approved,claimed_at,deadline)
                VALUES (%s,%s,%s,%s,%s,%s,1,%s,%s)""",(*key,action,ident,worker.user_id,binding,now,deadline))
            _audit(conn,key,worker.user_id,"external_action.claim",action)
        return ident

    def _input(self,worker,project,action,binding,ident):
        before=time.monotonic()
        with self._tx(read_only=True) as conn:
            _,item,handler,_,claim,_=self._current(conn,worker,project,action,binding)
            if claim is None or claim[0]!=ident:
                raise Conflict("claim changed")
            remaining=claim[4]-_time(conn)
        return handler.handler,item["payload"],remaining-(time.monotonic()-before)

    def _terminal(self,conn,key,action,claim,actor,status,result,now):
        record=(claim[0],status,actor,result,now)
        binding=_hash([*key,action,claim[2],*record])
        conn.execute("""INSERT INTO uai_persistence.external_action_outcomes
            (tenant_id,project_id,action_id,claim_id,status,actor,result,recorded_at,binding)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,action,*record,binding))
        _audit(conn,key,actor,"external_action."+status,action)

    def _finish(self,worker,project,action,binding,ident,result):
        with self._tx(read_only=False) as conn:
            key,_,_,_,claim,_=self._current(conn,worker,project,action,binding)
            if claim is None or claim[0]!=ident:
                raise Conflict("claim changed")
            raw,canonical=_scan(conn,key,result)
            now=_time(conn)
            if not claim[3]<=now<claim[4]:
                raise Conflict("claim expired; inspect external effect")
            self._terminal(conn,key,action,claim,worker.user_id,"completed",raw,now)
        return {"action_id":action,"status":"completed","result":canonical,"trust_level":"untrusted"}

    async def run(self,worker,project,action,*,approval_binding):
        _identifier(action,"action_id")
        if not isinstance(approval_binding,str):
            raise ValueError("approval binding required")
        if self._slot.locked():
            raise Conflict("action worker busy")
        async with self._slot:
            ident=await _db_call(self._start,worker,project,action,approval_binding)
            handler,payload,remaining=await _db_call(self._input,worker,project,action,approval_binding,ident)
            if remaining<=0:
                raise Conflict("claim expired")
            try:
                async with asyncio.timeout(min(30,remaining)):
                    result=await self._invoke(handler,payload,worker,project,action,approval_binding,ident)
                raw,canonical=_json(result)
            except Exception:
                raise ExternalActionUnavailable("External outcome uncertain; inspect claim, do not retry") from None
            return await _db_call(self._finish,worker,project,action,approval_binding,ident,canonical)

    def recover_expired(self,principal,project,action,*,consent,expected_review_digest=None):
        _identifier(action,"action_id")
        if consent is not True:
            raise ValueError("explicit quarantine consent required")
        with self._tx(read_only=False) as conn:
            if expected_review_digest is not None:
                self._verify_recovery(conn,principal,project,action,expected_review_digest,operation="recover")
            authorize_project(conn,principal,project,operation="action.manage")
            key,item=self._load(conn,principal,project,action)
            if _subject(conn,*key,principal.user_id)[1]!="human":
                raise AccessDenied("human operator required")
            decision=self._decision(conn,key,action,item)
            claim=self._claim(conn,key,action,decision)
            now=_time(conn)
            if claim is None or now<claim[4] or self._outcome(conn,key,action,claim) is not None:
                raise Conflict("no expired unresolved claim")
            self._terminal(conn,key,action,claim,principal.user_id,"unknown",None,now)
        return "unknown"

    def reconcile(self,principal,project,action,*,finding,evidence,consent,expected_review_digest=None):
        _identifier(action,"action_id")
        _pg_text(evidence,"evidence",4096)
        if consent is not True or finding not in ("reported_applied","reported_not_applied") or len(evidence.encode())>4096:
            raise ValueError("explicit bounded reconciliation evidence required")
        with self._tx(read_only=False) as conn:
            if expected_review_digest is not None:
                self._verify_recovery(conn,principal,project,action,expected_review_digest,operation="reconcile",finding=finding,evidence=evidence)
            authorize_project(conn,principal,project,operation="action.manage")
            key,item=self._load(conn,principal,project,action)
            if _subject(conn,*key,principal.user_id)[1]!="human":
                raise AccessDenied("human reconciliation operator required")
            claim=self._claim(conn,key,action,self._decision(conn,key,action,item))
            outcome=self._outcome(conn,key,action,claim)
            if outcome is None or outcome[1]!="unknown":
                raise Conflict("unknown terminal action required")
            if conn.execute("SELECT 1 FROM uai_persistence.external_action_reconciliations WHERE "+_ACTION,(*key,action)).fetchone():
                raise Conflict("reconciliation already recorded")
            _dlp(conn,key,evidence)
            now=_time(conn)
            if now<outcome[4]:
                raise Conflict("reconciliation clock moved backwards")
            binding=_hash([*key,action,outcome[5],principal.user_id,finding,evidence,now])
            conn.execute("""INSERT INTO uai_persistence.external_action_reconciliations
                (tenant_id,project_id,action_id,actor,outcome_status,finding,evidence,recorded_at,binding)
                VALUES (%s,%s,%s,%s,'unknown',%s,%s,%s,%s)""",(*key,action,principal.user_id,finding,evidence,now,binding))
            _audit(conn,key,principal.user_id,"external_action.reconciled",action)
        return {"status":"unknown","finding":finding,"provider_verified":False}

    def _inspect(self,conn,principal,project,action,*,now=None):
        _,item,_,_,outcome,reconciliation,status=self._inspect_records(conn,principal,project,action,now=now)
        item.pop("request_key")
        return dict(item,status=status,result=json.loads(outcome[3]) if outcome and outcome[3] is not None else None,
            reconciliation=reconciliation,trust_level="untrusted")

    def _inspect_records(self,conn,principal,project,action,*,now=None):
        key,item=self._load(conn,principal,project,action)
        decision=self._decision(conn,key,action,item)
        claim=self._claim(conn,key,action,decision)
        outcome=self._outcome(conn,key,action,claim)
        row=conn.execute("""SELECT actor,finding,evidence,recorded_at,binding
            FROM uai_persistence.external_action_reconciliations WHERE """+_ACTION,(*key,action)).fetchone()
        reconciliation=None
        if row:
            if (not outcome or outcome[1]!="unknown" or row[1] not in ("reported_applied","reported_not_applied")
                    or _stamp(row[3])<outcome[4] or row[4]!=_hash([*key,action,outcome[5],*row[:4]])):
                raise IntegrityError("invalid reconciliation")
            _dlp(conn,key,row[2])
            reconciliation=dict(actor=row[0],finding=row[1],evidence=row[2],provider_verified=False)
        if now is None:
            now=_time(conn)
        status=(outcome[1] if outcome else ("expired" if now>=claim[4] else "running") if claim else
            ("rejected" if decision[3]==0 else "expired" if now>=decision[5] else "approved") if decision else "approval")
        return key,item,decision,claim,outcome,reconciliation,status

    def _recovery_review(self,conn,principal,project,action,*,operation,finding=None,evidence=None):
        if operation=="recover":
            if finding is not None or evidence is not None:
                raise ValueError("quarantine does not accept findings")
        elif operation=="reconcile":
            _pg_text(evidence,"evidence",4096)
            if finding not in ("reported_applied","reported_not_applied") or len(evidence.encode())>4096:
                raise ValueError("bounded reconciliation evidence required")
        else:
            raise ValueError("invalid recovery operation")
        authorize_project(conn,principal,project,operation="action.manage")
        now=_time(conn)
        key,item,decision,claim,outcome,reconciliation,status=self._inspect_records(
            conn,principal,project,action,now=now)
        if _subject(conn,*key,principal.user_id)[1]!="human":
            raise AccessDenied("human operator required")
        if operation=="recover":
            if claim is None or outcome is not None or now<claim[4]:
                raise Conflict("no expired unresolved claim")
        else:
            if status!="unknown" or reconciliation is not None or now<outcome[4]:
                raise Conflict("unreconciled unknown action required")
            _dlp(conn,key,evidence)
        digest=_hash(["external-action-recovery-v1",*key,action,principal.user_id,item["binding"],
                      decision,claim,outcome,operation,finding,evidence])
        return dict(project_id=project,action_id=action,operator=principal.user_id,operation=operation,
                    kind=item["kind"],destination=item["destination"],config_digest=item["config_digest"],
                    intent_binding=item["binding"],claim_id=claim[0],worker=claim[1],claim_deadline=claim[4],
                    status=status,outcome_binding=outcome[5] if outcome else None,finding=finding,evidence=evidence,
                    review_digest=digest,provider_verified=False,dispatch_enabled=False)

    def preview_recovery(self,principal,project,action,*,operation,finding=None,evidence=None):
        _identifier(action,"action_id")
        with self._tx(read_only=True) as conn:
            return self._recovery_review(conn,principal,project,action,operation=operation,
                                         finding=finding,evidence=evidence)

    def _verify_recovery(self,conn,principal,project,action,expected,**kwargs):
        if not isinstance(expected,str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",expected):
            raise ValueError("recovery review digest required")
        current=self._recovery_review(conn,principal,project,action,**kwargs)
        if not hmac.compare_digest(current["review_digest"],expected):
            raise Conflict("recovery review changed")

    def confirm_recovery(self,principal,project,action,*,operation,review_digest,consent,finding=None,evidence=None):
        if not isinstance(review_digest,str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",review_digest):
            raise ValueError("recovery review digest required")
        if operation=="recover" and finding is None and evidence is None:
            self.recover_expired(principal,project,action,consent=consent,expected_review_digest=review_digest)
        elif operation=="reconcile":
            self.reconcile(principal,project,action,finding=finding,evidence=evidence,consent=consent,
                           expected_review_digest=review_digest)
        else:
            raise ValueError("invalid recovery operation")
        return dict(project_id=project,action_id=action,operation=operation,review_digest=review_digest,
                    status="unknown",finding=finding,provider_verified=False,dispatch_enabled=False)

    def get(self,principal,project,action):
        _identifier(action,"action_id")
        with self._tx(read_only=True) as conn:
            return self._inspect(conn,principal,project,action)

    def list(self,principal,project,*,limit=25,after=None):
        """Bounded, metadata-only page with the same current checks as get."""
        if type(limit) is not int or not 1<=limit<=MAX_ACTION_PAGE:
            raise ValueError("invalid action page size")
        if after is not None:
            _identifier(after,"cursor")
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="action.read")
            key=(principal.tenant_id,project)
            cursor=after or ""
            items=[]
            scanned=0
            now=_time(conn)
            while len(items)<=limit:
                # One extra candidate detects overflow without returning a
                # cursor derived from an inaccessible record.
                count=min(32,MAX_ACTION_SCAN+1-scanned)
                rows=conn.execute("SELECT action_id FROM uai_persistence.external_action_requests WHERE "+
                    _SCOPE+" AND action_id>%s ORDER BY action_id LIMIT %s",(*key,cursor,count)).fetchall()
                for (ident,) in rows:
                    scanned+=1
                    if scanned>MAX_ACTION_SCAN:
                        raise PersistenceError("action discovery scan exceeds bound")
                    _identifier(ident,"action_id")
                    try:
                        item=self._inspect(conn,principal,project,ident,now=now)
                    except (AccessDenied,NotFound,ContentRejected):
                        continue
                    items.append({k:item[k] for k in ("action_id","kind","created_at","status")})
                    if len(items)>limit:
                        break
                if len(items)>limit or len(rows)<count:
                    break
                cursor=rows[-1][0]
            return {"items":items[:limit],
                    "next_cursor":items[limit-1]["action_id"] if len(items)>limit else None}
