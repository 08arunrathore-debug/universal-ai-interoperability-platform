"""Durable configuration-bound admission and single-use worker claim.

This layer reserves output-token allowance, not money or provider usage.
No model invocation or external action is implemented here. Unknown claim
outcomes must be investigated, never retried as an executable task.
"""
import hashlib
import json
from threading import Event
from time import monotonic
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_deployment_registry import resolve_deployment
from .postgres_document_store import _digest, _now
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import SchemaMigrator, PersistenceError
from .postgres_task_intents import PostgresTaskIntentStore
from .provenance import native_policy

_SCOPE="tenant_id=%s AND project_id=%s"
_TASK=_SCOPE+" AND task_id=%s"
MAX_CLAIM_COHORT=32
MAX_CLAIM_BATCH_ROUNDS=3
MAX_CLAIM_BATCH_INTERVAL_MS=1000
MAX_CLAIM_SUPERVISION_BATCHES=3
MAX_CLAIM_SUPERVISION_COOLDOWN_MS=1000
CLAIM_BATCH_START_WINDOW_SECONDS=12


def _audit(conn,key,actor,operation,ident):
    conn.execute("""INSERT INTO uai_persistence.audit_events
        (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,1,'success',%s)""",(str(uuid4()),*key,actor,operation,ident,_now()))


def _budget(conn,key):
    row=conn.execute("SELECT token_limit FROM uai_persistence.execution_budgets WHERE "+_SCOPE,key).fetchone()
    if row is None:
        raise AccessDenied("execution budget not configured")
    limit=row[0]
    if type(limit) is not int or not 1<=limit<=1000000000:
        raise IntegrityError("invalid budget")
    # PostgreSQL SUM(integer) returns bigint. Serializable predicate reads
    # prevent concurrent admissions from both exceeding the cumulative cap.
    used=conn.execute("SELECT COALESCE(SUM(tokens),0) FROM uai_persistence.execution_admissions WHERE "+_SCOPE,key).fetchone()[0]
    if type(used) is not int or not 0<=used<=limit:
        raise IntegrityError("invalid reservation ledger")
    return limit,used


class ExecutionBudgetAdmin:
    """Trusted migration owner establishes an immutable cumulative project cap."""
    def __init__(self,database,*,schema_version=None,recovery_activation=None):
        if schema_version is not None and (type(schema_version) is not int or schema_version!=19):
            raise ValueError("explicit reviewed v19 admin schema required")
        from .postgres_v19_fresh_scope import validate_recovery_activation
        validate_recovery_activation(schema_version,recovery_activation)
        self._recovery_activation=recovery_activation
        self._schema_version=schema_version
        self._tx=PostgresContextStore(database)._transaction

    def provision(self,tenant,project,token_limit):
        _identifier(tenant,"tenant")
        _identifier(project,"project")
        if type(token_limit) is not int or not 1<=token_limit<=1000000000:
            raise ValueError("invalid cumulative output-token limit")
        key=(tenant,project)
        with self._tx(read_only=False) as conn:
            if self._schema_version==19:
                from .postgres_v19_fresh_scope import verify_v19_owner_scope
                verify_v19_owner_scope(conn,tenant,project,self._recovery_activation)
            elif SchemaMigrator._ledger(conn) not in (12,13,14,15,16,17,18):
                raise PersistenceError("version-12 through version-18 schema required")
            if not conn.execute("SELECT 1 FROM uai_persistence.projects WHERE "+_SCOPE,key).fetchone():
                raise NotFound("project unavailable")
            if conn.execute("SELECT 1 FROM uai_persistence.project_retention WHERE "+_SCOPE+
                " AND archived_at IS NOT NULL",key).fetchone():
                raise AccessDenied("project unavailable")
            if conn.execute("SELECT 1 FROM uai_persistence.execution_budgets WHERE "+_SCOPE,key).fetchone():
                raise Conflict("budget already configured")
            conn.execute("""INSERT INTO uai_persistence.execution_budgets
                (tenant_id,project_id,token_limit) VALUES (%s,%s,%s)""",(*key,token_limit))
            _audit(conn,key,"budget-operator","execution.budget.provision",project)
        return token_limit


class ProjectClaimFenceConflict(Conflict):
    """An authorized project/worker predicate actually found an unresolved claim."""
    def __init__(self):
        super().__init__("project worker has an unresolved claim; inspect current state")


class ProjectPollLockConflict(Conflict):
    """An authorized project/worker claim transaction is contended."""
    def __init__(self):
        super().__init__("project worker claim transaction already active; inspect current state")


def _project_poll_lock_key(principal,project):
    # Domain-separated, unambiguous, stable across processes and hosts.
    payload=json.dumps(["native-task-claim-next-lock-v1",principal.tenant_id,project,
        principal.user_id],separators=(",",":"),ensure_ascii=True).encode("ascii")
    return int.from_bytes(hashlib.sha256(payload).digest()[:8],"big",signed=True)


def _acquire_project_poll_lock(conn,principal,project):
    """Authorized callers only; automatically released at transaction end."""
    row=conn.execute("SELECT pg_catalog.pg_try_advisory_xact_lock(%s::bigint)",
        (_project_poll_lock_key(principal,project),)).fetchone()
    if row is None or len(row)!=1 or type(row[0]) is not bool:
        raise IntegrityError("invalid project poll lock result")
    if not row[0]:
        raise ProjectPollLockConflict()


class ProjectSupervisorContention(Conflict):
    """Another cooperating supervisor or guarded task transaction holds the key."""
    def __init__(self):
        super().__init__("project worker supervision already active; inspect current state")


class ProjectSupervisorGuardLost(Conflict):
    """The dedicated guard connection could no longer be verified."""
    def __init__(self):
        super().__init__("project worker supervision guard unavailable; inspect current state")


def _supervision_lock_key(worker,project):
    payload=json.dumps(["native-workflow-supervision-lock-v1",worker.tenant_id,project,
                        worker.user_id],separators=(",",":"),ensure_ascii=True).encode("ascii")
    return int.from_bytes(hashlib.sha256(payload).digest()[:8],"big",signed=True)


def _acquire_project_supervision_lock(conn,worker,project):
    """After authorization; same key for workflow runs and task claim writes."""
    row=conn.execute("SELECT pg_catalog.pg_try_advisory_xact_lock(%s::bigint)",
        (_supervision_lock_key(worker,project),)).fetchone()
    if row is None or len(row)!=1 or type(row[0]) is not bool:
        raise ProjectSupervisorGuardLost()
    if not row[0]:
        raise ProjectSupervisorContention()


def project_claim_pending(conn,principal,project):
    """Authorized claim callers only: return no task or claim identifiers."""
    row=conn.execute("""SELECT 1 FROM uai_persistence.execution_claims c
        WHERE c.tenant_id=%s AND c.project_id=%s AND c.worker=%s
        AND NOT EXISTS (SELECT 1 FROM uai_persistence.execution_outcomes o
            WHERE o.tenant_id=c.tenant_id AND o.project_id=c.project_id
            AND o.task_id=c.task_id AND o.claim_id=c.claim_id
            AND o.status IN ('completed','unknown')) LIMIT 1""",
        (principal.tenant_id,project,principal.user_id)).fetchone()
    return row is not None


def _admission_binding(key,item,reviewer,worker,deployment_binding,limit,*,revision):
    return _digest(json.dumps([*key,item["task_id"],revision,item["binding"],reviewer,worker,
        deployment_binding,item["max_tokens"],item["max_runtime_seconds"],limit],
        separators=(",",":")).encode())


class PostgresExecutionAdmission:
    """Trusted admission service; a claim is a durable fence, not dispatch."""
    def __init__(self,database,*,require_project_claim_fence=False,provenance=None,isolated_lease_fence=None):
        if type(require_project_claim_fence) is not bool:
            raise ValueError("explicit project claim fence flag required")
        if isolated_lease_fence is not None:
            from .postgres_supervisor_lease_candidate import SupervisorLeaseFence
            if not require_project_claim_fence or type(isolated_lease_fence) is not SupervisorLeaseFence:
                raise ValueError("isolated lease requires an exact fence and project claim protection")
        self._lease_fence=isolated_lease_fence
        self._provenance=native_policy(provenance)
        self._require_project_claim_fence=require_project_claim_fence
        self._intents=PostgresTaskIntentStore(database)
        self._tx=PostgresContextStore(database)._transaction

    def _bound(self,conn,reviewer,project,ident,worker):
        key=(reviewer.tenant_id,project)
        authorize_project(conn,reviewer,project,operation="task.execution.approve")
        item,_=self._intents._load(conn,reviewer,project,ident)
        if item["status"]!="approved" or item["revision"]!=2:
            raise Conflict("current intent approval required")
        if reviewer.user_id==item["requester"] or _subject(conn,*key,reviewer.user_id)[1]!="human":
            raise AccessDenied("independent human execution reviewer required")
        original=Principal(key[0],item["approval_by"])
        authorize_project(conn,original,project,operation="task.approve")
        if _subject(conn,*key,original.user_id)[1]!="human":
            raise AccessDenied("original reviewer unavailable")
        self._intents._load(conn,original,project,ident)
        requester=Principal(key[0],item["requester"])
        authorize_project(conn,requester,project,operation="task.submit")
        self._intents._load(conn,requester,project,ident)
        # Immutable context refs determine dependencies, never client-supplied readiness.
        from .postgres_workflow_planner import require_completed_predecessors
        require_completed_predecessors(conn,requester,project,item)
        if worker in (reviewer.user_id,requester.user_id,original.user_id):
            raise AccessDenied("separate worker identity required")
        worker_principal=Principal(key[0],worker)
        authorize_project(conn,worker_principal,project,operation="task.execution.claim")
        if _subject(conn,*key,worker)[1]!="service":
            raise AccessDenied("service worker required")
        self._intents._load(conn,worker_principal,project,ident)
        def resolve(actor,execute):
            return resolve_deployment(conn,actor,project,item["target_agent"],item["capabilities"],
                max_tokens=item["max_tokens"],execute=execute,provenance=self._provenance)
        deployment=resolve(requester,True)
        if (resolve(reviewer,False)["binding"]!=deployment["binding"]
                or resolve(worker_principal,True)["binding"]!=deployment["binding"]):
            raise Conflict("deployment provenance changed during admission")
        limit,used=_budget(conn,key)
        binding=_admission_binding(key,item,reviewer.user_id,worker,deployment["binding"],limit,
                                   revision=item["revision"])
        return item,deployment,binding,limit,used

    def preview(self,reviewer,project,task_id,worker):
        _identifier(task_id,"task_id")
        _identifier(worker,"worker")
        with self._tx(read_only=True) as conn:
            item,deployment,binding,limit,used=self._bound(conn,reviewer,project,task_id,worker)
            result=dict(task=item,deployment=deployment,binding=binding,worker=worker,
                token_limit=limit,reserved_tokens=used,remaining_tokens=limit-used)
        return result

    def approve(self,reviewer,project,task_id,worker,*,binding,consent):
        _identifier(task_id,"task_id")
        _identifier(worker,"worker")
        if consent is not True or not isinstance(binding,str):
            raise ValueError("explicit configuration-bound consent required")
        with self._tx(read_only=False) as conn:
            bound=self._bound(conn,reviewer,project,task_id,worker)
            result=self._approve_bound(conn,reviewer,project,task_id,worker,binding,bound)
        return result

    @staticmethod
    def _approve_bound(conn,reviewer,project,task_id,worker,binding,bound):
        """Append exactly one admission from a bound snapshot in this transaction."""
        key=(reviewer.tenant_id,project)
        item,deployment,actual,limit,used=bound
        if actual!=binding:
            raise Conflict("execution binding changed")
        if conn.execute("SELECT 1 FROM uai_persistence.execution_admissions WHERE "+_TASK,(*key,task_id)).fetchone():
            raise Conflict("execution admission already recorded")
        tokens=item["max_tokens"]
        if used+tokens>limit:
            raise Conflict("cumulative output-token allowance exhausted")
        conn.execute("""INSERT INTO uai_persistence.execution_admissions
            (tenant_id,project_id,task_id,reviewer,worker,binding,deployment_binding,tokens,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,task_id,reviewer.user_id,worker,binding,
            deployment["binding"],tokens,_now()))
        _audit(conn,key,reviewer.user_id,"execution.admit",task_id)
        result=dict(task_id=task_id,binding=binding,worker=worker,reserved_tokens=tokens,dispatch_enabled=False)
        return result

    def claim(self,principal,project,task_id,*,binding):
        _identifier(task_id,"task_id")
        if not isinstance(binding,str):
            raise ValueError("execution binding required")
        with self._tx(read_only=False) as conn:
            result=self._claim_in_transaction(conn,principal,project,task_id,binding)
        return result

    def claim_next(self,principal,project,task_ids):
        """Select at most one existing admission from an explicit ordered cohort.

        No global queue, new consent, inference, or retry. All reads and the
        claim insert share the same serializable transaction.
        """
        return self._claim_next(principal,project,self._cohort_ids(task_ids))

    def _cohort_ids(self,task_ids):
        if not self._require_project_claim_fence:
            raise ValueError("claim-next requires project claim fence")
        if type(task_ids) is not list or not 1<=len(task_ids)<=MAX_CLAIM_COHORT:
            raise ValueError("bounded ordered task cohort required")
        ids=tuple(_identifier(ident,"task_id") for ident in task_ids)
        if len(set(ids))!=len(ids):
            raise ValueError("duplicate task identifier")
        return ids

    def claim_batch(self,principal,project,task_ids,*,max_rounds,interval_ms,stop=None):
        """Bounded idle-only polling under one server-owned supervision guard.

        Every round is a fresh authorized write transaction. Never retry a
        failure or an uncertain claim; a successful claim terminates the batch.
        """
        result=self._claim_bounded_run(principal,project,task_ids,max_rounds=max_rounds,
            interval_ms=interval_ms,max_batches=1,cooldown_ms=100,stop=stop)
        # Preserve the original single-batch route contract.
        result.pop("batches")
        if result["state"]=="batch_limit":
            result["state"]="poll_limit"
        return result

    def claim_supervised(self,principal,project,task_ids,*,max_rounds,interval_ms,max_batches,cooldown_ms,stop=None):
        """Hold the same native guard across a bounded run, including cooldown."""
        return self._claim_bounded_run(principal,project,task_ids,max_rounds=max_rounds,
            interval_ms=interval_ms,max_batches=max_batches,cooldown_ms=cooldown_ms,stop=stop)

    def _claim_bounded_run(self,principal,project,task_ids,*,max_rounds,interval_ms,max_batches,cooldown_ms,stop):
        ids=self._cohort_ids(task_ids)
        if (type(max_batches) is not int or not 1<=max_batches<=MAX_CLAIM_SUPERVISION_BATCHES
                or type(cooldown_ms) is not int or not 100<=cooldown_ms<=MAX_CLAIM_SUPERVISION_COOLDOWN_MS
                or type(max_rounds) is not int or not 1<=max_rounds<=MAX_CLAIM_BATCH_ROUNDS
                or type(interval_ms) is not int or not 100<=interval_ms<=MAX_CLAIM_BATCH_INTERVAL_MS
                or (stop is not None and not isinstance(stop,Event))):
            raise ValueError("invalid bounded claim batch")
        stop=Event() if stop is None else stop
        deadline=monotonic()+CLAIM_BATCH_START_WINDOW_SECONDS

        def active():
            if stop.is_set() or monotonic()>=deadline:
                raise Conflict("claim batch stopped; inspect current state")

        active()
        if self._lease_fence is not None:
            total_rounds=0
            for batch in range(1,max_batches+1):
                for round_index in range(1,max_rounds+1):
                    active()
                    result=self._claim_next(principal,project,ids,lease_check=active)
                    total_rounds+=1
                    if result["state"]=="claim_acquired":
                        return dict(result,rounds=total_rounds,batches=batch)
                    if result["state"]!="idle":
                        raise IntegrityError("invalid claim batch state")
                    active()
                    if round_index<max_rounds:
                        stop.wait(interval_ms/1000)
                if batch<max_batches:
                    stop.wait(cooldown_ms/1000)
            return dict(state="batch_limit",claim=None,dispatch_enabled=False,
                        rounds=total_rounds,batches=max_batches)
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="task.execution.claim")
            authorize_project(conn,principal,project,operation="task.read")
            if _subject(conn,principal.tenant_id,project,principal.user_id)[1]!="service":
                raise AccessDenied("service worker required")
            _acquire_project_supervision_lock(conn,principal,project)
            def check():
                try:
                    if conn.execute("SELECT 1").fetchone()!=(1,):
                        raise ProjectSupervisorGuardLost()
                except Exception:
                    raise ProjectSupervisorGuardLost() from None
            def before_write():
                active()
                check()
            total_rounds=0
            for batch in range(1,max_batches+1):
                for round_index in range(1,max_rounds+1):
                    before_write()
                    result=self._claim_next(principal,project,ids,supervision_check=before_write)
                    check()
                    total_rounds+=1
                    if result["state"]=="claim_acquired":
                        return dict(result,rounds=total_rounds,batches=batch)
                    if result["state"]!="idle":
                        raise IntegrityError("invalid claim batch state")
                    active()
                    if round_index<max_rounds:
                        stop.wait(interval_ms/1000)
                if batch<max_batches:
                    # Retain the *same* guard connection and deadline. A
                    # later batch is permitted only after complete idle evidence.
                    stop.wait(cooldown_ms/1000)
            return dict(state="batch_limit",claim=None,dispatch_enabled=False,
                        rounds=total_rounds,batches=max_batches)

    def _claim_next(self,principal,project,ids,*,supervision_check=None,lease_check=None):
        # Local import avoids the admission/attempt module dependency cycle.
        from .postgres_execution_attempts import PostgresExecutionAttempts, _claim, _clock
        with self._tx(read_only=False) as conn:
            authorize_project(conn,principal,project,operation="task.execution.claim")
            authorize_project(conn,principal,project,operation="task.read")
            key=(principal.tenant_id,project)
            if _subject(conn,*key,principal.user_id)[1]!="service":
                raise AccessDenied("service worker required")
            _acquire_project_poll_lock(conn,principal,project)
            if supervision_check is None:
                _acquire_project_supervision_lock(conn,principal,project)
            else:
                supervision_check()
            if self._lease_fence is not None:
                from .postgres_supervisor_lease_candidate import require_claim_lease
                if supervision_check is not None:
                    raise ValueError("isolated lease cannot share a separate connection guard")
                require_claim_lease(conn,principal,project,self._lease_fence)
            if project_claim_pending(conn,principal,project):
                raise ProjectClaimFenceConflict()
            selected=None
            for ident in ids:
                row=conn.execute("SELECT binding FROM uai_persistence.execution_admissions WHERE "+_TASK+
                    " AND worker=%s",(*key,ident,principal.user_id)).fetchone()
                if row is None:
                    continue  # no assigned admission; no identifier is returned
                item,_=self._intents._load(conn,principal,project,ident)
                try:
                    recorded=_claim(conn,key,ident)
                except NotFound:
                    if selected is None:
                        selected=(ident,row[0])
                    continue
                if recorded["worker"]!=principal.user_id:
                    raise IntegrityError("recorded claim assignment mismatch")
                observed=PostgresExecutionAttempts._recorded_execution(conn,key,ident,item,recorded,_clock(conn))
                if observed["status"]!="completed" or item["status"]!="approved":
                    raise Conflict("cohort requires operator inspection")
            if selected is None:
                return dict(state="idle",claim=None,dispatch_enabled=False)
            ident,binding=selected
            # Recompute exact current admission and repeat the fence in the
            # same write transaction, just like a known-ID claim.
            claim=self._claim_in_transaction(conn,principal,project,ident,binding,
                supervision_check=supervision_check,**({"lease_check":lease_check} if lease_check is not None else {}))
            return dict(state="claim_acquired",claim=claim,dispatch_enabled=False)

    def handoff(self,principal,project,task_id):
        """Read an eligible admission as its assigned worker without claiming it."""
        _identifier(task_id,"task_id")
        with self._tx(read_only=True) as conn:
            _,stored,tokens=self._claim_ready(conn,principal,project,task_id)
            return dict(task_id=task_id,binding=stored,reserved_tokens=tokens,dispatch_enabled=False)

    def _claim_ready(self,conn,principal,project,task_id,*,expected_binding=None):
        """Shared current checks; the write path must repeat them atomically."""
        authorize_project(conn,principal,project,operation="task.execution.claim")
        key=(principal.tenant_id,project)
        if _subject(conn,*key,principal.user_id)[1]!="service":
            raise AccessDenied("service worker required")
        row=conn.execute("""SELECT reviewer,worker,binding,deployment_binding,tokens
            FROM uai_persistence.execution_admissions WHERE """+_TASK,(*key,task_id)).fetchone()
        if row is None or row[1]!=principal.user_id:
            raise NotFound("admission unavailable")
        reviewer,worker,stored,deployment_binding,tokens=row
        item,deployment,actual,_,_=self._bound(conn,Principal(key[0],reviewer),project,task_id,worker)
        if ((expected_binding is not None and expected_binding!=stored) or actual!=stored
                or deployment["binding"]!=deployment_binding or tokens!=item["max_tokens"]):
            raise Conflict("execution admission changed")
        if conn.execute("SELECT 1 FROM uai_persistence.execution_claims WHERE "+_TASK,(*key,task_id)).fetchone():
            raise Conflict("task already claimed; no automatic replay")
        # Check only after all normal authorization and binding checks. The
        # predicate read shares this serializable transaction with the insert.
        if self._require_project_claim_fence and project_claim_pending(conn,principal,project):
            raise ProjectClaimFenceConflict()
        return key,stored,tokens

    def _claim_in_transaction(self,conn,principal,project,task_id,binding,*,guard_project_claim=False,supervision_check=None,lease_check=None):
        """Reuse the native task fence from a caller-owned serializable transaction."""
        if not isinstance(binding,str):
            raise ValueError("execution binding required")
        key,stored,tokens=self._claim_ready(conn,principal,project,task_id,expected_binding=binding)
        # The workflow caller has already read its project-wide predicate.
        # Its opt-in may strengthen this shared write path; it cannot disable
        # the direct service's configured guard. Read-only handoff never locks.
        if self._require_project_claim_fence or guard_project_claim:
            _acquire_project_poll_lock(conn,principal,project)
        if self._require_project_claim_fence:
            # Direct/cohort task writers cooperate with the supervisor-wide
            # guard. Workflow writes arrive through the scheduler's explicit
            # guard_project_claim flag, not this direct-store policy, so a
            # protected workflow run can still claim on its own fresh connection.
            if supervision_check is None:
                _acquire_project_supervision_lock(conn,principal,project)
            else:
                supervision_check()
        rotated=None
        fence=str(uuid4())
        if self._lease_fence is not None:
            from .postgres_supervisor_lease_candidate import require_claim_lease
            if supervision_check is not None:
                raise ValueError("isolated lease cannot share a separate connection guard")
            if lease_check is not None:
                lease_check()
            rotated=require_claim_lease(conn,principal,project,self._lease_fence,claim_id=fence)
            if lease_check is not None:
                lease_check()
        conn.execute("""INSERT INTO uai_persistence.execution_claims
            (tenant_id,project_id,task_id,worker,binding,claim_id,claimed_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s)""",(*key,task_id,principal.user_id,stored,fence,_now()))
        _audit(conn,key,principal.user_id,"execution.claim",task_id)
        result=dict(task_id=task_id,claim_id=fence,binding=stored,reserved_tokens=tokens,dispatch_enabled=False)
        if rotated is not None:
            # Trusted in-process receipt, never an HTTP field or journal token.
            result["private_lease_fence"]=rotated
        return result
