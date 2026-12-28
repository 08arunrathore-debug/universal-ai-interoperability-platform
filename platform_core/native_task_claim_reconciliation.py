"""Evidence-bound review of a local bounded task poll; no native writes."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import hmac
import json
import re

from .context_store import AccessDenied, Principal, _identifier
from .native_deployment import NativeDeployment
from .native_task_claim_journal import NativeTaskClaimJournal, _hex, _REVIEWABLE
from .postgres_api import _HumanDatabase
from .postgres_authorization import authorize_project
from .postgres_execution_admission import (MAX_CLAIM_COHORT, MAX_CLAIM_BATCH_ROUNDS,
    MAX_CLAIM_BATCH_INTERVAL_MS, MAX_CLAIM_SUPERVISION_BATCHES,
    MAX_CLAIM_SUPERVISION_COOLDOWN_MS, _TASK, project_claim_pending)
from .postgres_execution_attempts import PostgresExecutionAttempts, _claim, _clock
from .postgres_knowledge_authorization import _subject


def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()


def poll_scope_digest(url,ids,rounds,interval):
    return _digest(["native-task-poll-v1",url,ids,rounds,float(interval)])


def guarded_batch_interval_ms(rounds,interval):
    """Validate the server's strict bounded integer-millisecond contract."""
    if (type(rounds) is not int or not 1<=rounds<=MAX_CLAIM_BATCH_ROUNDS
            or type(interval) not in (int,float) or not 0.1<=interval<=MAX_CLAIM_BATCH_INTERVAL_MS/1000):
        raise ValueError("bounded guarded batch configuration required")
    millis=round(interval*1000)
    if interval!=millis/1000:
        raise ValueError("exact millisecond interval required")
    return millis


def guarded_run_cooldown_ms(batches,cooldown):
    if (type(batches) is not int or not 1<=batches<=MAX_CLAIM_SUPERVISION_BATCHES
            or type(cooldown) not in (int,float) or not 0.1<=cooldown<=MAX_CLAIM_SUPERVISION_COOLDOWN_MS/1000):
        raise ValueError("bounded guarded supervision configuration required")
    millis=round(cooldown*1000)
    if cooldown!=millis/1000:
        raise ValueError("exact millisecond cooldown required")
    return millis


def supervised_poll_scope_digest(url,ids,rounds,interval,batches,cooldown):
    return _digest(["native-task-poll-supervised-v1",url,ids,rounds,
        guarded_batch_interval_ms(rounds,interval),batches,guarded_run_cooldown_ms(batches,cooldown)])


def task_poll_url(port,project,server_guarded_batch,server_guarded_run=False):
    route="claim-supervised" if server_guarded_run else "claim-batch" if server_guarded_batch else "claim-next"
    return f"https://127.0.0.1:{port}/v1/projects/{project}/execution/{route}"


@dataclass(frozen=True)
class TaskPollReviewPin:
    """Credential-free configuration fingerprints supplied to the polling client."""
    poll_digest: str
    digest: str

    def __post_init__(self):
        if not _hex(self.poll_digest,64) or not _hex(self.digest,64):
            raise ValueError("explicit poll and native review fingerprints required")


@dataclass(frozen=True)
class TaskPollReviewScope:
    """Trusted host pin, not proof the HTTP listener served this database/worker."""
    deployment: NativeDeployment
    worker: Principal
    port: int
    project: str
    task_ids: tuple
    max_rounds: int
    interval_seconds: float
    server_guarded_batch: bool=False
    server_guarded_run: bool=False
    max_batches: int|None=None
    batch_interval_seconds: float|None=None

    def __post_init__(self):
        if (type(self.deployment) is not NativeDeployment or set(self.deployment.databases)!={"attempt"}
                or type(self.worker) is not Principal or type(self.port) is not int or not 1024<=self.port<=65535
                or type(self.project) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}",self.project)
                or type(self.task_ids) is not tuple or not 1<=len(self.task_ids)<=MAX_CLAIM_COHORT
                or type(self.max_rounds) is not int or not 1<=self.max_rounds<=60
                or type(self.interval_seconds) not in (int,float) or not 0.1<=self.interval_seconds<=60
                or type(self.server_guarded_batch) is not bool or type(self.server_guarded_run) is not bool
                or (self.server_guarded_run and self.server_guarded_batch)
                or (not self.server_guarded_run and (self.max_batches is not None or self.batch_interval_seconds is not None))):
            raise ValueError("explicit restricted review deployment and native poll scope required")
        if self.server_guarded_batch or self.server_guarded_run:
            guarded_batch_interval_ms(self.max_rounds,self.interval_seconds)
        if self.server_guarded_run:
            guarded_run_cooldown_ms(self.max_batches,self.batch_interval_seconds)
        for value in (self.worker.tenant_id,self.worker.user_id,*self.task_ids):
            _identifier(value,"review scope identifier")
        if len(set(self.task_ids))!=len(self.task_ids):
            raise ValueError("unique task IDs required")

    @property
    def poll_digest(self):
        url=task_poll_url(self.port,self.project,self.server_guarded_batch,self.server_guarded_run)
        if self.server_guarded_run:
            return supervised_poll_scope_digest(url,self.task_ids,self.max_rounds,self.interval_seconds,
                self.max_batches,self.batch_interval_seconds)
        return poll_scope_digest(url,self.task_ids,self.max_rounds,self.interval_seconds)

    @property
    def digest(self):
        deployment=self.deployment
        target=deployment.runtime_database("attempt").target
        return _digest(["native-task-poll-review-v2",self.poll_digest,self.worker.tenant_id,self.worker.user_id,
            deployment.endpoint.host,deployment.endpoint.port,target.database,target.role,
            deployment.schema_version,deployment.recovery_activation])


    @property
    def pin(self):
        return TaskPollReviewPin(self.poll_digest,self.digest)


def _validate(scope,journal,reviewer):
    if (type(scope) is not TaskPollReviewScope or type(journal) is not NativeTaskClaimJournal
            or type(reviewer) is not Principal or reviewer.tenant_id!=scope.worker.tenant_id
            or reviewer==scope.worker):
        raise ValueError("exact pinned scope and separate human reviewer required")
    _identifier(reviewer.user_id,"reviewer")


def _observe(scope,reviewer,record):
    if scope.server_guarded_run and record["max_rounds"]!=scope.max_rounds*scope.max_batches:
        raise RuntimeError("journal limit does not match supervised scope")
    deployment=scope.deployment
    deployment.verify_runtime()
    store=PostgresExecutionAttempts(_HumanDatabase(deployment.runtime_database("attempt"),reviewer))
    key=(reviewer.tenant_id,scope.project)
    states=Counter()
    evidence=[]
    assigned=0
    with store._tx(read_only=True) as conn:
        authorize_project(conn,reviewer,scope.project,operation="task.read")
        authorize_project(conn,reviewer,scope.project,operation="task.execution.recover")
        if _subject(conn,*key,reviewer.user_id)[1]!="human":
            raise AccessDenied("human review operator required")
        now=_clock(conn)
        for task in scope.task_ids:
            # Reuse full historical intent/admission/attempt/outcome integrity
            # and current visibility checks, including orphan detection.
            item,_=store._admission._intents._load(conn,reviewer,scope.project,task)
            row=store._inventory_row(conn,reviewer,scope.project,task,now)
            admission=conn.execute("SELECT reviewer,worker,binding,deployment_binding,tokens,created_at FROM uai_persistence.execution_admissions WHERE "+_TASK,
                                   (*key,task)).fetchone()
            execution=None
            if row["execution_status"] not in ("not_admitted","admitted"):
                claim=_claim(conn,key,task)
                observed=store._recorded_execution(conn,key,task,item,claim,now)
                execution=[claim,observed["status"],observed["deadline"],
                    observed["attempt"]["action_binding"] if observed["attempt"] else None,
                    observed["outcome"]["outcome_binding"] if observed["outcome"] else None]
            if admission and admission[1]==scope.worker.user_id:
                assigned+=1
                states[row["execution_status"]]+=1
            # Exact evidence stays internal; result bodies never enter the digest.
            evidence.append([task,item["binding"],item["revision"],item["status"],admission,execution])
        pending=project_claim_pending(conn,scope.worker,scope.project)
    # Clock-only changes are excluded; a deadline-induced state change isn't.
    digest=_digest(["native-task-poll-current-review-v1",record,reviewer.user_id,evidence,pending])
    unresolved=sum(states.get(key,0) for key in ("claimed","started","expired"))
    observed_claims=sum(states.get(key,0) for key in ("claimed","started","expired","completed","unknown"))
    report=dict(run_id=record["run_id"],journal_state=record["state"],journal_acknowledged=record["acknowledged_at"] is not None,
        review_digest=digest,execution_as_of=now.isoformat(),cohort_count=len(evidence),
        assigned_admissions=assigned,assigned_states=dict(sorted(states.items())),unresolved_assigned_claims=unresolved,
        project_claim_pending=pending,comparison="assigned_claim_observed" if observed_claims else "assigned_claim_not_observed",
        authority="current_native_records_not_run_attribution",operator_review_required=True,dispatch_enabled=False,
        acknowledgement_performed=False)
    if scope.server_guarded_batch or scope.server_guarded_run:
        # A journal is a local observation, not server-side attribution.
        # An uncertain response cannot establish the actual executed count.
        report.update(journal_rounds=record["rounds"],journal_rounds_authority=(
            "unobserved" if record["state"]=="started" else
            "upper_bound" if record["state"]=="inspection_required" else "local_response_observation"))
    return report


def reconcile_task_poll(scope,journal,run_id,reviewer):
    _validate(scope,journal,reviewer)
    with journal.review(run_id,scope.digest) as record:
        return _observe(scope,reviewer,record)


def acknowledge_task_poll(scope,journal,run_id,reviewer,*,expected_review_digest,confirmed=False):
    _validate(scope,journal,reviewer)
    if confirmed is not True or not _hex(expected_review_digest,64):
        raise ValueError("explicit inspected review digest required")
    with journal.review(run_id,scope.digest) as record:
        if record["acknowledged_at"] is not None or record["state"] not in _REVIEWABLE:
            raise RuntimeError("matching unreviewed task poll run required")
        report=_observe(scope,reviewer,record)
        if not hmac.compare_digest(report["review_digest"],expected_review_digest):
            raise RuntimeError("review evidence changed; inspect again")
        if report["unresolved_assigned_claims"] or report["project_claim_pending"]:
            raise RuntimeError("nonterminal claims require native operator resolution")
        if record["state"]=="claim_acquired" and report["comparison"]!="assigned_claim_observed":
            raise RuntimeError("recorded acquisition has no matching assigned claim evidence")
        receipt=journal._commit_review(record,report["review_digest"],report["execution_as_of"])
        return dict(receipt=receipt,authority="host_local_operator_attestation",
                    historical_outcome_changed=False,dispatch_enabled=False)
