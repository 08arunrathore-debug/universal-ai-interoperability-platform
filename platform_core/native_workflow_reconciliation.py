"""Read-only local journal reconciliation with current native task evidence."""
from collections import Counter
import hashlib
import hmac
import json
import re

from .context_store import IntegrityError, NotFound
from .native_deployment import NativeDeployment
from .native_workflow_journal import NativeWorkflowJournal, scope_digest
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_execution_admission import _TASK
from .postgres_execution_attempts import _claim, _clock, _deadline, _attempt, _outcome
from .postgres_execution_outbox import PostgresExecutionOutbox
from .postgres_task_intents import PostgresTaskIntentStore
from .postgres_workflow_scheduler import PostgresWorkflowScheduler
from .postgres_workflow_worker import WorkflowWorkerPin
from .postgres_workload_api import _ServiceDatabase


def _assigned_claim(conn,key,actor,project,task,now):
    """Check actual claim even when a node is cancelled or dependency-blocked."""
    try:
        claim=_claim(conn,key,task)
    except NotFound:
        return None
    if claim["worker"]!=actor.user_id:
        raise IntegrityError("assigned claim mismatch")
    item,_=PostgresTaskIntentStore._load(conn,actor,project,task)
    deadline=_deadline(claim,item,now)
    attempt=_attempt(conn,key,task,claim,item,deadline)
    outcome=_outcome(conn,key,task,claim,attempt,deadline)
    state=outcome["status"] if outcome else (
        "expired" if now>=deadline else "started" if attempt else "claimed")
    # Never expose native identifiers; include them only in the review digest.
    return dict(state=state,claim_id=claim["claim_id"],binding=claim["binding"],
                attempt_id=attempt["attempt_id"] if attempt else None,
                action_binding=attempt["action_binding"] if attempt else None,
                outcome_binding=outcome["outcome_binding"] if outcome else None)


def _scope(deployment,pins,journal):
    if (type(deployment) is not NativeDeployment or set(deployment.databases)!={"execution","outbox"}
            or type(journal) is not NativeWorkflowJournal
            or type(pins) not in (tuple,list) or not 1<=len(pins)<=32
            or any(type(pin) is not WorkflowWorkerPin for pin in pins)):
        raise ValueError("dedicated deployment, journal and explicit pins required")
    pins=tuple(pins)
    actor,project=pins[0].principal,pins[0].project
    if (any(pin.principal!=actor or pin.project!=project for pin in pins)
            or len({pin.workflow_id for pin in pins})!=len(pins)):
        raise ValueError("one principal/project and unique pins required")
    return pins,scope_digest(deployment,pins)


def reconcile_workflow_run(deployment,pins,journal,run_id,*,require_project_claim_fence=False):
    """Observe present authorized evidence, not historical causality or permission."""
    if type(require_project_claim_fence) is not bool:
        raise ValueError("explicit project claim fence flag required")
    pins,digest=_scope(deployment,pins,journal)
    with journal.review(run_id,digest) as recorded:
        return _observe(deployment,pins,run_id,digest,recorded,
            require_project_claim_fence=require_project_claim_fence)


def acknowledge_workflow_review(deployment,pins,journal,run_id,*,expected_review_digest,confirmed=False,
                                require_project_claim_fence=False):
    """Re-read evidence then atomically attest the matching local observation."""
    if type(require_project_claim_fence) is not bool:
        raise ValueError("explicit project claim fence flag required")
    if (confirmed is not True or type(expected_review_digest) is not str
            or not re.fullmatch(r"[a-f0-9]{64}",expected_review_digest)):
        raise ValueError("explicit inspected review digest required")
    pins,digest=_scope(deployment,pins,journal)
    with journal.review(run_id,digest) as recorded:
        if recorded["version"]<2:
            raise RuntimeError("upgrade journal before recording review receipts")
        if recorded["acknowledged"] or recorded["state"] not in (
                "started","claim_acquired","inspection_required","failed"):
            raise RuntimeError("matching unreviewed run required")
        report=_observe(deployment,pins,run_id,digest,recorded,
            require_project_claim_fence=require_project_claim_fence)
        if not hmac.compare_digest(report["review_digest"],expected_review_digest):
            raise RuntimeError("review evidence changed; inspect again")
        if any(report["assigned_claim_states"].get(state,0) for state in ("claimed","started","expired")):
            raise RuntimeError("nonterminal claims require native operator resolution")
        if report.get("project_claim_pending"):
            raise RuntimeError("project worker has an unresolved claim; inspect current state")
        receipt=journal._commit_review(run_id,digest,recorded["state"],report["review_digest"],
                                       report["execution_as_of"])
        return dict(receipt=receipt,authority="host_local_operator_attestation",
                    historical_outcome_changed=False,dispatch_enabled=False)


def preflight_workflow_scope(deployment,pins,journal,*,require_project_claim_fence=False):
    """Inspect current operational gates without reserving a run or claiming work."""
    if type(require_project_claim_fence) is not bool:
        raise ValueError("explicit project claim fence flag required")
    pins,_=_scope(deployment,pins,journal)
    with journal.preflight() as history:
        report=dict(journal_version=history["version"],pending_review=history["pending_review"],
                    authority="current_observation_not_launch_authorization",
                    dispatch_enabled=False,run_started=False)
        if history["pending_review"]:
            return dict(report,preflight_passed=False,blockers=["pending_journal_review"],
                        native_evidence_checked=False)
        if require_project_claim_fence and history["version"]<4:
            return dict(report,preflight_passed=False,blockers=["journal_policy_upgrade_required"],
                        native_evidence_checked=False)
        evidence,blockers=_native_preflight(deployment,pins,require_project_claim_fence=require_project_claim_fence)
        return dict(report,**evidence,preflight_passed=not blockers,blockers=blockers,
                    native_evidence_checked=True)


def _native_preflight(deployment,pins,*,require_project_claim_fence=False):
    """Shared native observation; caller is responsible for the local journal lock."""
    evidence,graphs,tasks,events=_collect(deployment,pins,inspect_barriers=True,
        require_project_claim_fence=require_project_claim_fence)
    blockers=[]
    if any(item["scheduling_closed"] for item in evidence["workflows"]):
        blockers.append("workflow_scheduling_closed")
    if evidence["inspection_required_workflows"]:
        blockers.append("native_claim_inspection_required")
    if evidence.get("project_claim_pending"):
        blockers.append("project_worker_claim_pending")
    # Bind exact observations, not volatile observation timestamps or raw identifiers.
    binding=["native-workflow-preflight-v1",scope_digest(deployment,pins),graphs,tasks,events,blockers]
    # Preserve the legacy digest contract; a strict scope observation cannot
    # be silently substituted for an older pin-only observation.
    if require_project_claim_fence:
        binding.extend(["project-worker-claim-fence-v1",evidence["project_claim_pending"]])
    evidence["preflight_digest"]=hashlib.sha256(json.dumps(binding,
        sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
    return evidence,blockers


def _observe(deployment,pins,run_id,digest,recorded,*,require_project_claim_fence=False):
    # A recorded launch policy or project conflict requires present project
    # evidence even if the current launcher configuration omits the fence.
    require_project_claim_fence=(require_project_claim_fence
        or recorded.get("project_claim_fence_required",False)
        or recorded.get("failure_blocker") in ("project_worker_claim_pending","project_worker_claim_contended",
            "project_supervisor_contended","project_supervisor_guard_lost"))
    evidence,graph_evidence,task_evidence,events=_collect(deployment,pins,
        require_project_claim_fence=require_project_claim_fence)
    completed=all(graph["completed"] for graph in evidence["workflows"])
    local=recorded["state"]
    comparison=("completion_observed" if completed else "completion_not_observed") if local=="completed" else (
        ("assigned_claim_observed" if evidence["assigned_claim_states"] else "assigned_claim_not_observed")
        if local in ("claim_acquired","inspection_required") else "current_evidence_only")
    # Scope, record state and exact current native observations; omit volatile clock
    # values so unchanged evidence can be reviewed by a separate invocation.
    binding=["native-workflow-review-v1",run_id,digest,local,
        recorded["acknowledged"],graph_evidence,task_evidence,events]
    # Preserve the digest contract for old runs, including migrated v2 history.
    if recorded.get("startup_receipt") is not None:
        binding.extend(["startup-receipt-v1",recorded["startup_receipt"]])
    # Bind a recorded runtime blocker without changing legacy review digests.
    if "failure_blocker" in recorded:
        binding.extend(["runtime-failure-blocker-v1",recorded["failure_blocker"]])
    if recorded.get("project_claim_fence_required"):
        binding.extend(["recorded-project-claim-fence-v1",True])
    # Bind the opt-in scope and its redacted predicate, not other task identities.
    if require_project_claim_fence:
        binding.extend(["project-worker-claim-fence-v1",evidence["project_claim_pending"]])
    review_digest=hashlib.sha256(json.dumps(binding,
        sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
    return dict(run_id=run_id,review_digest=review_digest,journal_state=local,journal_acknowledged=recorded["acknowledged"],
        comparison=comparison,**evidence,authority="current_native_records_not_run_attribution",
        operator_review_required=True,dispatch_enabled=False,acknowledgement_performed=False,
        **({"failure_blocker":recorded["failure_blocker"]} if "failure_blocker" in recorded else {}),
        **({"project_claim_fence_required":True} if recorded.get("project_claim_fence_required") else {}),
        **({"startup_receipt":recorded["startup_receipt"]} if "startup_receipt" in recorded else {}))


def _collect(deployment,pins,*,inspect_barriers=False,require_project_claim_fence=False):
    actor,project=pins[0].principal,pins[0].project
    deployment.verify_runtime()
    execution=_ServiceDatabase(deployment.runtime_database("execution"),actor)
    outbox=PostgresExecutionOutbox(_ServiceDatabase(deployment.runtime_database("outbox"),actor))
    key=(actor.tenant_id,project)
    graphs=[]
    task_evidence={}
    graph_evidence=[]
    assigned=set()
    claims=Counter()
    barriers=0
    with PostgresContextStore(execution)._transaction(read_only=True) as conn:
        authorize_project(conn,actor,project,operation="task.outbox.deliver")
        now=_clock(conn)
        as_of=now.isoformat()
        for index,pin in enumerate(pins,1):
            graph=PostgresWorkflowScheduler._graph(conn,actor,project,pin.workflow_id,pin.expected_digest,
                operation="task.execution.claim",subject="service",allow_closed=True)
            if inspect_barriers and PostgresWorkflowScheduler._worker_barrier(conn,actor,project,graph) is not None:
                barriers+=1
            graph_evidence.append([pin.workflow_id,graph["scheduling_closed"],graph["tasks"]])
            counts=Counter(node["status"] for node in graph["tasks"])
            graphs.append(dict(pin_index=index,task_count=len(graph["tasks"]),
                task_states=dict(sorted(counts.items())),scheduling_closed=graph["scheduling_closed"],
                completed=all(node["status"]=="completed" for node in graph["tasks"])))
            for node in graph["tasks"]:
                task=node["task_id"]
                if task in task_evidence:
                    continue
                row=conn.execute("SELECT worker FROM uai_persistence.execution_admissions WHERE "+_TASK,
                    (*key,task)).fetchone()
                owned=row is not None and row[0]==actor.user_id
                task_evidence[task]=dict(admission_worker=row[0] if row else None,claim=None)
                if owned:
                    assigned.add(task)
                    claim=_assigned_claim(conn,key,actor,project,task,now)
                    task_evidence[task]["claim"]=claim
                    if claim is not None:
                        claims[claim["state"]]+=1
        # All graph/service checks precede this broader, identifier-free read.
        if require_project_claim_fence:
            project_pending=PostgresWorkflowScheduler._project_claim_pending(conn,actor,project)
    # Outbox role has separate read permissions. A missing/inaccessible
    # notification or other error fails the whole report; no partial success.
    events=[]
    checked=0
    if assigned:
        events=outbox.admission_events(actor,project,sorted(assigned))
        checked=len(events)
        if checked!=len(assigned):
            raise IntegrityError("admission notification inventory mismatch")
    evidence=dict(execution_as_of=as_of,workflows=graphs,unique_tasks=len(task_evidence),
        assigned_admissions=len(assigned),assigned_claim_states=dict(sorted(claims.items())),
        admission_notifications_verified=checked,
        unresolved_assigned_claims=sum(claims[state] for state in ("claimed","started","expired","unknown")))
    if inspect_barriers:
        evidence["inspection_required_workflows"]=barriers
    if require_project_claim_fence:
        evidence["project_claim_pending"]=project_pending
    return evidence,graph_evidence,task_evidence,events
