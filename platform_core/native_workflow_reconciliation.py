"""Read-only local journal reconciliation with current native task evidence."""
from collections import Counter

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
    return outcome["status"] if outcome else (
        "expired" if now>=deadline else "started" if attempt else "claimed")


def reconcile_workflow_run(deployment,pins,journal,run_id):
    """Observe present authorized evidence, not historical causality or permission."""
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
    # No DB connection until the exact local run scope matches and the
    # cooperating journal lock is acquired. It is not a global DB lock.
    with journal.review(run_id,scope_digest(deployment,pins)) as recorded:
        deployment.verify_runtime()
        execution=_ServiceDatabase(deployment.runtime_database("execution"),actor)
        outbox=PostgresExecutionOutbox(_ServiceDatabase(deployment.runtime_database("outbox"),actor))
        key=(actor.tenant_id,project)
        graphs=[]
        task_evidence={}
        assigned=set()
        claims=Counter()
        with PostgresContextStore(execution)._transaction(read_only=True) as conn:
            authorize_project(conn,actor,project,operation="task.outbox.deliver")
            now=_clock(conn)
            as_of=now.isoformat()
            for index,pin in enumerate(pins,1):
                graph=PostgresWorkflowScheduler._graph(conn,actor,project,pin.workflow_id,pin.expected_digest,
                    operation="task.execution.claim",subject="service",allow_closed=True)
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
                    task_evidence[task]=owned
                    if owned:
                        assigned.add(task)
                        state=_assigned_claim(conn,key,actor,project,task,now)
                        if state is not None:
                            claims[state]+=1
        # Outbox role has separate read permissions. A missing/inaccessible
        # notification or other error fails the whole report; no partial success.
        checked=0
        if assigned:
            checked=len(outbox.admission_events(actor,project,sorted(assigned)))
            if checked!=len(assigned):
                raise IntegrityError("admission notification inventory mismatch")
        completed=all(graph["completed"] for graph in graphs)
        local=recorded["state"]
        comparison=("completion_observed" if completed else "completion_not_observed") if local=="completed" else (
            ("assigned_claim_observed" if claims else "assigned_claim_not_observed")
            if local in ("claim_acquired","inspection_required") else "current_evidence_only")
        return dict(run_id=run_id,journal_state=local,journal_acknowledged=recorded["acknowledged"],
            comparison=comparison,execution_as_of=as_of,workflows=graphs,unique_tasks=len(task_evidence),
            assigned_admissions=len(assigned),assigned_claim_states=dict(sorted(claims.items())),
            admission_notifications_verified=checked,
            unresolved_assigned_claims=sum(claims[state] for state in ("claimed","started","expired","unknown")),
            authority="current_native_records_not_run_attribution",operator_review_required=True,
            dispatch_enabled=False,acknowledgement_performed=False)
