"""Consent-bound native workflow scheduling using task-global durable fences.

No provider invocation, new schema, or automatic execution. The
existing execution role performs graph validation and reservation in the
same serializable transaction. A workflow identity never grants task access.
"""
from contextlib import contextmanager
import hashlib
import json
import re

from .context_store import AccessDenied, Conflict, NotFound, Principal, _identifier
from .postgres_authorization import authorize_context, authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_document_store import _digest
from .postgres_execution_admission import PostgresExecutionAdmission, ProjectClaimFenceConflict, _TASK, _audit, project_claim_pending
from .postgres_execution_attempts import _claim
from .postgres_knowledge_authorization import _subject
from .postgres_execution_outbox import PostgresExecutionOutbox
from .postgres_persistence import PostgresDatabase
from .postgres_task_intents import PostgresTaskIntentStore
from .postgres_workflow_planner import PostgresWorkflowPlanner
from .postgres_workflow_registry import PostgresWorkflowRegistry, WORKFLOW_SUMMARY, workflow_closed


def _schedule_binding(actor, project, workflow_id, digest, task, worker, native_binding):
    return _digest(json.dumps(["uai.workflow.schedule.v1",actor.tenant_id,project,workflow_id,
        digest,task,actor.user_id,worker,native_binding],separators=(",",":")).encode("utf-8"))


class PinnedClaimFenceConflict(Conflict):
    """A revalidated exact cohort contains a claim requiring inspection."""
    def __init__(self):
        super().__init__("workflow worker has an unresolved claim in pinned scope; inspect current state")


class ProjectSupervisorContention(Conflict):
    """Another cooperating bounded supervisor holds this project/worker guard."""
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


class PostgresWorkflowScheduler:
    """Select and reserve one ready task, then claim via the native task fence."""

    def __init__(self, database, *, outbox_database=None, require_project_claim_fence=False):
        if type(require_project_claim_fence) is not bool:
            raise ValueError("explicit project claim fence flag required")
        if outbox_database is not None and (
                not isinstance(database,PostgresDatabase)
                or not isinstance(outbox_database,PostgresDatabase)
                or database.target.database != outbox_database.target.database
                or database.target.role == outbox_database.target.role):
            raise ValueError("separate native execution and outbox roles required")
        self._outbox = None if outbox_database is None else PostgresExecutionOutbox(outbox_database)
        self._require_project_claim_fence = require_project_claim_fence
        self._admission = PostgresExecutionAdmission(database)
        self._tx = PostgresContextStore(database)._transaction

    @contextmanager
    def supervision_guard(self,worker,project,pins):
        """Hold a distinct read-only transaction lock for a bounded supervisor.

        Current graph authorization precedes acquisition. The guard is not
        a claim token: every actual worker step uses fresh native transactions.
        """
        if not self._require_project_claim_fence or self._outbox is None:
            raise ValueError("guarded native workflow scheduler required")
        if type(pins) is not tuple or not pins:
            raise ValueError("explicit workflow pins required")
        cohort=self._validate_cohort(pins[0][0],pins[0][1],pins)
        with self._tx(read_only=True) as conn:
            self._cohort_graphs(conn,worker,project,cohort)
            authorize_project(conn,worker,project,operation="task.outbox.deliver")
            row=conn.execute("SELECT pg_catalog.pg_try_advisory_xact_lock(%s::bigint)",
                (_supervision_lock_key(worker,project),)).fetchone()
            if row is None or len(row)!=1 or type(row[0]) is not bool:
                raise ProjectSupervisorGuardLost()
            if not row[0]:
                raise ProjectSupervisorContention()
            def check():
                try:
                    if conn.execute("SELECT 1").fetchone()!=(1,):
                        raise ProjectSupervisorGuardLost()
                except Exception:
                    raise ProjectSupervisorGuardLost() from None
            yield check

    @staticmethod
    def _graph(conn, actor, project, workflow_id, digest, *, operation, subject, allow_closed=False):
        _identifier(workflow_id, "workflow_id")
        authorize_project(conn, actor, project, operation=operation)
        authorize_project(conn, actor, project, operation="task.read")
        authorize_context(conn, actor, project, workflow_id)
        key = (actor.tenant_id, project)
        if _subject(conn,*key,actor.user_id)[1] != subject:
            raise AccessDenied("eligible scheduling principal required")
        row = conn.execute("""SELECT author,summary,content FROM uai_persistence.context_revisions
            WHERE tenant_id=%s AND project_id=%s AND context_id=%s AND version=%s""",
            (*key,workflow_id,1)).fetchone()
        if row is None or row[1] != WORKFLOW_SUMMARY:
            raise NotFound("workflow identity unavailable")
        owner = Principal(key[0],row[0])
        if _subject(conn,*key,owner.user_id)[1] != "human":
            raise AccessDenied("workflow owner unavailable")
        graph, items = PostgresWorkflowPlanner._evaluate(conn,owner,project,workflow_id,
            version=1,expected_digest=digest)
        PostgresWorkflowRegistry._membership(conn,owner,project,json.loads(row[2]),items)
        closed=workflow_closed(conn,owner,project,workflow_id,digest)
        if closed and not allow_closed:
            raise Conflict("workflow scheduling is closed")
        # Do not use owner's privileges to reveal inaccessible task status or choose
        # a task hidden from the acting reviewer/worker.
        for node in graph["tasks"]:
            PostgresTaskIntentStore._load(conn,actor,project,node["task_id"])
        return dict(graph,scheduling_closed=closed)

    def _candidate(self,conn,reviewer,project,workflow_id,digest,worker):
        graph = self._graph(conn,reviewer,project,workflow_id,digest,
            operation="task.execution.approve",subject="human")
        if not graph["ready"]:
            raise Conflict("no workflow task currently ready for admission")
        task = graph["ready"][0]  # canonical topological order, then task ID
        worker_actor = Principal(reviewer.tenant_id,worker)
        authorize_context(conn,worker_actor,project,workflow_id)
        for node in graph["tasks"]:
            PostgresTaskIntentStore._load(conn,worker_actor,project,node["task_id"])
        bound = self._admission._bound(conn,reviewer,project,task,worker)
        item, deployment, binding, limit, used = bound
        if used+item["max_tokens"] > limit:
            raise Conflict("cumulative output-token allowance exhausted")
        result = dict(workflow_id=workflow_id,content_hash=digest,task_id=task,
            worker=worker,agent_id=item["target_agent"],requested_output_tokens=item["max_tokens"],
            remaining_output_tokens=limit-used,execution_binding=binding,
            schedule_binding=_schedule_binding(reviewer,project,workflow_id,digest,task,worker,binding),
            dispatch_enabled=False)
        return result,bound

    def preview(self,reviewer,project,workflow_id,worker,*,expected_digest):
        _identifier(worker,"worker")
        with self._tx(read_only=True) as conn:
            result,_ = self._candidate(conn,reviewer,project,workflow_id,expected_digest,worker)
        return result

    def approve(self,reviewer,project,workflow_id,worker,*,expected_digest,schedule_binding,consent):
        _identifier(worker,"worker")
        if consent is not True or type(schedule_binding) is not str:
            raise ValueError("explicit workflow scheduling consent required")
        with self._tx(read_only=False) as conn:
            result,bound = self._candidate(conn,reviewer,project,workflow_id,expected_digest,worker)
            if result["schedule_binding"] != schedule_binding:
                raise Conflict("workflow scheduling candidate changed")
            admitted = self._admission._approve_bound(conn,reviewer,project,result["task_id"],
                worker,result["execution_binding"],bound)
            _audit(conn,(reviewer.tenant_id,project),reviewer.user_id,"workflow.admit",workflow_id)
            result = dict(admitted,workflow_id=workflow_id,content_hash=expected_digest,
                          schedule_binding=schedule_binding)
        return result

    @staticmethod
    def _validate_cohort(workflow_id,digest,cohort):
        """Trusted host's bounded, exact ordered pins; never discover extra graphs."""
        if cohort is None:
            return ((workflow_id,digest),)
        if (type(cohort) is not tuple or not 1<=len(cohort)<=32
                or any(type(pin) is not tuple or len(pin)!=2 or type(pin[0]) is not str
                       or type(pin[1]) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}",pin[1])
                       for pin in cohort)
                or (workflow_id,digest) not in cohort
                or len({pin[0] for pin in cohort})!=len(cohort)):
            raise ValueError("exact unique workflow cohort pins required")
        for key,_ in cohort:
            _identifier(key,"workflow_id")
        return cohort

    def _cohort_graphs(self,conn,worker,project,pins):
        return [(key,digest,self._graph(conn,worker,project,key,digest,
                operation="task.execution.claim",subject="service")) for key,digest in pins]

    @staticmethod
    def _project_claim_pending(conn,worker,project):
        """Only after current graph/service authorization; never expose other task IDs.

        A durable claim without a matching terminal outcome blocks this worker
        in this project, regardless of pin set. Expiry alone is not terminal.
        """
        return project_claim_pending(conn,worker,project)

    def _check_project_claim_fence(self,conn,worker,project):
        if self._require_project_claim_fence and self._project_claim_pending(conn,worker,project):
            raise ProjectClaimFenceConflict()

    def claim(self,worker,project,workflow_id,task_id,*,expected_digest,binding,_outbox_poll=False,
              _single_inflight=False,_cohort=None):
        _identifier(task_id,"task_id")
        if type(binding) is not str:
            raise ValueError("native execution binding required")
        if _cohort is not None and (not _single_inflight or not _outbox_poll):
            raise ValueError("cohort requires guarded native worker polling")
        pins=self._validate_cohort(workflow_id,expected_digest,_cohort)
        with self._tx(read_only=False) as conn:
            graphs=self._cohort_graphs(conn,worker,project,pins)
            graph=next(graph for key,_,graph in graphs if key==workflow_id)
            if _outbox_poll:
                authorize_project(conn,worker,project,operation="task.outbox.deliver")
            if _single_inflight:
                for _,_,member in graphs:
                    if self._worker_barrier(conn,worker,project,member) is not None:
                        raise PinnedClaimFenceConflict()
            # This predicate read and the new claim share the serializable
            # transaction. Cooperating claims on disjoint pins cannot both
            # observe an empty scope and commit; no serialization retry.
            self._check_project_claim_fence(conn,worker,project)
            if not any(n["task_id"] == task_id and n["status"] == "admitted" for n in graph["tasks"]):
                raise Conflict("workflow task is not currently admitted and ready to claim")
            row = conn.execute("SELECT reviewer,worker FROM uai_persistence.execution_admissions WHERE "+_TASK,
                (worker.tenant_id,project,task_id)).fetchone()
            if row is None or row[1] != worker.user_id:
                raise NotFound("admission unavailable")
            reviewer = Principal(worker.tenant_id,row[0])
            authorize_context(conn,reviewer,project,workflow_id)
            for node in graph["tasks"]:
                PostgresTaskIntentStore._load(conn,reviewer,project,node["task_id"])
            result = self._admission._claim_in_transaction(conn,worker,project,task_id,binding,
                guard_project_claim=self._require_project_claim_fence)
            _audit(conn,(worker.tenant_id,project),worker.user_id,"workflow.claim",workflow_id)
            result = dict(result,workflow_id=workflow_id,content_hash=expected_digest)
        return result

    def _pending_claim(self,worker,project,workflow_id,expected_digest,*,claim_poll=False,pins=None):
        """Select one already-admitted task; no new consent or reservation."""
        if self._outbox is None:
            raise ValueError("explicit outbox role required")
        with self._tx(read_only=True) as conn:
            if pins is None:
                graph=self._graph(conn,worker,project,workflow_id,expected_digest,
                    operation="task.execution.claim",subject="service")
            else:
                # A fresh snapshot for the complete trusted cohort: the
                # earlier worker-step observation may already be stale.
                graphs=self._cohort_graphs(conn,worker,project,pins)
                graph=next(member for key,_,member in graphs if key==workflow_id)
            authorize_project(conn,worker,project,operation="task.outbox.deliver")
            if pins is not None:
                for _,_,member in graphs:
                    if self._worker_barrier(conn,worker,project,member) is not None:
                        raise PinnedClaimFenceConflict()
            # A mutating poll must fail closed even when no task is ready.
            # Keep pending_claim an observation; the final write still rechecks.
            if claim_poll:
                self._check_project_claim_fence(conn,worker,project)
            key=(worker.tenant_id,project)
            candidate=None
            for node in graph["tasks"]:
                if node["status"]!="admitted":
                    continue
                task=node["task_id"]
                row=conn.execute("SELECT worker,binding FROM uai_persistence.execution_admissions WHERE "+_TASK,
                    (*key,task)).fetchone()
                if row is None:
                    raise Conflict("workflow admission changed")
                if row[0]==worker.user_id:
                    candidate=(task,row[1])
                    break
        if candidate is None:
            return None
        task,binding=candidate
        # Separate restricted read role, immutable event only. Its existence
        # cannot authorize a claim; final transaction reopens all native state.
        event=self._outbox.admission_event(worker,project,task)
        return event,binding

    def pending_claim(self,worker,project,workflow_id,*,expected_digest):
        pending=self._pending_claim(worker,project,workflow_id,expected_digest)
        return dict(workflow_id=workflow_id,content_hash=expected_digest,
            event=None if pending is None else pending[0],dispatch_enabled=False)

    def claim_next(self,worker,project,workflow_id,*,expected_digest,_single_inflight=False,_cohort=None):
        """Poll one admission event and acquire its normal single-use fence.

        No retry on conflict/uncertain commit, no provider dispatch, no global
        acknowledgement. Opt-in project fencing checks the authorized scope
        before polling, even when idle. Guarded worker polling also revalidates
        the full exact cohort and its inspection barriers in that snapshot.
        A second check in the final write
        transaction remains authoritative if another consumer races.
        """
        if _cohort is not None and not _single_inflight:
            raise ValueError("cohort requires guarded native worker polling")
        pins=self._validate_cohort(workflow_id,expected_digest,_cohort)
        pending=self._pending_claim(worker,project,workflow_id,expected_digest,claim_poll=True,
                                    pins=pins if _single_inflight else None)
        if pending is None:
            return dict(workflow_id=workflow_id,content_hash=expected_digest,
                        event=None,claim=None,dispatch_enabled=False)
        event,binding=pending
        result=self.claim(worker,project,workflow_id,event["task_id"],
                          expected_digest=expected_digest,binding=binding,_outbox_poll=True,
                          _single_inflight=_single_inflight,_cohort=_cohort)
        return dict(workflow_id=workflow_id,content_hash=expected_digest,
                    event=event,claim=result,dispatch_enabled=False)


    @staticmethod
    def _worker_barrier(conn,worker,project,graph):
        """Find an assigned claim requiring inspection, never return a binding.

        Cancelled or dependency-violating nodes may hide an outstanding claim
        in graph status, so read the native claim for every non-completed node.
        Even an unknown outcome is not permission to replay or move past it.
        """
        key=(worker.tenant_id,project)
        for node in graph["tasks"]:
            if node["status"]=="completed":
                continue
            try:
                claim=_claim(conn,key,node["task_id"])
            except NotFound:
                continue
            if claim["worker"]==worker.user_id:
                return dict(task_id=node["task_id"],claim_id=claim["claim_id"],
                            task_status=node["status"])
        return None

    def worker_step(self,worker,project,workflow_id,*,expected_digest,_cohort=None):
        """One restart-safe worker step, checking every explicit cohort pin.

        The cohort is internal trusted host configuration, not an independent
        authorization or a global execution fence across different pin sets or
        task APIs. Revalidate the entire cohort in the final claim transaction.
        """
        if self._outbox is None:
            raise ValueError("explicit outbox role required")
        pins=self._validate_cohort(workflow_id,expected_digest,_cohort)
        result=dict(workflow_id=workflow_id,content_hash=expected_digest,dispatch_enabled=False)
        with self._tx(read_only=True) as conn:
            graphs=self._cohort_graphs(conn,worker,project,pins)
            authorize_project(conn,worker,project,operation="task.outbox.deliver")
            for key,digest,member in graphs:
                barrier=self._worker_barrier(conn,worker,project,member)
                if barrier is not None:
                    return dict(workflow_id=key,content_hash=digest,state="inspection_required",
                                claim=barrier,dispatch_enabled=False)
            self._check_project_claim_fence(conn,worker,project)
            graph=next(graph for key,_,graph in graphs if key==workflow_id)
            if all(node["status"]=="completed" for node in graph["tasks"]):
                return dict(result,state="completed",claim=None)
        acquired=self.claim_next(worker,project,workflow_id,expected_digest=expected_digest,
                                 _single_inflight=True,_cohort=_cohort)
        if acquired["claim"] is None:
            return dict(result,state="idle",claim=None)
        claim=acquired["claim"]
        return dict(result,state="claim_acquired",claim=dict(task_id=claim["task_id"],
            claim_id=claim["claim_id"],task_status="claimed",event_id=acquired["event"]["event_id"]))

