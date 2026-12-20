"""Workflow-scoped local dispatch and explicit recovery on native task fences.

No automatic inference, retry, approval or new durable state. Scope is bound
into the existing immutable dispatch consent and checked in each transaction.
"""
import re

from .context_store import Conflict, NotFound, Principal, _identifier
from .postgres_execution_attempts import (
    PostgresExecutionAttempts, _claim, _clock, _deadline, _attempt, _outcome,
)
from .postgres_local_dispatch import PostgresLocalDispatch, _hash
from .postgres_workflow_scheduler import PostgresWorkflowScheduler


def _pin(workflow_id,digest):
    _identifier(workflow_id,"workflow_id")
    if type(digest) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}",digest):
        raise ValueError("independently pinned workflow digest required")
    return workflow_id,digest


def _node(conn,actor,project,workflow_id,digest,task,*,operation,subject,allow_closed=False):
    graph=PostgresWorkflowScheduler._graph(conn,actor,project,workflow_id,digest,
        operation=operation,subject=subject,allow_closed=allow_closed)
    for node in graph["tasks"]:
        if node["task_id"]==task:
            return node
    raise NotFound("task not in pinned workflow")


class PostgresWorkflowDispatch(PostgresLocalDispatch):
    """Exact workflow consent, checked before starting, invoking and finishing."""

    def __init__(self,database,workflow_id,expected_digest,*,client=None,accounting_version=18):
        self._workflow,self._digest=_pin(workflow_id,expected_digest)
        super().__init__(database,client=client,accounting_version=accounting_version)

    def _prepare(self,conn,worker,project,task_id,claim_id,*,finishing=False):
        state,target,messages,payload,binding,handoffs=super()._prepare(
            conn,worker,project,task_id,claim_id,finishing=finishing)
        # Closing prevents a new dispatch, but does not recall an invocation
        # whose attempt was already recorded. Completion still checks content,
        # membership, current dependencies, deployment and consent.
        node=_node(conn,worker,project,self._workflow,self._digest,task_id,
                   operation="task.local_dispatch.run",subject="service",allow_closed=finishing)
        _node(conn,Principal(worker.tenant_id,state[1]["reviewer"]),project,
              self._workflow,self._digest,task_id,operation="task.local_dispatch.approve",
              subject="human",allow_closed=finishing)
        if node["status"] not in ("claimed","started"):
            raise Conflict("workflow task not executable")
        scoped=_hash(["uai.workflow.dispatch.v1",self._workflow,self._digest,binding])
        return state,target,messages,payload,scoped,handoffs

    def preview(self,reviewer,project,task_id,claim_id):
        return dict(super().preview(reviewer,project,task_id,claim_id),
                    workflow_id=self._workflow,content_hash=self._digest)

    def approve(self,reviewer,project,task_id,claim_id,*,dispatch_binding,consent):
        return dict(super().approve(reviewer,project,task_id,claim_id,
                    dispatch_binding=dispatch_binding,consent=consent),
                    workflow_id=self._workflow,content_hash=self._digest)

    async def run(self,worker,project,task_id,claim_id,*,dispatch_binding):
        result=await super().run(worker,project,task_id,claim_id,dispatch_binding=dispatch_binding)
        # Provider output stays in the normal authorized task execution record.
        return dict(workflow_id=self._workflow,content_hash=self._digest,task_id=task_id,
                    claim_id=claim_id,status=result["status"],outcome_binding=result["outcome_binding"],
                    dispatch_enabled=False)


class PostgresWorkflowRecovery(PostgresExecutionAttempts):
    """Inspect or quarantine an existing claim, never invent another attempt."""

    def __init__(self,database,workflow_id,expected_digest):
        self._workflow,self._digest=_pin(workflow_id,expected_digest)
        super().__init__(database)

    def _recovery_scope(self,conn,principal,project,task_id):
        return _node(conn,principal,project,self._workflow,self._digest,task_id,
                     operation="task.execution.recover",subject="human",allow_closed=True)

    def inspect(self,principal,project,task_id,claim_id):
        _identifier(task_id,"task_id")
        _identifier(claim_id,"claim_id")
        with self._tx(read_only=True) as conn:
            node=self._recovery_scope(conn,principal,project,task_id)
            key=(principal.tenant_id,project)
            item,_=self._admission._intents._load(conn,principal,project,task_id)
            claim=_claim(conn,key,task_id)
            if claim_id!=claim["claim_id"]:
                raise Conflict("claim changed")
            now=_clock(conn)
            deadline=_deadline(claim,item,now)
            attempt=_attempt(conn,key,task_id,claim,item,deadline)
            outcome=_outcome(conn,key,task_id,claim,attempt,deadline)
            status=outcome["status"] if outcome else ("expired" if now>=deadline else
                                                      "started" if attempt else "claimed")
            return dict(workflow_id=self._workflow,content_hash=self._digest,
                        task_id=task_id,claim_id=claim_id,task_status=node["status"],
                        status=status,deadline=deadline.isoformat(),
                        quarantine_available=status=="expired",dispatch_enabled=False)

    def recover_expired(self,principal,project,task_id,*,claim_id,consent):
        result=super().recover_expired(principal,project,task_id,claim_id=claim_id,consent=consent)
        return dict(workflow_id=self._workflow,content_hash=self._digest,
                    task_id=task_id,claim_id=claim_id,status=result["status"],
                    outcome_binding=result["outcome_binding"],dispatch_enabled=False)
