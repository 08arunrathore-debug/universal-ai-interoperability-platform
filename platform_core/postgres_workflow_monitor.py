"""Scoped, read-only recovery dashboard projection from one native snapshot."""
from collections import Counter

from .context_store import NotFound
from .postgres_execution_attempts import (
    PostgresExecutionAttempts, _claim, _clock, _deadline, _attempt, _outcome,
)
from .postgres_workflow_execution import _pin
from .postgres_workflow_scheduler import PostgresWorkflowScheduler


class PostgresWorkflowMonitor(PostgresExecutionAttempts):
    """Inspect all visible nodes of one pinned workflow without leaking inputs/results."""

    def snapshot(self,principal,project,workflow_id,*,expected_digest):
        _pin(workflow_id,expected_digest)
        with self._tx(read_only=True) as conn:
            return self._snapshot(conn,principal,project,workflow_id,expected_digest)

    def _snapshot(self,conn,principal,project,workflow_id,expected_digest):
        key=(principal.tenant_id,project)
        graph=PostgresWorkflowScheduler._graph(conn,principal,project,workflow_id,expected_digest,
            operation="task.execution.recover",subject="human",allow_closed=True)
        now=_clock(conn)
        rows=[]
        for node in graph["tasks"]:
            task=node["task_id"]
            row=dict(task_id=task,agent_id=node["agent_id"],status=node["status"],
                     depends_on=node["depends_on"],blocked_by=node["blocked_by"],claim=None)
            # A cancelled or dependency-violating task can still have an
            # unresolved native claim, so inspect it even if the graph is blocked.
            try:
                claim=_claim(conn,key,task)
            except NotFound:
                rows.append(row)
                continue
            item,_=self._admission._intents._load(conn,principal,project,task)
            deadline=_deadline(claim,item,now)
            attempt=_attempt(conn,key,task,claim,item,deadline)
            outcome=_outcome(conn,key,task,claim,attempt,deadline)
            status=outcome["status"] if outcome else ("expired" if now>=deadline else
                                                      "started" if attempt else "claimed")
            row["claim"]=dict(claim_id=claim["claim_id"],status=status,
                deadline=deadline.isoformat(),quarantine_available=status=="expired")
            rows.append(row)
        counts=dict(sorted(Counter(row["status"] for row in rows).items()))
        statuses=set(counts)
        state=("closed" if graph["scheduling_closed"] else
               "completed" if statuses=={"completed"} else
               "blocked" if statuses & {"cancelled","unknown","expired","dependency_violation"} else
               "in_progress" if statuses & {"admitted","claimed","started","completed"} else "pending")
        return dict(workflow_id=workflow_id,content_hash=expected_digest,as_of=now.isoformat(),
                    state=state,scheduling_closed=graph["scheduling_closed"],tasks=rows,
                    counts=counts,task_count=len(rows),
                    ready_for_admission=0 if graph["scheduling_closed"] else len(graph["ready"]),
                    quarantine_available=sum(1 for row in rows if row["claim"] and
                                             row["claim"]["quarantine_available"]),
                    dispatch_enabled=False)
