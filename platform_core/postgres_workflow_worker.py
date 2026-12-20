"""Opt-in bounded native claim worker. No provider invocation or auto approval."""
from dataclasses import dataclass
import math
import re
from threading import Event

from .context_store import Principal, _identifier
from .postgres_workflow_scheduler import PostgresWorkflowScheduler


@dataclass(frozen=True)
class WorkflowWorkerPin:
    principal: Principal
    project: str
    workflow_id: str
    expected_digest: str

    def __post_init__(self):
        if type(self.principal) is not Principal:
            raise ValueError("trusted worker principal required")
        _identifier(self.principal.tenant_id,"tenant")
        _identifier(self.principal.user_id,"worker")
        _identifier(self.project,"project")
        _identifier(self.workflow_id,"workflow_id")
        if type(self.expected_digest) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}",self.expected_digest):
            raise ValueError("independently pinned workflow digest required")


class PostgresWorkflowWorker:
    """Poll a single explicitly configured workflow, serially and without retries.

    Trusted host code supplies the native scheduler and the independently
    authenticated workload principal. A fresh worker reconstructs state from
    PostgreSQL; it never restores an executable grant from local memory.
    """

    def __init__(self,scheduler,pin,*,max_polls=60,interval_seconds=1.0):
        if not isinstance(scheduler,PostgresWorkflowScheduler) or type(pin) is not WorkflowWorkerPin:
            raise ValueError("explicit native scheduler and workflow pin required")
        if (type(max_polls) is not int or not 1<=max_polls<=3600
                or type(interval_seconds) not in (int,float)
                or not math.isfinite(interval_seconds) or not 0.1<=interval_seconds<=60):
            raise ValueError("bounded polling configuration required")
        self.scheduler,self.pin=scheduler,pin
        self.max_polls,self.interval_seconds=max_polls,interval_seconds

    def run(self,*,stop=None):
        """Return on claim, inspection, completion, shutdown or poll limit.

        Stop is cooperative: a started database step is allowed to finish and
        its committed claim is reported. There is no retry after exceptions
        including serialization conflicts and uncertain commit errors.
        """
        if stop is None:
            stop=Event()
        if not isinstance(stop,Event):
            raise ValueError("threading.Event shutdown signal required")
        pin=self.pin
        def report(state,polls):
            return dict(state=state,polls=polls,workflow_id=pin.workflow_id,
                        content_hash=pin.expected_digest,claim=None,dispatch_enabled=False)
        for index in range(self.max_polls):
            if stop.is_set():
                return report("stopped",index)
            outcome=self.scheduler.worker_step(pin.principal,pin.project,pin.workflow_id,
                                               expected_digest=pin.expected_digest)
            if outcome["state"]!="idle":
                return dict(outcome,polls=index+1)
            if stop.is_set():
                return report("stopped",index+1)
            if index+1<self.max_polls and stop.wait(self.interval_seconds):
                return report("stopped",index+1)
        return report("poll_limit",self.max_polls)
