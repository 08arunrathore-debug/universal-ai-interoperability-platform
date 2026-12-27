"""Bounded, opt-in supervision of independently pinned native workflows."""
from contextlib import nullcontext
import math
from threading import Event, Lock

from .context_store import _identifier
from .postgres_execution_admission import ProjectClaimFenceConflict, ProjectPollLockConflict
from .postgres_workflow_scheduler import (PinnedClaimFenceConflict, PostgresWorkflowScheduler,
    ProjectSupervisorContention, ProjectSupervisorGuardLost)
from .postgres_workflow_worker import WorkflowWorkerPin

_STEPS=("idle","completed","claim_acquired","inspection_required")
# Only explicit native conflict types may produce these identifier-free codes.
_FAILURE_BLOCKERS={
    ProjectClaimFenceConflict:"project_worker_claim_pending",
    ProjectPollLockConflict:"project_worker_claim_contended",
    PinnedClaimFenceConflict:"native_claim_inspection_required",
    ProjectSupervisorContention:"project_supervisor_contended",
    ProjectSupervisorGuardLost:"project_supervisor_guard_lost",
}


class PostgresWorkflowSupervisor:
    """One serial run for an explicit workload/project, with no dispatch authority.

    The first new claim or inspection barrier ends the entire invocation.
    The complete ordered cohort is checked by the native scheduler before
    every step and rechecked in claim transactions. This is not a global fence
    across different pin sets or independent APIs.
    """

    def __init__(self,scheduler,pins,*,max_rounds=60,interval_seconds=1.0,require_cross_host_supervision=False):
        if (not isinstance(scheduler,PostgresWorkflowScheduler)
                or type(pins) not in (tuple,list) or not 1<=len(pins)<=32
                or any(type(pin) is not WorkflowWorkerPin for pin in pins)):
            raise ValueError("explicit native scheduler and 1–32 workflow pins required")
        first=pins[0]
        if (any(pin.principal!=first.principal or pin.project!=first.project for pin in pins)
                or len({pin.workflow_id for pin in pins})!=len(pins)):
            raise ValueError("one workload/project and unique workflow identities required")
        if (type(max_rounds) is not int or not 1<=max_rounds<=60
                or type(interval_seconds) not in (int,float)
                or not math.isfinite(interval_seconds) or not 0.1<=interval_seconds<=60):
            raise ValueError("bounded supervision configuration required")
        if (type(require_cross_host_supervision) is not bool or
                (require_cross_host_supervision and getattr(scheduler,"_require_project_claim_fence",False) is not True)):
            raise ValueError("cross-host supervision requires the project claim fence")
        self._require_cross_host_supervision=require_cross_host_supervision
        self.scheduler,self.pins=scheduler,tuple(pins)
        self._cohort=tuple((p.workflow_id,p.expected_digest) for p in self.pins)
        self.max_rounds,self.interval_seconds=max_rounds,interval_seconds
        self._lock=Lock()
        self._state="ready"
        self._rounds=0
        self._started=0
        self._counts=dict.fromkeys(_STEPS,0)
        self._errors=0
        self._failure_blocker=None
        self._in_flight=False

    def status(self):
        """Thread-safe run-local aggregate metrics, not a database health probe."""
        with self._lock:
            result=dict(state=self._state,workflow_count=len(self.pins),rounds=self._rounds,
                        steps_started=self._started,steps_finished=sum(self._counts.values()),
                        outcomes=dict(self._counts),errors=self._errors,in_flight=self._in_flight,
                        dispatch_enabled=False)
            if self._failure_blocker is not None:
                result["failure_blocker"]=self._failure_blocker
            return result

    def _report_step(self,pin,outcome):
        if (type(outcome) is not dict or outcome.get("dispatch_enabled") is not False
                or outcome.get("state") not in _STEPS):
            raise ValueError("unexpected native worker response")
        state,claim=outcome["state"],outcome.get("claim")
        identity=(outcome.get("workflow_id"),outcome.get("content_hash"))
        allowed=self._cohort if state=="inspection_required" else ((pin.workflow_id,pin.expected_digest),)
        if identity not in allowed:
            raise ValueError("unexpected native worker response")
        if state in ("idle","completed"):
            if claim is not None:
                raise ValueError("unexpected claim metadata")
        else:
            keys=("task_id","claim_id","task_status")
            if state=="claim_acquired":
                keys+=("event_id",)
            if type(claim) is not dict or set(claim)!=set(keys):
                raise ValueError("unexpected claim metadata")
            for key in keys:
                _identifier(claim[key],key)
            claim={key:claim[key] for key in keys}
        return dict(state=state,workflow_id=identity[0],
                    content_hash=identity[1],claim=claim,dispatch_enabled=False)

    def _finish(self,state,attention=None):
        with self._lock:
            self._state=state
        return dict(self.status(),attention=attention)

    def run(self,*,stop=None):
        """Poll in stable pin order, skipping completed workflows within this run.

        Cooperative stop lets an in-flight step finish. Errors propagate and
        permanently consume this supervisor instance; no automatic retries.
        """
        if stop is None:
            stop=Event()
        if not isinstance(stop,Event):
            raise ValueError("threading.Event shutdown signal required")
        with self._lock:
            if self._state!="ready":
                raise RuntimeError("supervisor is single-use")
            self._state="running"
        try:
            if stop.is_set():
                return self._finish("stopped")
            first=self.pins[0]
            guard=(self.scheduler.supervision_guard(first.principal,first.project,self._cohort)
                if self._require_cross_host_supervision else nullcontext(lambda: None))
            with guard as check:
                return self._poll(stop,check)
        except BaseException as exc:
            with self._lock:
                self._failure_blocker=_FAILURE_BLOCKERS.get(type(exc))
                self._errors+=1
                self._in_flight=False
                self._state="failed"
            raise


    def _poll(self,stop,check):
        active=list(self.pins)
        for round_number in range(1,self.max_rounds+1):
            if stop.is_set():
                return self._finish("stopped")
            with self._lock:
                self._rounds=round_number
            for pin in tuple(active):
                if stop.is_set():
                    return self._finish("stopped")
                check()
                with self._lock:
                    self._started+=1
                    self._in_flight=True
                # Completed pins remain in the cohort because current native
                # state/authorization may have changed since an earlier step.
                options={"_cohort":self._cohort} if len(self._cohort)>1 else {}
                outcome=self._report_step(pin,self.scheduler.worker_step(
                    pin.principal,pin.project,pin.workflow_id,expected_digest=pin.expected_digest,**options))
                check()
                state=outcome["state"]
                with self._lock:
                    self._counts[state]+=1
                    self._in_flight=False
                if state in ("claim_acquired","inspection_required"):
                    return self._finish(state,outcome)
                if state=="completed":
                    active.remove(pin)
            if not active:
                return self._finish("completed")
            if stop.is_set() or (round_number<self.max_rounds and stop.wait(self.interval_seconds)):
                return self._finish("stopped")
        return self._finish("poll_limit")
