"""Private, bounded isolated lease host; no listener, CLI or dispatch authority."""
from threading import Lock

from .context_store import Conflict, IntegrityError, Principal, _identifier
from .postgres_execution_admission import PostgresExecutionAdmission
from .postgres_persistence import PostgresDatabase
from .postgres_supervisor_lease_candidate import CANDIDATE, PostgresSupervisorLeaseCandidate, SupervisorLeaseFence
from .postgres_supervisor_lease_profile import verify_lease_role
from .postgres_workflow_scheduler import PostgresWorkflowScheduler


class IsolatedSupervisorLeaseHost:
    """One trusted host owns one scope and never exports its rotating fence.

    Explicit acquire/renew/release only. On any uncertain operation the host
    becomes permanently inspection-required; no automatic retry or takeover.
    """

    def __init__(self, database, worker, project, *, outbox_database=None,
                 isolated=False, expected_digest=None):
        if (isolated is not True or expected_digest != CANDIDATE.digest
                or not isinstance(database, PostgresDatabase) or type(worker) is not Principal):
            raise ValueError("explicit isolated lease host and exact candidate pin required")
        _identifier(worker.tenant_id,"tenant")
        _identifier(worker.user_id,"worker")
        _identifier(project,"project")
        # Validate the optional role pairing before a lease can be acquired.
        PostgresWorkflowScheduler(database,outbox_database=outbox_database)
        self._database=database
        self._outbox=outbox_database
        self._worker=worker
        self._project=project
        self._lifecycle=PostgresSupervisorLeaseCandidate(database,isolated_candidate=True)
        self._lock=Lock()
        self._fence=None
        self._state="ready"

    def _operation(self, expected, callback):
        if not self._lock.acquire(blocking=False):
            raise Conflict("isolated host operation already in progress")
        try:
            if self._state!=expected:
                raise Conflict("isolated host unavailable; inspect native state")
            try:
                return callback()
            except BaseException:
                self._state="inspection_required"
                self._fence=None
                raise
        finally:
            self._lock.release()

    def _adopt(self, fence):
        old=self._fence
        if (type(fence) is not SupervisorLeaseFence or
                (old is not None and (fence.generation!=old.generation+1 or fence.token==old.token))):
            raise IntegrityError("invalid private lease successor")
        self._fence=fence

    def acquire(self):
        def run():
            verify_lease_role(self._database)
            self._adopt(self._lifecycle.acquire(self._worker,self._project))
            self._state="active"
            return dict(state="active",generation=self._fence.generation,dispatch_enabled=False)
        return self._operation("ready",run)

    def renew(self):
        def run():
            self._adopt(self._lifecycle.renew(self._worker,self._project,self._fence))
            return dict(state="active",generation=self._fence.generation,dispatch_enabled=False)
        return self._operation("active",run)

    def renew_idle(self):
        """Bounded listener checkpoint; fail closed on any pending claim or uncertainty."""
        def run():
            self._adopt(self._lifecycle.renew_idle(self._worker,self._project,self._fence))
            return dict(state="active",generation=self._fence.generation,dispatch_enabled=False)
        return self._operation("active",run)

    def release(self):
        def run():
            result=self._lifecycle.release(self._worker,self._project,self._fence)
            self._fence=None
            self._state="released"
            return result
        return self._operation("active",run)

    def _task(self):
        return PostgresExecutionAdmission(self._database,require_project_claim_fence=True,
            isolated_lease_fence=self._fence)

    def _receipt(self,result,*,nested=False,claimed=False):
        # Remove private data before returning even to the trusted caller.
        result=dict(result)
        if nested:
            if result["claim"] is None:
                return result
            result["claim"]=self._receipt(result["claim"],claimed=True)
            return result
        if claimed:
            self._adopt(result.pop("private_lease_fence",None))
        return result

    def claim(self,task_id,*,binding):
        return self._operation("active",lambda:self._receipt(
            self._task().claim(self._worker,self._project,task_id,binding=binding),claimed=True))

    def claim_next(self,task_ids):
        return self._operation("active",lambda:self._receipt(
            self._task().claim_next(self._worker,self._project,task_ids),nested=True))

    def claim_supervised(self,task_ids,*,max_rounds,interval_ms,max_batches,cooldown_ms,stop=None):
        return self._operation("active",lambda:self._receipt(
            self._task().claim_supervised(self._worker,self._project,task_ids,max_rounds=max_rounds,
                interval_ms=interval_ms,max_batches=max_batches,cooldown_ms=cooldown_ms,stop=stop),nested=True))

    def workflow_step(self,workflow_id,*,expected_digest,cohort=None):
        def run():
            service=PostgresWorkflowScheduler(self._database,outbox_database=self._outbox,
                require_project_claim_fence=True,isolated_lease_fence=self._fence)
            options={"_cohort":cohort} if cohort is not None else {}
            result=service.worker_step(self._worker,self._project,workflow_id,expected_digest=expected_digest,**options)
            if result["state"]=="inspection_required":
                raise Conflict("workflow claim requires inspection")
            return self._receipt(result,claimed=result["state"]=="claim_acquired")
        return self._operation("active",run)
