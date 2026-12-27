"""Opt-in private host lifecycle for a single bounded native supervisor run."""
from copy import deepcopy
import hmac
import re
from threading import Event, Lock

from fastapi import FastAPI

from .native_deployment import DeploymentError, NativeDeployment, guard_native_listener
from .native_workflow_journal import NativeWorkflowJournal, scope_digest
from .native_workflow_reconciliation import _native_preflight
from .postgres_workload_api import _ServiceDatabase
from .postgres_workflow_scheduler import PostgresWorkflowScheduler
from .postgres_workflow_supervisor import PostgresWorkflowSupervisor
from .postgres_workflow_worker import WorkflowWorkerPin


class NativeWorkflowService:
    """Host-configured workload pins, not an HTTP scheduling or activation API."""

    def __init__(self,deployment,pins,*,max_rounds=60,interval_seconds=1.0,journal=None,
                 require_operational_preflight=False,expected_preflight_digest=None,
                 require_project_claim_fence=False,require_cross_host_supervision=False):
        if (type(deployment) is not NativeDeployment
                or deployment.schema_version not in (18,19)
                or set(deployment.databases)!={"execution","outbox"}
                or (journal is not None and type(journal) is not NativeWorkflowJournal)
                or type(require_operational_preflight) is not bool
                or type(require_project_claim_fence) is not bool
                or type(require_cross_host_supervision) is not bool
                or (require_cross_host_supervision and (not require_project_claim_fence or journal is None))
                or (require_operational_preflight and journal is None)
                or (expected_preflight_digest is not None and (not require_operational_preflight
                    or type(expected_preflight_digest) is not str
                    or not re.fullmatch(r"[a-f0-9]{64}",expected_preflight_digest)))
                or type(pins) not in (list,tuple) or not pins
                or any(type(pin) is not WorkflowWorkerPin for pin in pins)):
            raise ValueError("dedicated execution/outbox deployment and workflow pins required")
        principal=pins[0].principal
        scheduler=PostgresWorkflowScheduler(
            _ServiceDatabase(deployment.runtime_database("execution"),principal),
            outbox_database=_ServiceDatabase(deployment.runtime_database("outbox"),principal),
            require_project_claim_fence=require_project_claim_fence)
        self.deployment=deployment
        self._supervisor=PostgresWorkflowSupervisor(scheduler,pins,max_rounds=max_rounds,
                                                    interval_seconds=interval_seconds,
                                                    require_cross_host_supervision=require_cross_host_supervision)
        self._stop=Event()
        self._lock=Lock()
        self._started=False
        self._app_built=False
        self._report=None
        self._journal=journal
        self._startup_pins=tuple(pins)
        self._require_operational_preflight=require_operational_preflight
        self._expected_preflight_digest=expected_preflight_digest
        self._require_project_claim_fence=require_project_claim_fence
        self._journal_scope=scope_digest(deployment,pins) if journal is not None else None
        self._journal_state="not_started" if journal is not None else "disabled"
        self._run_id=None

    def create_app(self,*,monitor_interval=10,probe_deadline=30,metrics=None):
        """Explicit single-use private ASGI app; lifespan must be enabled."""
        if monitor_interval is None:
            raise ValueError("continuous readiness monitoring required")
        with self._lock:
            if self._app_built:
                raise RuntimeError("workflow service already has a listener")
            app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
            guard_native_listener(app,self.deployment,monitor_interval=monitor_interval,
                                  probe_deadline=probe_deadline,metrics=metrics,
                                  _workflow_service=self)
            self._app_built=True
            return app

    def status(self):
        """Safe aggregate view, with no workflow, task or claim identifiers."""
        result=self._supervisor.status()
        with self._lock:
            if self._journal is not None:
                result["journal_status"]=self._journal_state
        return result

    def report(self):
        """Trusted in-process operator only; not exposed through HTTP."""
        with self._lock:
            return deepcopy(self._report)

    def _begin(self):
        with self._lock:
            if self._started:
                raise RuntimeError("workflow service cannot restart; inspect outcome first")
            self._started=True
            if self._journal is not None:
                options={"require_project_claim_fence":True} if self._require_project_claim_fence else {}
                if self._require_operational_preflight:
                    options["before_start"]=self._check_operational_start
                self._run_id=self._journal.start(self._journal_scope,**options)
                self._journal_state="pending"

    def _check_operational_start(self):
        try:
            options={"require_project_claim_fence":True} if self._require_project_claim_fence else {}
            evidence,blockers=_native_preflight(self.deployment,self._startup_pins,**options)
        except Exception:
            raise DeploymentError("native workflow startup evidence unavailable") from None
        if blockers:
            raise DeploymentError("native workflow operational startup blocked")
        if self._expected_preflight_digest is not None:
            observed=evidence.get("preflight_digest")
            if type(observed) is not str or not hmac.compare_digest(observed,self._expected_preflight_digest):
                raise DeploymentError("native workflow startup evidence changed; inspect again")
        return dict(preflight_digest=evidence.get("preflight_digest"),
                    expected_preflight_digest=self._expected_preflight_digest,
                    execution_as_of=evidence.get("execution_as_of"))

    def _run(self):
        try:
            report=self._supervisor.run(stop=self._stop)
        except BaseException:
            self._finish_journal()
            raise
        else:
            try:
                self._finish_journal()
            finally:
                with self._lock:
                    self._report=report

    def _finish_journal(self):
        if self._journal is None:
            return
        try:
            self._journal.finish(self._run_id,self._supervisor.status())
        except BaseException:
            with self._lock:
                self._journal_state="unconfirmed"
            raise
        else:
            with self._lock:
                self._journal_state="recorded"

    def _request_stop(self):
        self._stop.set()

