"""Opt-in isolated task or pinned workflow cohort listener; no HTTP claim or activation API."""
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
import math
import ssl
from threading import Event, Lock

from fastapi import FastAPI

from .context_store import Principal, _identifier
from .native_deployment import NativeDeployment, guard_native_listener
from .postgres_execution_admission import MAX_CLAIM_COHORT
from .postgres_supervisor_lease_candidate import CANDIDATE
from .postgres_supervisor_lease_host import IsolatedSupervisorLeaseHost
from .postgres_workload_api import _ServiceDatabase
from .postgres_workflow_worker import WorkflowWorkerPin


@dataclass(frozen=True)
class _TLSFiles:
    certificate: Path
    key: Path


class NativeIsolatedLeaseService:
    """Single-use, bounded task cohort or ordered pinned workflow cohort under a durable lease.

    Only aggregate readiness/status is exposed. No request can acquire, renew,
    release or recover a lease, change pins, authorize execution, or dispatch.
    A claim or uncertain shutdown retains the lease for independent review.
    """

    def __init__(self,deployment,worker,project,task_ids=None,*,workflow_pin=None,workflow_pins=None,max_rounds=1,interval_seconds=1.0,renew_between_rounds=False):
        workflow=workflow_pin is not None or workflow_pins is not None
        profiles={"execution","outbox"} if workflow else {"execution"}
        if (type(deployment) is not NativeDeployment
                or deployment.isolated_lease_digest!=CANDIDATE.digest
                or set(deployment.databases)!=profiles
                or type(worker) is not Principal
                or type(renew_between_rounds) is not bool
                or type(max_rounds) is not int or not 1<=max_rounds<=10
                or type(interval_seconds) not in (int,float) or not math.isfinite(interval_seconds)
                or not 0.1<=interval_seconds<=2):
            raise ValueError("explicit isolated lease listener and bounded scope required")
        for value in (worker.tenant_id,worker.user_id,project):
            _identifier(value,"lease listener scope")
        pins=()
        if workflow:
            if workflow_pin is not None and workflow_pins is not None:
                raise ValueError("choose a single workflow or an explicit cohort")
            values=(workflow_pin,) if workflow_pin is not None else workflow_pins
            if (task_ids is not None or type(values) not in (list,tuple)
                    or not 1<=len(values)<=32
                    or any(type(pin) is not WorkflowWorkerPin or pin.principal!=worker
                           or pin.project!=project for pin in values)
                    or len({pin.workflow_id for pin in values})!=len(values)):
                raise ValueError("exact unique workflow pins for one configured scope required")
            pins=tuple(values)
        else:
            if type(task_ids) not in (list,tuple) or not 1<=len(task_ids)<=MAX_CLAIM_COHORT:
                raise ValueError("bounded ordered task pins required")
            for value in task_ids:
                _identifier(value,"task pin")
            if len(set(task_ids))!=len(task_ids):
                raise ValueError("duplicate task pin")
        self.deployment=deployment
        self._task_ids=tuple(task_ids) if not workflow else ()
        self._workflow_pins=pins
        self._cohort=tuple((pin.workflow_id,pin.expected_digest) for pin in pins)
        self._max_rounds=max_rounds
        self._interval=interval_seconds
        self._renew_between_rounds=renew_between_rounds
        self._idle_renewals=0
        outbox=(_ServiceDatabase(deployment.runtime_database("outbox"),worker) if workflow else None)
        self._host=IsolatedSupervisorLeaseHost(
            _ServiceDatabase(deployment.runtime_database("execution"),worker),worker,project,
            outbox_database=outbox,isolated=True,expected_digest=CANDIDATE.digest)
        self._lock=Lock()
        self._stop=Event()
        self._app_built=False
        self._started=False
        self._state="ready"
        self._lease_state="unacquired"
        self._rounds_started=0
        self._rounds_finished=0
        self._report=None

    def create_app(self,*,monitor_interval=5,probe_deadline=10):
        """Trusted private host only; ASGI lifespan is mandatory."""
        if monitor_interval is None:
            raise ValueError("continuous runtime monitoring required")
        with self._lock:
            if self._app_built:
                raise RuntimeError("isolated lease listener is single-use")
            app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
            guard_native_listener(app,self.deployment,monitor_interval=monitor_interval,
                                  probe_deadline=probe_deadline,_lease_service=self)
            self._app_built=True
            return app

    def prepare_listener(self,*,port,certificate,key,monitor_interval=5,probe_deadline=10):
        """Build (but do not start) one loopback TLS 1.3 Uvicorn listener."""
        import uvicorn
        from .native_content_service import _private, _check_server_certificate
        if type(port) is not int or not 1024<=port<=65535:
            raise ValueError("explicit private listener port required")
        files=_TLSFiles(_private(certificate),_private(key))
        if files.certificate==files.key:
            raise ValueError("separate server certificate and key required")
        self.deployment.verify_runtime()
        _check_server_certificate(files)
        app=self.create_app(monitor_interval=monitor_interval,probe_deadline=probe_deadline)
        server=uvicorn.Config(app,host="127.0.0.1",port=port,http="h11",lifespan="on",
            proxy_headers=False,access_log=False,log_level="warning",workers=1,reload=False,
            ssl_certfile=str(files.certificate),ssl_keyfile=str(files.key),ssl_keyfile_password="",
            timeout_keep_alive=5,timeout_graceful_shutdown=60,limit_concurrency=16)
        server.load()
        server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
        return server

    def status(self):
        with self._lock:
            status=dict(state=self._state,lease_state=self._lease_state,rounds_started=self._rounds_started,
                        rounds_finished=self._rounds_finished,dispatch_enabled=False)
            if self._renew_between_rounds:
                status["idle_renewals"]=self._idle_renewals
            return status

    def report(self):
        """Trusted process-only claim receipt; never served over HTTP."""
        with self._lock:
            return deepcopy(self._report)

    def _begin(self):
        with self._lock:
            if self._started:
                raise RuntimeError("isolated lease listener cannot restart")
            self._started=True

    def _finish(self,state,lease_state,claim=None,*,pin=None):
        with self._lock:
            self._state=state
            self._lease_state=lease_state
            self._report=dict(state=state,lease_state=lease_state,claim=claim,
                              rounds=self._rounds_finished,dispatch_enabled=False)
            if self._renew_between_rounds:
                self._report["idle_renewals"]=self._idle_renewals
            if pin is not None:
                self._report.update(workflow_id=pin.workflow_id,content_hash=pin.expected_digest)

    def _step(self,pin):
        if pin is None:
            result=self._host.claim_next(list(self._task_ids))
        else:
            options={"cohort":self._cohort} if len(self._cohort)>1 else {}
            result=self._host.workflow_step(pin.workflow_id,expected_digest=pin.expected_digest,**options)
        allowed=("idle","claim_acquired","completed") if pin is not None else ("idle","claim_acquired")
        if (type(result) is not dict or result.get("dispatch_enabled") is not False
                or result.get("state") not in allowed or "claim" not in result):
            raise ValueError("invalid isolated claim receipt")
        if pin is not None and (result.get("workflow_id"),result.get("content_hash"))!=(pin.workflow_id,pin.expected_digest):
            raise ValueError("workflow receipt pin mismatch")
        claim=result["claim"]
        if result["state"]=="claim_acquired":
            if pin is not None:
                expected={"task_id","claim_id","task_status","event_id"}
                valid=(type(claim) is dict and set(claim)==expected and claim["task_status"]=="claimed")
            else:
                expected={"task_id","claim_id","binding","reserved_tokens","dispatch_enabled"}
                valid=(type(claim) is dict and set(claim)==expected and claim["task_id"] in self._task_ids
                       and claim["dispatch_enabled"] is False)
            if not valid:
                raise ValueError("invalid isolated claim receipt")
            _identifier(claim["claim_id"],"claim ID")
            _identifier(claim["task_id"],"task ID")
            if pin is not None:
                _identifier(claim["event_id"],"admission event ID")
        elif claim is not None:
            raise ValueError("unexpected idle claim")
        return result["state"],claim

    def _run(self):
        with self._lock:
            if not self._started or self._state!="ready":
                raise RuntimeError("isolated lease run not authorized or already consumed")
            self._state="running"
        try:
            if self._stop.is_set():
                self._finish("stopped","unacquired")
                return
            with self._lock:
                self._lease_state="unknown"
            self._host.acquire()
            with self._lock:
                self._lease_state="retained"
            for index in range(self._max_rounds):
                if self._stop.is_set():
                    self._finish("inspection_required","retained")
                    return
                with self._lock:
                    self._rounds_started+=1
                all_completed=bool(self._workflow_pins)
                # Keep every graph in the exact cohort on every step, including
                # completed graphs. A round is a stable ordered sweep.
                for pin in self._workflow_pins or (None,):
                    if self._stop.is_set():
                        self._finish("inspection_required","retained")
                        return
                    state,claim=self._step(pin)
                    if state=="claim_acquired":
                        with self._lock:
                            self._rounds_finished+=1
                        self._finish("claim_acquired","retained",claim,pin=pin)
                        return
                    all_completed=all_completed and state=="completed"
                with self._lock:
                    self._rounds_finished+=1
                if self._stop.is_set():
                    self._finish("inspection_required","retained")
                    return
                if all_completed:
                    with self._lock:
                        self._lease_state="unknown"
                    self._host.release()
                    self._finish("completed","released")
                    return
                if index+1<self._max_rounds:
                    if self._stop.wait(self._interval) or self._stop.is_set():
                        self._finish("inspection_required","retained")
                        return
                    if self._renew_between_rounds:
                        # A serial, explicit checkpoint after an entire idle sweep.
                        # The durable transaction rechecks the active fence,
                        # database clock and project-wide pending-claim predicate.
                        result=self._host.renew_idle()
                        if (type(result) is not dict or set(result)!={"state","generation","dispatch_enabled"}
                                or result["state"]!="active" or result["dispatch_enabled"] is not False
                                or type(result["generation"]) is not int or result["generation"]<1):
                            raise ValueError("invalid isolated renewal receipt")
                        with self._lock:
                            self._idle_renewals+=1
            # Only a fully confirmed idle limit permits release. No replay,
            # implicit takeover or release on a partial/uncertain run.
            with self._lock:
                self._lease_state="unknown"
            self._host.release()
            self._finish("poll_limit","released")
        except BaseException:
            self._finish("inspection_required","unknown")
            raise

    def _request_stop(self):
        self._stop.set()
