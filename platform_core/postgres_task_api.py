"""Opt-in native task lifecycle resource server; separate human and workload listeners."""
import asyncio
from threading import Event
from typing import Annotated

from fastapi import Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, Strict, StrictStr

from .api import ContextReference
from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .model_gateway import GatewayUnavailable
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .postgres_persistence import PostgresDatabase
from .postgres_task_intents import PostgresTaskIntentStore
from .postgres_execution_admission import (PostgresExecutionAdmission, MAX_CLAIM_COHORT,
    MAX_CLAIM_BATCH_ROUNDS, MAX_CLAIM_BATCH_INTERVAL_MS,
    MAX_CLAIM_SUPERVISION_BATCHES, MAX_CLAIM_SUPERVISION_COOLDOWN_MS)
from .postgres_execution_attempts import PostgresExecutionAttempts, MAX_EXECUTION_PAGE
from .postgres_execution_usage import PostgresExecutionUsage
from .postgres_local_dispatch import PostgresLocalDispatch
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry, workload_required

Int=Annotated[int,Strict()]
Bool=Annotated[bool,Strict()]


class Body(BaseModel):
    model_config=ConfigDict(extra="forbid")


class Submit(Body):
    target_agent:str
    objective:str
    request_key:str
    capabilities:list[str]
    context_refs:list[ContextReference]
    max_tokens:Int=256
    max_runtime_seconds:Int=60


class Revision(Body):
    expected_revision:Int


class Decision(Revision):
    approved:Bool
    binding:str


class Worker(Body):
    worker:str


class Admission(Worker):
    binding:str
    consent:Bool


class Claim(Body):
    binding:str


class ClaimNext(Body):
    task_ids:Annotated[list[Annotated[StrictStr,Field(min_length=1,max_length=128)]],
                       Field(min_length=1,max_length=MAX_CLAIM_COHORT)]


class ClaimBatch(ClaimNext):
    max_rounds:Annotated[int,Strict(),Field(ge=1,le=MAX_CLAIM_BATCH_ROUNDS)]
    interval_ms:Annotated[int,Strict(),Field(ge=100,le=MAX_CLAIM_BATCH_INTERVAL_MS)]


class ClaimSupervised(ClaimBatch):
    max_batches:Annotated[int,Strict(),Field(ge=1,le=MAX_CLAIM_SUPERVISION_BATCHES)]
    cooldown_ms:Annotated[int,Strict(),Field(ge=100,le=MAX_CLAIM_SUPERVISION_COOLDOWN_MS)]


class ClaimRef(Body):
    claim_id:str


class Dispatch(ClaimRef):
    dispatch_binding:str


class DispatchConsent(Dispatch):
    consent:Bool


class Recovery(ClaimRef):
    consent:Bool


def create_postgres_task_app(intent_database,admission_database,attempt_database,dispatch_database,
                             bindings,verifier,*,audit_store,workloads=None,local_client=None,browser_port=None,accounting_version=18,
                             require_project_claim_fence=False,enable_task_claim_next=False):
    """Trusted operator supplies distinct verified roles and an optional local client.

    Human routes never run inference. Workload routes require actual verified
    peer metadata through the trusted TLS adapter. No automatic dispatch.
    The optional local_client is a trusted operator/test seam, not request data.
    """
    if type(require_project_claim_fence) is not bool:
        raise ValueError("explicit project claim fence flag required")
    if (type(enable_task_claim_next) is not bool
            or (enable_task_claim_next and (workloads is None or not require_project_claim_fence))):
        raise ValueError("claim-next requires explicit fenced workload listener")
    if type(accounting_version) is not int or accounting_version not in (18,19):
        raise ValueError("reviewed accounting version required")
    targets=(intent_database,admission_database,attempt_database,dispatch_database)
    if (any(not isinstance(db,PostgresDatabase) for db in targets)
            or len({db.target.database for db in targets})!=1
            or len({db.target.role for db in targets})!=len(targets)
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)
            or (workloads is None and type(bindings) is not NativeHumanBindings)
            or (workloads is not None and (type(bindings) is not NativeServiceBindings
                or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store))):
        raise ValueError("explicit distinct task runtime roles and matching identity configuration required")
    if workloads is None and local_client is not None:
        raise ValueError("local client is for workload listener only")
    service=workloads is not None
    guard=_ServiceDatabase if service else _HumanDatabase
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,
                                               database_type=guard,workloads=workloads)
    root="/v1/projects/{project_id}/tasks"
    task=root+"/{task_id}"
    slot=asyncio.Semaphore(1)

    def admission_store(database):
        return PostgresExecutionAdmission(database,require_project_claim_fence=require_project_claim_fence)

    def dispatch_store(database):
        return PostgresLocalDispatch(database,accounting_version=accounting_version)

    def usage_store(database):
        return PostgresExecutionUsage(database,accounting_version=accounting_version)

    async def principal(authorization,scope):
        actor=await principal_for(authorization,scope)
        if not service and await asyncio.to_thread(workload_required,audit_store,actor):
            raise HTTPException(403,"Workload listener required")
        return actor

    async def call(authorization,scope,store,db,method,project,*args,**kwargs):
        actor=await principal(authorization,scope)
        try:
            return await invoke(store,db,method,actor,project,*args,**kwargs)
        except (AccessDenied,NotFound,ContentRejected):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Task state changed; inspect current state") from None
        except (ValueError,TypeError):
            raise HTTPException(422,"Invalid task request") from None

    @app.get(root)
    async def list_tasks(project_id:str,limit:Annotated[int,Query(ge=1,le=100)]=50,
                         after:str|None=None,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"task.read",PostgresTaskIntentStore,intent_database,
                          "list",project_id,limit=limit,after=after)

    @app.get(task)
    async def get_task(project_id:str,task_id:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"task.read",PostgresTaskIntentStore,intent_database,
                          "get",project_id,task_id)

    @app.get(task+"/events")
    async def events(project_id:str,task_id:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"task.read",PostgresTaskIntentStore,intent_database,
                          "events",project_id,task_id)

    @app.post(root,status_code=201)
    async def submit(project_id:str,body:Submit,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,("task.submit","task.read"),PostgresTaskIntentStore,
            intent_database,"submit",project_id,body.target_agent,body.objective,body.request_key,
            body.capabilities,[ref.model_dump() for ref in body.context_refs],
            max_tokens=body.max_tokens,max_runtime_seconds=body.max_runtime_seconds)

    @app.post(task+"/cancel")
    async def cancel(project_id:str,task_id:str,body:Revision,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,("task.cancel","task.read"),PostgresTaskIntentStore,
                          intent_database,"cancel",project_id,task_id,expected_revision=body.expected_revision)

    @app.get(task+"/execution")
    async def execution(project_id:str,task_id:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"task.read",PostgresExecutionAttempts,attempt_database,
                          "get",project_id,task_id)

    if browser_port is not None and service:
        raise ValueError("Task dashboards require the human listener")

    if not service:
        @app.get("/v1/projects/{project_id}/execution-inventory")
        async def execution_inventory(project_id:str,limit:Annotated[int,Query(ge=1,le=MAX_EXECUTION_PAGE)]=25,
                                      after:str|None=None,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"task.read",PostgresExecutionAttempts,attempt_database,
                              "inventory",project_id,limit=limit,after=after)

        @app.get("/v1/projects/{project_id}/execution-usage")
        async def usage(project_id:str,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.read","task.usage.read"),usage_store,
                              attempt_database,"summary",project_id)

        if browser_port is not None:
            from .native_finops_dashboard import install_finops_dashboard
            install_finops_dashboard(app,browser_port,usage,accounting_version=accounting_version)

        @app.post(task+"/decision")
        async def decision(project_id:str,task_id:str,body:Decision,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.approve","task.read"),PostgresTaskIntentStore,
                intent_database,"decide",project_id,task_id,body.approved,
                expected_revision=body.expected_revision,binding=body.binding)

        @app.post(task+"/admission/preview")
        async def admission_preview(project_id:str,task_id:str,body:Worker,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.execution.approve","task.read"),admission_store,
                              admission_database,"preview",project_id,task_id,body.worker)

        @app.post(task+"/admission/approve")
        async def admission_approve(project_id:str,task_id:str,body:Admission,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.execution.approve","task.read"),admission_store,
                admission_database,"approve",project_id,task_id,body.worker,binding=body.binding,consent=body.consent)

        @app.get(task+"/claim/handoff")
        async def claim_handoff(project_id:str,task_id:str,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.local_dispatch.approve","task.read"),dispatch_store,
                              dispatch_database,"claim_handoff",project_id,task_id)

        @app.post(task+"/dispatch/preview")
        async def dispatch_preview(project_id:str,task_id:str,body:ClaimRef,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.local_dispatch.approve","task.read"),dispatch_store,
                              dispatch_database,"preview",project_id,task_id,body.claim_id)

        @app.post(task+"/dispatch/approve")
        async def dispatch_approve(project_id:str,task_id:str,body:DispatchConsent,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.local_dispatch.approve","task.read"),dispatch_store,
                dispatch_database,"approve",project_id,task_id,body.claim_id,
                dispatch_binding=body.dispatch_binding,consent=body.consent)

        @app.post(task+"/execution/recover")
        async def recover(project_id:str,task_id:str,body:Recovery,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.execution.recover","task.read"),PostgresExecutionAttempts,
                              attempt_database,"recover_expired",project_id,task_id,claim_id=body.claim_id,consent=body.consent)
        if browser_port is not None:
            from .native_task_review import install_task_review

            async def review_decision(project_id,task_id,body,authorization):
                return await decision(project_id,task_id,Decision(approved=body.approved,
                    expected_revision=body.expected_revision,binding=body.binding),authorization)

            install_task_review(app,browser_port,list_tasks=list_tasks,get_task=get_task,
                read_events=events,read_execution=execution,decide=review_decision)
            from .native_execution_review import install_execution_review
            install_execution_review(app,browser_port,get_task=get_task,execution=execution,inventory=execution_inventory,
                admission_preview=admission_preview,admission_approve=admission_approve,
                dispatch_preview=dispatch_preview,dispatch_approve=dispatch_approve,claim_handoff=claim_handoff)
            from .native_worker_recovery_console import install_worker_recovery_console
            from .postgres_worker_recovery import PostgresWorkerRecovery

            async def recovery_preview(authorization,project,workers):
                return await call(authorization,("task.execution.recover","task.read"),PostgresWorkerRecovery,
                                  attempt_database,"preview",project,workers)

            async def recovery_quarantine(authorization,project,workers,**kwargs):
                return await call(authorization,("task.execution.recover","task.read"),PostgresWorkerRecovery,
                                  attempt_database,"quarantine",project,workers,**kwargs)

            install_worker_recovery_console(app,browser_port,preview=recovery_preview,quarantine=recovery_quarantine)
    else:
        if enable_task_claim_next:
            @app.post("/v1/projects/{project_id}/execution/claim-next")
            async def claim_next(project_id:str,body:ClaimNext,authorization:list[str]|None=Header(default=None)):
                return await call(authorization,("task.execution.claim","task.read"),admission_store,
                                  admission_database,"claim_next",project_id,body.task_ids)

            async def bounded_claim(project_id,body,request,authorization,method,**options):
                stop=Event()
                operation=asyncio.create_task(call(authorization,("task.execution.claim","task.read"),
                    admission_store,admission_database,method,project_id,body.task_ids,
                    max_rounds=body.max_rounds,interval_ms=body.interval_ms,stop=stop,**options))
                try:
                    while not operation.done():
                        await asyncio.wait({operation},timeout=0.1)
                        if not operation.done() and await request.is_disconnected():
                            stop.set()
                    return await operation
                finally:
                    stop.set()
                    # A running database call is not safely cancellable.
                    # Consume its result if the enclosing request is cancelled.
                    operation.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)

            @app.post("/v1/projects/{project_id}/execution/claim-batch")
            async def claim_batch(project_id:str,body:ClaimBatch,request:Request,
                                  authorization:list[str]|None=Header(default=None)):
                return await bounded_claim(project_id,body,request,authorization,"claim_batch")

            @app.post("/v1/projects/{project_id}/execution/claim-supervised")
            async def claim_supervised(project_id:str,body:ClaimSupervised,request:Request,
                                       authorization:list[str]|None=Header(default=None)):
                return await bounded_claim(project_id,body,request,authorization,"claim_supervised",
                    max_batches=body.max_batches,cooldown_ms=body.cooldown_ms)

        @app.get(task+"/admission/handoff")
        async def admission_handoff(project_id:str,task_id:str,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.execution.claim","task.read"),admission_store,
                              admission_database,"handoff",project_id,task_id)

        @app.get(task+"/dispatch/handoff")
        async def dispatch_handoff(project_id:str,task_id:str,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.local_dispatch.run","task.read"),dispatch_store,
                              dispatch_database,"dispatch_handoff",project_id,task_id)

        @app.post(task+"/admission/claim")
        async def claim(project_id:str,task_id:str,body:Claim,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("task.execution.claim","task.read"),admission_store,
                              admission_database,"claim",project_id,task_id,binding=body.binding)

        @app.post(task+"/dispatch/run")
        async def run(project_id:str,task_id:str,body:Dispatch,authorization:list[str]|None=Header(default=None)):
            actor=await principal(authorization,("task.local_dispatch.run","task.read"))
            if slot.locked():
                raise HTTPException(503,"Local dispatch busy")
            async with slot:
                try:
                    runner=PostgresLocalDispatch(guard(dispatch_database,actor),client=local_client,
                                                 accounting_version=accounting_version)
                    return await runner.run(actor,project_id,task_id,body.claim_id,dispatch_binding=body.dispatch_binding)
                except (AccessDenied,NotFound,ContentRejected):
                    raise HTTPException(404,"Not found") from None
                except Conflict:
                    raise HTTPException(409,"Task state changed; inspect current state") from None
                except GatewayUnavailable:
                    raise HTTPException(503,"Local dispatch unavailable; inspect current state") from None
                except (ValueError,TypeError):
                    raise HTTPException(422,"Invalid task request") from None
    return app

