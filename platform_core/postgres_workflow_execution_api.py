"""Opt-in separate native workflow execution and recovery listeners."""
import asyncio

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .model_gateway import GatewayUnavailable
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_persistence import PostgresDatabase
from .postgres_workflow_execution import PostgresWorkflowDispatch, PostgresWorkflowRecovery
from .postgres_workflow_monitor import PostgresWorkflowMonitor
from .postgres_workflow_history import PostgresWorkflowHistory
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry, workload_required


class WorkflowPin(BaseModel):
    model_config=ConfigDict(extra="forbid")
    expected_digest: StrictStr=Field(min_length=71,max_length=71)


class DiscoveryQuery(BaseModel):
    model_config=ConfigDict(extra="forbid")
    query: StrictStr | None=Field(default=None,min_length=1,max_length=128)
    state: StrictStr | None=Field(default=None,min_length=1,max_length=32)
    after: StrictStr | None=Field(default=None,min_length=1,max_length=128)
    limit: StrictInt=Field(default=10,ge=1,le=20)


class HistoryQuery(WorkflowPin):
    task_id: StrictStr | None=Field(default=None,min_length=1,max_length=128)
    event_kind: StrictStr | None=Field(default=None,min_length=1,max_length=64)


class ClaimPin(WorkflowPin):
    claim_id: StrictStr=Field(min_length=1,max_length=128)


class DispatchPin(ClaimPin):
    dispatch_binding: StrictStr=Field(min_length=71,max_length=71)


class DispatchConsent(DispatchPin):
    consent: StrictBool


class RecoveryConsent(ClaimPin):
    consent: StrictBool


def create_postgres_workflow_execution_app(attempt_database,dispatch_database,bindings,verifier,*,
                                            audit_store,workloads=None,local_client=None,accounting_version=18,browser_port=None):
    service=workloads is not None
    if (not isinstance(attempt_database,PostgresDatabase)
            or not isinstance(dispatch_database,PostgresDatabase)
            or attempt_database.target.database!=dispatch_database.target.database
            or attempt_database.target.role==dispatch_database.target.role
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)
            or type(accounting_version) is not int or accounting_version not in (18,19)
            or (not service and (type(bindings) is not NativeHumanBindings or local_client is not None))
            or (service and (type(bindings) is not NativeServiceBindings
                or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store))):
        raise ValueError("explicit native workflow execution roles and identity configuration required")
    if browser_port is not None and service:
        raise ValueError("workflow dashboard requires the human listener")
    guard=_ServiceDatabase if service else _HumanDatabase
    app,principal_for,_=_native_http_base(bindings,verifier,audit_store,database_type=guard,workloads=workloads)
    root="/v1/projects/{project_id}/workflows/{workflow_id}/tasks/{task_id}"
    slot=asyncio.Semaphore(1)

    async def actor_for(authorization,operation):
        actor=await principal_for(authorization,(operation,"task.read","context.read"))
        if not service and await asyncio.to_thread(workload_required,audit_store,actor):
            raise HTTPException(403,"Workload listener required")
        return actor

    async def invoke(authorization,operation,method,project,workflow,task,body,*,recovery=False,**kwargs):
        actor=await actor_for(authorization,operation)
        def operation_call():
            store=(PostgresWorkflowRecovery(guard(attempt_database,actor),workflow,body.expected_digest)
                   if recovery else PostgresWorkflowDispatch(guard(dispatch_database,actor),workflow,
                        body.expected_digest,accounting_version=accounting_version))
            return getattr(store,method)(actor,project,task,claim_id=body.claim_id,**kwargs)
        try:
            return await asyncio.to_thread(operation_call)
        except (AccessDenied,NotFound,ContentRejected):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Workflow execution state changed; inspect current state") from None
        except (ValueError,TypeError):
            raise HTTPException(422,"Invalid workflow execution request") from None

    if not service:
        async def read_snapshot(project_id,workflow_id,body,authorization):
            actor=await actor_for(authorization,"task.execution.recover")
            try:
                monitor=PostgresWorkflowMonitor(guard(attempt_database,actor))
                return await asyncio.to_thread(monitor.snapshot,actor,project_id,workflow_id,
                                               expected_digest=body.expected_digest)
            except (AccessDenied,NotFound,ContentRejected):
                raise HTTPException(404,"Not found") from None
            except Conflict:
                raise HTTPException(409,"Workflow state changed; inspect current state") from None
            except (ValueError,TypeError):
                raise HTTPException(422,"Invalid workflow monitor request") from None

        async def read_catalog(project_id,body,authorization):
            actor=await actor_for(authorization,"task.execution.recover")
            try:
                store=PostgresWorkflowHistory(guard(attempt_database,actor))
                return await asyncio.to_thread(store.discover,actor,project_id,**body.model_dump())
            except (AccessDenied,NotFound,ContentRejected):
                raise HTTPException(404,"Not found") from None
            except Conflict:
                raise HTTPException(409,"Workflow discovery unavailable; narrow search or inspect current state") from None
            except (ValueError,TypeError):
                raise HTTPException(422,"Invalid workflow discovery request") from None

        async def read_history(project_id,workflow_id,body,authorization):
            actor=await actor_for(authorization,"task.execution.recover")
            try:
                store=PostgresWorkflowHistory(guard(attempt_database,actor))
                return await asyncio.to_thread(store.history,actor,project_id,workflow_id,**body.model_dump())
            except (AccessDenied,NotFound,ContentRejected):
                raise HTTPException(404,"Not found") from None
            except Conflict:
                raise HTTPException(409,"Workflow history unavailable; inspect current state") from None
            except (ValueError,TypeError):
                raise HTTPException(422,"Invalid workflow history request") from None

        @app.post("/v1/projects/{project_id}/workflows/discover")
        async def discover(project_id:str,body:DiscoveryQuery,authorization:list[str]|None=Header(default=None)):
            return await read_catalog(project_id,body,authorization)

        @app.post("/v1/projects/{project_id}/workflows/{workflow_id}/history")
        async def history(project_id:str,workflow_id:str,body:HistoryQuery,
                          authorization:list[str]|None=Header(default=None)):
            return await read_history(project_id,workflow_id,body,authorization)

        @app.post("/v1/projects/{project_id}/workflows/{workflow_id}/monitor")
        async def snapshot(project_id:str,workflow_id:str,body:WorkflowPin,
                           authorization:list[str]|None=Header(default=None)):
            return await read_snapshot(project_id,workflow_id,body,authorization)

        @app.post(root+"/dispatch/preview")
        async def preview(project_id:str,workflow_id:str,task_id:str,body:ClaimPin,
                          authorization:list[str]|None=Header(default=None)):
            return await invoke(authorization,"task.local_dispatch.approve","preview",project_id,
                                workflow_id,task_id,body)

        @app.post(root+"/dispatch/approve")
        async def approve(project_id:str,workflow_id:str,task_id:str,body:DispatchConsent,
                          authorization:list[str]|None=Header(default=None)):
            return await invoke(authorization,"task.local_dispatch.approve","approve",project_id,
                                workflow_id,task_id,body,dispatch_binding=body.dispatch_binding,consent=body.consent)

        @app.post(root+"/recovery/inspect")
        async def inspect(project_id:str,workflow_id:str,task_id:str,body:ClaimPin,
                          authorization:list[str]|None=Header(default=None)):
            return await invoke(authorization,"task.execution.recover","inspect",project_id,
                                workflow_id,task_id,body,recovery=True)

        @app.post(root+"/recovery/quarantine")
        async def quarantine(project_id:str,workflow_id:str,task_id:str,body:RecoveryConsent,
                             authorization:list[str]|None=Header(default=None)):
            return await invoke(authorization,"task.execution.recover","recover_expired",project_id,
                                workflow_id,task_id,body,recovery=True,consent=body.consent)
        if browser_port is not None:
            from .native_workflow_dashboard import install_workflow_dashboard
            install_workflow_dashboard(app,browser_port,read_snapshot,quarantine,WorkflowPin,RecoveryConsent,
                                       read_catalog=read_catalog,read_history=read_history,
                                       CatalogBody=DiscoveryQuery,HistoryBody=HistoryQuery)
    else:
        @app.post(root+"/dispatch/run")
        async def run(project_id:str,workflow_id:str,task_id:str,body:DispatchPin,
                      authorization:list[str]|None=Header(default=None)):
            actor=await actor_for(authorization,"task.local_dispatch.run")
            if slot.locked():
                raise HTTPException(503,"Local dispatch busy")
            async with slot:
                try:
                    runner=PostgresWorkflowDispatch(guard(dispatch_database,actor),workflow_id,
                        body.expected_digest,client=local_client,accounting_version=accounting_version)
                    return await runner.run(actor,project_id,task_id,body.claim_id,
                                            dispatch_binding=body.dispatch_binding)
                except (AccessDenied,NotFound,ContentRejected):
                    raise HTTPException(404,"Not found") from None
                except Conflict:
                    raise HTTPException(409,"Workflow execution state changed; inspect current state") from None
                except GatewayUnavailable:
                    raise HTTPException(503,"Local dispatch unavailable; inspect current state") from None
                except (ValueError,TypeError):
                    raise HTTPException(422,"Invalid workflow execution request") from None
    return app
