"""Separate native human scheduler and verified workload claim listeners."""
import asyncio

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool, StrictStr

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_persistence import PostgresDatabase
from .postgres_workflow_scheduler import PostgresWorkflowScheduler
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry, workload_required


class ScopePin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_digest: StrictStr


class Preview(ScopePin):
    worker: StrictStr


class Approve(Preview):
    schedule_binding: StrictStr
    consent: StrictBool


class Claim(ScopePin):
    task_id: StrictStr
    binding: StrictStr


def create_postgres_workflow_scheduler_app(execution_database, bindings, verifier, *,
                                          audit_store, workloads=None, outbox_database=None,
                                          require_project_claim_fence=False):
    """Opt-in, operator-verified v18/v19 execution role; no provider routes."""
    if type(require_project_claim_fence) is not bool:
        raise ValueError("explicit project claim fence flag required")
    service = workloads is not None
    if (not isinstance(execution_database, PostgresDatabase)
            or not isinstance(verifier, TokenVerifier) or not isinstance(audit_store, ContextStore)
            or (not service and type(bindings) is not NativeHumanBindings)
            or (service and (type(bindings) is not NativeServiceBindings
                or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store))):
        raise ValueError("explicit native scheduler role and matching identity configuration required")
    if outbox_database is not None and (
            not service or not isinstance(outbox_database,PostgresDatabase)
            or outbox_database.target.database != execution_database.target.database
            or outbox_database.target.role == execution_database.target.role):
        raise ValueError("separate workload outbox role required")
    guard = _ServiceDatabase if service else _HumanDatabase
    app, principal_for, invoke = _native_http_base(bindings, verifier, audit_store,
        database_type=guard, workloads=workloads)
    root = "/v1/projects/{project_id}/workflows/{workflow_id}/schedule"

    def scheduler_store(database):
        return PostgresWorkflowScheduler(database,require_project_claim_fence=require_project_claim_fence)

    async def call(authorization, operation, method, project, workflow, *args, **kwargs):
        actor = await principal_for(authorization,(operation,"task.read","context.read"))
        if not service and await asyncio.to_thread(workload_required,audit_store,actor):
            raise HTTPException(403,"Workload listener required")
        try:
            return await invoke(scheduler_store,execution_database,method,
                                actor,project,workflow,*args,**kwargs)
        except (NotFound,AccessDenied,ContentRejected):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Workflow scheduling state changed; inspect current state") from None
        except (ValueError,TypeError):
            raise HTTPException(422,"Invalid workflow scheduling request") from None

    if not service:
        @app.post(root+"/preview")
        async def preview(project_id: str, workflow_id: str, body: Preview,
                          authorization: list[str] | None = Header(default=None)):
            return await call(authorization,"task.execution.approve","preview",
                project_id,workflow_id,body.worker,expected_digest=body.expected_digest)

        @app.post(root+"/approve")
        async def approve(project_id: str, workflow_id: str, body: Approve,
                          authorization: list[str] | None = Header(default=None)):
            return await call(authorization,"task.execution.approve","approve",
                project_id,workflow_id,body.worker,expected_digest=body.expected_digest,
                schedule_binding=body.schedule_binding,consent=body.consent)
    else:
        @app.post(root+"/claim")
        async def claim(project_id: str, workflow_id: str, body: Claim,
                        authorization: list[str] | None = Header(default=None)):
            return await call(authorization,"task.execution.claim","claim",project_id,
                workflow_id,body.task_id,expected_digest=body.expected_digest,binding=body.binding)
        if outbox_database is not None:
            async def poll(authorization,method,project,workflow,digest):
                actor=await principal_for(authorization,("task.execution.claim","task.read",
                                                        "context.read","task.outbox.deliver"))
                try:
                    def operation():
                        scheduler=PostgresWorkflowScheduler(_ServiceDatabase(execution_database,actor),
                            outbox_database=_ServiceDatabase(outbox_database,actor),
                            require_project_claim_fence=require_project_claim_fence)
                        return getattr(scheduler,method)(actor,project,workflow,expected_digest=digest)
                    return await asyncio.to_thread(operation)
                except (NotFound,AccessDenied,ContentRejected):
                    raise HTTPException(404,"Not found") from None
                except Conflict:
                    raise HTTPException(409,"Workflow scheduling state changed; inspect current state") from None
                except (ValueError,TypeError):
                    raise HTTPException(422,"Invalid workflow scheduling request") from None

            @app.post(root+"/pending-claim")
            async def pending_claim(project_id: str,workflow_id: str,body: ScopePin,
                                    authorization: list[str] | None = Header(default=None)):
                return await poll(authorization,"pending_claim",project_id,workflow_id,body.expected_digest)

            @app.post(root+"/claim-next")
            async def claim_next(project_id: str,workflow_id: str,body: ScopePin,
                                 authorization: list[str] | None = Header(default=None)):
                return await poll(authorization,"claim_next",project_id,workflow_id,body.expected_digest)
            @app.post(root+"/worker-step")
            async def worker_step(project_id: str,workflow_id: str,body: ScopePin,
                                  authorization: list[str] | None = Header(default=None)):
                return await poll(authorization,"worker_step",project_id,workflow_id,body.expected_digest)
    return app

