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
                                          audit_store, workloads=None):
    """Opt-in, operator-verified v18/v19 execution role; no provider routes."""
    service = workloads is not None
    if (not isinstance(execution_database, PostgresDatabase)
            or not isinstance(verifier, TokenVerifier) or not isinstance(audit_store, ContextStore)
            or (not service and type(bindings) is not NativeHumanBindings)
            or (service and (type(bindings) is not NativeServiceBindings
                or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store))):
        raise ValueError("explicit native scheduler role and matching identity configuration required")
    guard = _ServiceDatabase if service else _HumanDatabase
    app, principal_for, invoke = _native_http_base(bindings, verifier, audit_store,
        database_type=guard, workloads=workloads)
    root = "/v1/projects/{project_id}/workflows/{workflow_id}/schedule"

    async def call(authorization, operation, method, project, workflow, *args, **kwargs):
        actor = await principal_for(authorization,(operation,"task.read","context.read"))
        if not service and await asyncio.to_thread(workload_required,audit_store,actor):
            raise HTTPException(403,"Workload listener required")
        try:
            return await invoke(PostgresWorkflowScheduler,execution_database,method,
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
    return app
