"""Opt-in certificate-bound native execution outbox pull API."""
from typing import Annotated

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, Strict

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .postgres_api import _native_http_base
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .postgres_execution_outbox import PostgresExecutionOutbox
from .postgres_persistence import PostgresDatabase
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry


class Receipt(BaseModel):
    model_config=ConfigDict(extra="forbid")
    token:str
    acknowledged:Annotated[bool,Strict()]


def create_postgres_outbox_app(database,bindings,verifier,*,audit_store,workloads):
    """Only the verified workload TLS listener may expose the delivery role.

    The operator must verify the actual OutboxRuntimeRole grants and endpoint.
    No task dispatch, producer insertion, subscription or arbitrary callbacks.
    """
    if (not isinstance(database,PostgresDatabase)
            or type(bindings) is not NativeServiceBindings
            or not isinstance(verifier,TokenVerifier)
            or not isinstance(audit_store,ContextStore)
            or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store):
        raise ValueError("explicit native delivery role and workload identity required")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,
        database_type=_ServiceDatabase,workloads=workloads)
    root="/v1/projects/{project_id}/execution-events"

    async def call(authorization,method,project,*args,**kwargs):
        actor=await principal_for(authorization,("task.outbox.deliver","task.read"))
        try:
            return await invoke(PostgresExecutionOutbox,database,method,actor,project,*args,**kwargs)
        except (AccessDenied,NotFound,ContentRejected):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Delivery state changed; inspect current state") from None
        except ValueError:
            raise HTTPException(422,"Invalid delivery request") from None

    @app.post(root+"/claim")
    async def claim(project_id:str,authorization:list[str]|None=Header(default=None)):
        return {"delivery":await call(authorization,"claim",project_id)}

    @app.post(root+"/{event_id}/finish")
    async def finish(project_id:str,event_id:str,body:Receipt,authorization:list[str]|None=Header(default=None)):
        status=await call(authorization,"finish",project_id,event_id,body.token,
                          acknowledged=body.acknowledged)
        return {"status":status}
    return app
