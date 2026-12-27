"""Explicit native brokered action HTTP; no arbitrary handler or credential inputs."""
import asyncio
from typing import Annotated

from fastapi import Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Strict

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .postgres_persistence import PostgresDatabase
from .postgres_approved_actions import ExternalActionUnavailable, MAX_ACTION_PAGE
from .postgres_credential_broker import PostgresBrokeredActions
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry, workload_required

Bool=Annotated[bool,Strict()]


class Body(BaseModel):
    model_config=ConfigDict(extra="forbid")


class Submit(Body):
    kind:str
    payload:dict
    request_key:str


class Preview(Body):
    worker:str


class Decision(Preview):
    approval_binding:str
    approved:Bool


class Run(Body):
    approval_binding:str


class Recovery(Body):
    consent:Bool


class Reconcile(Recovery):
    finding:str
    evidence:str


def create_postgres_action_app(database,handlers,providers,bindings,verifier,*,audit_store,workloads=None,browser_port=None):
    """Operator-only configuration; use a verified CredentialActionRuntimeRole.

    Both listeners can read and submit, only humans review and reconcile, and
    only certificate-bound workers can run. Providers and fixed destinations
    are supplied by trusted startup code, never by HTTP requests.
    """
    if (not isinstance(database,PostgresDatabase)
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)
            or (workloads is None and type(bindings) is not NativeHumanBindings)
            or (workloads is not None and (type(bindings) is not NativeServiceBindings
                or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store))):
        raise ValueError("explicit native broker role and matching identity configuration required")
    # Validate and freeze configured broker-only bindings without connecting to
    # PostgreSQL or fetching credentials. Each request gets its own actor guard.
    configured=PostgresBrokeredActions(database,handlers,providers)
    service=workloads is not None
    if service and browser_port is not None:
        raise ValueError("action review is human-only")
    guard=_ServiceDatabase if service else _HumanDatabase
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,
                                               database_type=guard,workloads=workloads)
    root="/v1/projects/{project_id}/actions"
    action=root+"/{action_id}"
    slot=asyncio.Semaphore(1)

    def store(db):
        return PostgresBrokeredActions(db,configured._handlers,configured._providers)

    async def principal(authorization,scope):
        actor=await principal_for(authorization,scope)
        if not service and await asyncio.to_thread(workload_required,audit_store,actor):
            raise HTTPException(403,"Workload listener required")
        return actor

    async def call(authorization,scope,method,project,*args,**kwargs):
        actor=await principal(authorization,scope)
        try:
            return await invoke(store,database,method,actor,project,*args,**kwargs)
        except (AccessDenied,NotFound,ContentRejected):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Action state changed; inspect current state") from None
        except (ValueError,TypeError):
            raise HTTPException(422,"Invalid action request") from None

    @app.post(root,status_code=201)
    async def submit(project_id:str,body:Submit,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,("action.submit","action.read"),"submit",
                          project_id,body.kind,body.payload,body.request_key)

    @app.get(action)
    async def get_action(project_id:str,action_id:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"action.read","get",project_id,action_id)

    if not service:
        @app.get(root)
        async def list_actions(project_id:str,limit:Annotated[int,Query(ge=1,le=MAX_ACTION_PAGE)]=25,
                               after:str|None=None,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"action.read","list",project_id,limit=limit,after=after)

        @app.post(action+"/preview")
        async def preview(project_id:str,action_id:str,body:Preview,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("action.approve","action.read"),"preview",
                              project_id,action_id,body.worker)

        @app.post(action+"/decision")
        async def decide(project_id:str,action_id:str,body:Decision,authorization:list[str]|None=Header(default=None)):
            binding=await call(authorization,("action.approve","action.read"),"decide",
                project_id,action_id,body.worker,approval_binding=body.approval_binding,approved=body.approved)
            return {"approval_binding":binding,"approved":body.approved}

        @app.post(action+"/recover")
        async def recover(project_id:str,action_id:str,body:Recovery,authorization:list[str]|None=Header(default=None)):
            status=await call(authorization,("action.manage","action.read"),"recover_expired",
                              project_id,action_id,consent=body.consent)
            return {"status":status}

        @app.post(action+"/reconcile")
        async def reconcile(project_id:str,action_id:str,body:Reconcile,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,("action.manage","action.read"),"reconcile",
                project_id,action_id,finding=body.finding,evidence=body.evidence,consent=body.consent)
        if browser_port is not None:
            from .native_action_review import install_action_review
            install_action_review(app,browser_port,get_action=get_action,preview=preview,decide=decide,
                                  list_actions=list_actions)
            from .native_action_recovery import install_action_recovery

            async def recovery_preview(project_id,action_id,authorization,**kwargs):
                return await call(authorization,("action.manage","action.read"),"preview_recovery",
                                  project_id,action_id,**kwargs)

            async def recovery_confirm(project_id,action_id,authorization,**kwargs):
                return await call(authorization,("action.manage","action.read"),"confirm_recovery",
                                  project_id,action_id,**kwargs)

            install_action_recovery(app,browser_port,preview=recovery_preview,confirm=recovery_confirm)

    else:
        @app.post(action+"/run")
        async def run(project_id:str,action_id:str,body:Run,authorization:list[str]|None=Header(default=None)):
            actor=await principal(authorization,("action.execute","action.read","action.credential.use"))
            if slot.locked():
                raise HTTPException(503,"Action listener busy")
            async with slot:
                try:
                    runner=store(guard(database,actor))
                    return await runner.run(actor,project_id,action_id,approval_binding=body.approval_binding)
                except (AccessDenied,NotFound,ContentRejected):
                    raise HTTPException(404,"Not found; inspect current state") from None
                except Conflict:
                    raise HTTPException(409,"Action state changed; inspect current state") from None
                except ExternalActionUnavailable:
                    raise HTTPException(503,"External outcome uncertain; inspect current state; do not retry") from None
                except (ValueError,TypeError):
                    raise HTTPException(422,"Invalid action request; inspect current state") from None
    return app
