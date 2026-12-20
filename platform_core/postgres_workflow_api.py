"""Explicit human-only native workflow authoring/read resource server."""
import asyncio

from fastapi import Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_persistence import PostgresDatabase
from .postgres_workflow_registry import PostgresWorkflowRegistry
from .token_verifier import TokenVerifier
from .workload_identity import workload_required


class GraphWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dependencies: dict[StrictStr, list[StrictStr]] = Field(min_length=1, max_length=32)
    request_key: StrictStr | None = Field(default=None, min_length=1, max_length=128)


class CloseWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_digest: StrictStr = Field(min_length=71, max_length=71)
    consent: StrictBool


def create_postgres_workflow_app(context_database, attempt_database, bindings, verifier, *, audit_store):
    """Operator-verified native role connections; no migration or runtime launch."""
    if (not isinstance(context_database, PostgresDatabase)
            or not isinstance(attempt_database, PostgresDatabase)
            or context_database.target.database != attempt_database.target.database
            or context_database.target.role == attempt_database.target.role
            or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier, TokenVerifier)
            or not isinstance(audit_store, ContextStore)):
        raise ValueError("explicit separate native workflow roles and human bindings required")
    app, principal_for, _ = _native_http_base(bindings, verifier, audit_store, database_type=_HumanDatabase)
    root = "/v1/projects/{project_id}/workflows"

    async def call(authorization, scopes, method, project, *args, **kwargs):
        actor = await principal_for(authorization, scopes)
        if await asyncio.to_thread(workload_required, audit_store, actor):
            raise HTTPException(403, "Workload listener required")
        def operation():
            registry = PostgresWorkflowRegistry(_HumanDatabase(context_database, actor),
                                                _HumanDatabase(attempt_database, actor))
            return getattr(registry, method)(actor, project, *args, **kwargs)
        try:
            return await asyncio.to_thread(operation)
        except (AccessDenied, NotFound, ContentRejected):
            raise HTTPException(404, "Not found") from None
        except Conflict:
            raise HTTPException(409, "Workflow graph or prerequisites changed") from None
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid workflow request") from None

    @app.post(root + "/predecessors", status_code=201)
    async def predecessors(project_id: str, body: GraphWrite, authorization: list[str] | None = Header(default=None)):
        scopes = ("task.read", "task.submit", "context.write")
        if body.request_key is not None:
            scopes += ("context.read",)
        return await call(authorization, scopes,
                          "publish_predecessors", project_id, body.dependencies, request_key=body.request_key)

    @app.post(root, status_code=201)
    async def create(project_id: str, body: GraphWrite, authorization: list[str] | None = Header(default=None)):
        scopes = ("task.read", "task.submit", "context.write")
        if body.request_key is not None:
            scopes += ("context.read",)
        return await call(authorization, scopes,
                          "create", project_id, body.dependencies, request_key=body.request_key)

    @app.get(root + "/{workflow_id}")
    async def get(project_id: str, workflow_id: str, digest: str = Query(min_length=71, max_length=71),
                  authorization: list[str] | None = Header(default=None)):
        return await call(authorization, ("task.read", "task.submit", "context.read"),
                          "get", project_id, workflow_id, expected_digest=digest)

    @app.post(root + "/{workflow_id}/close")
    async def close(project_id: str, workflow_id: str, body: CloseWrite,
                    authorization: list[str] | None = Header(default=None)):
        return await call(authorization, ("task.read", "task.submit", "context.read", "context.write"),
                          "close", project_id, workflow_id, expected_digest=body.expected_digest,
                          consent=body.consent)

    return app

