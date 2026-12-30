"""Experimental FastAPI resource-server foundation; no global app or server.

An operator must explicitly provide a configured token verifier and trusted
identity mappings. This module does not provide TLS termination, an identity
provider, remote MCP, or production deployment controls.
Never bind it to an untrusted network until those controls have been provided.
"""

import asyncio
import base64
import binascii
import re
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, ConfigDict, Strict

from .artifact_store import ArtifactStore, MAX_ARTIFACT_BYTES
from .application_registry import ApplicationRegistry
from .body_limit import BodyLimitMiddleware
from .context_store import AccessDenied, Conflict, ContextStore, IntegrityError, NotFound
from .handoff_store import HandoffStore
from .identity_map import IdentityMap, IdentityNotMapped
from .token_verifier import InsufficientScope, IntrospectionUnavailable, InvalidToken, TokenVerifier
from .semantic_memory import EmbeddingUnavailable, SemanticMemory
from .project_admin import ProjectAdministration
from .model_gateway import GatewayUnavailable, ModelGateway
from .agent_registry import AgentRegistry
from .task_store import TaskStore
from .task_runner import LocalTaskRunner
from .approved_actions import ApprovedActions


_BEARER = re.compile(r"(?i:Bearer) ([A-Za-z0-9._~+/-]+=*)\Z")


class ContextWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str
    content: str
    context_id: str | None = None
    expected_version: Annotated[int, Strict()] = 0


class ApplicationWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    client_kind: str
    transport: str


class ApplicationStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str


class ProjectWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: str


class MembershipWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None
    expected_role: str | None


class ModelMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str
    content: str


class CompletionWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messages: list[ModelMessage]
    max_tokens: Annotated[int, Strict()] = 256


class ContextReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context_id: str
    version: Annotated[int, Strict()]


class TaskWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str
    objective: str
    idempotency_key: str
    capabilities: list[str]
    context_refs: list[ContextReference]
    max_tokens: Annotated[int, Strict()] = 256
    max_runtime_seconds: Annotated[int, Strict()] = 60


class ActionWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    payload: dict
    idempotency_key: str


class TaskRevision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: Annotated[int, Strict()]


class TaskDecision(TaskRevision):
    approved: Annotated[bool, Strict()]


class ArtifactWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str
    content_base64: str


class HandoffWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str
    instructions: str
    context_refs: list[ContextReference]


def create_app(store: ContextStore, identities: IdentityMap, verifier: TokenVerifier, *, memory=None, gateway=None,
               orchestrator=None, actions=None, workloads=None, knowledge_memory=None, meko_control=None) -> FastAPI:
    """Construct an app only with trusted, explicitly configured dependencies.

    Each request re-introspects the token, maps its issuer and subject, and then
    checks current project membership. Mapping and project checks use separate
    transactions, so an already-started request may finish after revocation.
    """
    if not isinstance(store, ContextStore) or not isinstance(identities, IdentityMap):
        raise TypeError("store and identities must be configured explicitly")
    if identities._store is not store or not isinstance(verifier, TokenVerifier):
        raise ValueError("identity map must use this store and verifier must be configured")
    if actions is not None and (not isinstance(actions, ApprovedActions) or actions._store is not store):
        raise ValueError("approved actions must use this context store")
    if workloads is not None:
        from .workload_identity import WorkloadRegistry
        if not isinstance(workloads,WorkloadRegistry) or workloads._store is not store:
            raise ValueError('workload registry must use this context store')
    artifacts = ArtifactStore(store)
    handoffs = HandoffStore(store)
    applications = ApplicationRegistry(store)
    administration = ProjectAdministration(store)
    if memory is not None and (not isinstance(memory, SemanticMemory) or memory._store is not store):
        raise ValueError("semantic memory must use this context store")
    if gateway is not None and (not isinstance(gateway, ModelGateway) or gateway._store is not store):
        raise ValueError("model gateway must use this context store")
    agents = AgentRegistry(gateway.registry) if gateway is not None else None
    tasks = TaskStore(agents) if agents is not None else None
    runner = LocalTaskRunner(tasks, gateway) if tasks is not None else None
    if orchestrator is not None and (tasks is None or getattr(orchestrator, "_store", None) is not store
                                     or not callable(getattr(orchestrator, "start", None))
                                     or not callable(getattr(orchestrator, "status", None))):
        raise ValueError("orchestrator must use this store and provide explicit dispatch/status methods")
    app = FastAPI(title="Local context API prototype", docs_url=None, redoc_url=None, openapi_url=None)
    from .telemetry import TelemetryMiddleware
    app.add_middleware(TelemetryMiddleware)
    app.add_middleware(BodyLimitMiddleware, max_body_bytes=2 * 1024 * 1024)
    if workloads is not None:
        from .workload_identity import WorkloadMiddleware
        app.add_middleware(WorkloadMiddleware,registry=workloads)
    from .http_audit import HTTPAuditMiddleware
    app.add_middleware(HTTPAuditMiddleware, store=store)

    setup_files = Path(__file__).with_name("static")
    setup_headers = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    }

    @app.get("/setup", include_in_schema=False)
    async def setup_page():
        return FileResponse(setup_files / "setup.html", media_type="text/html", headers=setup_headers)

    @app.get("/setup-assets/{name}", include_in_schema=False)
    async def setup_asset(name: str):
        media = {"setup.js": "text/javascript", "setup.css": "text/css", "executions.js": "text/javascript", "actions.js": "text/javascript", "knowledge.js": "text/javascript"}
        if name not in media:
            raise HTTPException(404, "Not found")
        return FileResponse(setup_files / name, media_type=media[name], headers=setup_headers)

    @app.exception_handler(IntegrityError)
    async def integrity_failure(request: Request, exc: IntegrityError):
        return JSONResponse(status_code=500, content={"detail": "Stored content failed integrity verification"})

    @app.exception_handler(EmbeddingUnavailable)
    async def embedding_failure(request: Request, exc: EmbeddingUnavailable):
        return JSONResponse(status_code=503, content={"detail": "Semantic memory unavailable"})

    @app.exception_handler(GatewayUnavailable)
    async def model_failure(request: Request, exc: GatewayUnavailable):
        return JSONResponse(status_code=503, content={"detail": "Model gateway unavailable"})

    async def principal_for(authorization: list[str] | None, required_scope: str | tuple[str, ...]):
        scopes = (required_scope,) if isinstance(required_scope,str) else required_scope
        scope_label = " ".join(scopes)
        if not authorization or len(authorization) != 1 or len(authorization[0]) > 4103:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        match = _BEARER.fullmatch(authorization[0])
        if not match:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = await verifier.verify(match.group(1))
        except InsufficientScope:
            raise HTTPException(403, "Insufficient scope", headers={"WWW-Authenticate":
                f'Bearer error="insufficient_scope", scope="{verifier.config.required_scope} {scope_label}"'}) from None
        except InvalidToken:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"}) from None
        except IntrospectionUnavailable:
            raise HTTPException(503, "Authentication service unavailable") from None
        if not all(scope in claims.scopes for scope in scopes):
            raise HTTPException(403, "Insufficient scope", headers={"WWW-Authenticate":
                f'Bearer error="insufficient_scope", scope="{verifier.config.required_scope} {scope_label}"'})
        try:
            principal=await asyncio.to_thread(identities.resolve, claims.issuer, claims.subject)
            from .workload_identity import workload_required,require_matching_workload
            if workloads is not None or await asyncio.to_thread(workload_required,store,principal):
                require_matching_workload(principal)
            from .http_audit import verified_actor
            verified_actor(principal)
            return principal
        except (IdentityNotMapped, ValueError, AccessDenied):
            raise HTTPException(403, "Access denied") from None

    from .knowledge_api import register_knowledge_routes
    from .knowledge_semantic import KnowledgeSemantic
    if knowledge_memory is not None and (not isinstance(knowledge_memory, KnowledgeSemantic)
                                         or knowledge_memory.store is not store):
        raise ValueError("knowledge semantic memory must use this context store")
    register_knowledge_routes(app, store, principal_for, semantic=knowledge_memory)
    if meko_control is not None:
        from .meko_control_api import MekoControlPlane, register_meko_control_routes
        if not isinstance(meko_control, MekoControlPlane) or meko_control.store is not store:
            raise ValueError("Meko control plane must use this context store")
        register_meko_control_routes(app, meko_control, principal_for)

    @app.get("/healthz")
    async def health():
        return {"status": "ok"}

    @app.get("/v1/projects")
    async def project_list(limit: Annotated[int, Query(ge=1, le=100)] = 100, after: str | None = None,
                           authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "project.read")
        try:
            return await asyncio.to_thread(store.list_projects, principal, limit=limit, after=after)
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.get("/v1/projects/{project_id}/contexts/{context_id}")
    async def context_get(project_id: str, context_id: str, version: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
                          authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        try:
            return await asyncio.to_thread(store.get, principal, project_id, context_id, version=version)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid identifier") from None

    @app.post("/v1/projects/{project_id}/contexts", status_code=201)
    async def context_publish(project_id: str, body: ContextWrite, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.write")
        try:
            return await asyncio.to_thread(store.publish, principal, project_id, body.summary, body.content,
                                           context_id=body.context_id, expected_version=body.expected_version)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except Conflict:
            raise HTTPException(409, "Context revision changed") from None
        except ValueError:
            raise HTTPException(422, "Invalid context") from None

    @app.get("/v1/projects/{project_id}/contexts")
    async def context_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                           after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        try:
            return await asyncio.to_thread(store.list_latest_page, principal, project_id, limit=limit, after=after)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.get("/v1/projects/{project_id}/context-search")
    async def context_search(project_id: str, q: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                             after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        try:
            return await asyncio.to_thread(store.search_page, principal, project_id, q, limit=limit, after=after)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid search") from None

    @app.post("/v1/projects/{project_id}/artifacts", status_code=201)
    async def artifact_publish(project_id: str, body: ArtifactWrite, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "artifact.write")
        if len(body.content_base64) > 4 * ((MAX_ARTIFACT_BYTES + 2) // 3):
            raise HTTPException(422, "Invalid artifact")
        try:
            content = base64.b64decode(body.content_base64, validate=True)
            item = await asyncio.to_thread(artifacts.publish, principal, project_id, body.title, content)
            return {key: value for key, value in item.items() if key != "content"}
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except (ValueError, binascii.Error):
            raise HTTPException(422, "Invalid artifact") from None

    @app.get("/v1/projects/{project_id}/artifacts/{artifact_id}")
    async def artifact_get(project_id: str, artifact_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "artifact.read")
        try:
            item = await asyncio.to_thread(artifacts.get, principal, project_id, artifact_id)
            item["content_base64"] = base64.b64encode(item.pop("content")).decode("ascii")
            return item
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid identifier") from None

    @app.get("/v1/projects/{project_id}/artifacts")
    async def artifact_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 50,
                            cursor: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "artifact.read")
        try:
            return await asyncio.to_thread(artifacts.list, principal, project_id, limit=limit, cursor=cursor)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.post("/v1/projects/{project_id}/handoffs", status_code=201)
    async def handoff_create(project_id: str, body: HandoffWrite, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "handoff.write")
        try:
            return await asyncio.to_thread(handoffs.create, principal, project_id, body.summary, body.instructions,
                                           [ref.model_dump() for ref in body.context_refs])
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid handoff") from None

    @app.get("/v1/projects/{project_id}/handoffs/{handoff_id}")
    async def handoff_get(project_id: str, handoff_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "handoff.read")
        try:
            return await asyncio.to_thread(handoffs.get, principal, project_id, handoff_id)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid identifier") from None

    @app.get("/v1/projects/{project_id}/handoffs")
    async def handoff_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 50,
                           cursor: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "handoff.read")
        try:
            return await asyncio.to_thread(handoffs.list, principal, project_id, limit=limit, cursor=cursor)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.post("/v1/projects/{project_id}/applications", status_code=201)
    async def application_register(project_id: str, body: ApplicationWrite,
                                   authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "application.write")
        try:
            return await asyncio.to_thread(applications.register, principal, project_id,
                                           body.name, body.client_kind, body.transport)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid application") from None

    @app.patch("/v1/projects/{project_id}/applications/{application_id}")
    async def application_status(project_id: str, application_id: str, body: ApplicationStatus,
                                 authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "application.write")
        try:
            return await asyncio.to_thread(applications.set_status, principal, project_id,
                                           application_id, body.status)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid application") from None

    @app.get("/v1/projects/{project_id}/applications")
    async def application_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 50,
                               after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "application.read")
        try:
            return await asyncio.to_thread(applications.list, principal, project_id, limit=limit, after=after)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.post("/v1/projects/{project_id}/semantic-index/{context_id}")
    async def semantic_index(project_id: str, context_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.write")
        if memory is None:
            raise HTTPException(503, "Semantic memory is not configured")
        try:
            return await asyncio.to_thread(memory.index, principal, project_id, context_id)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except Conflict:
            raise HTTPException(409, "Context changed; retry indexing") from None
        except ValueError:
            raise HTTPException(422, "Invalid semantic input") from None

    @app.get("/v1/projects/{project_id}/semantic-search")
    async def semantic_search(project_id: str, q: str, limit: Annotated[int, Query(ge=1, le=100)] = 10,
                               authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        if memory is None:
            raise HTTPException(503, "Semantic memory is not configured")
        try:
            return await asyncio.to_thread(memory.search, principal, project_id, q, limit=limit)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid semantic input") from None

    @app.get("/v1/administration")
    async def admin_capabilities(authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "project.manage")
        try:
            return await asyncio.to_thread(administration.capabilities, principal)
        except AccessDenied:
            raise HTTPException(403, "Administration denied") from None

    @app.post("/v1/projects", status_code=201)
    async def project_create(body: ProjectWrite, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "project.manage")
        try:
            return await asyncio.to_thread(administration.create_project, principal, body.project_id)
        except AccessDenied:
            raise HTTPException(403, "Administration denied") from None
        except Conflict:
            raise HTTPException(409, "Project already exists") from None
        except ValueError:
            raise HTTPException(422, "Invalid project") from None

    @app.get("/v1/projects/{project_id}/memberships")
    async def membership_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                               after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "project.manage")
        try:
            return await asyncio.to_thread(administration.list_memberships, principal, project_id, limit=limit, after=after)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid membership request") from None

    @app.put("/v1/projects/{project_id}/memberships/{user_id}")
    async def membership_set(project_id: str, user_id: str, body: MembershipWrite,
                              authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "project.manage")
        try:
            return await asyncio.to_thread(administration.set_membership, principal, project_id,
                                           user_id, body.role, expected_role=body.expected_role)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except Conflict:
            raise HTTPException(409, "Membership changed") from None
        except ValueError:
            raise HTTPException(422, "Invalid membership request") from None

    @app.get("/v1/projects/{project_id}/models")
    async def model_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                         after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "model.read")
        if gateway is None:
            raise HTTPException(503, "Model gateway is not configured")
        try:
            return await asyncio.to_thread(gateway.registry.list, principal, project_id, limit=limit, after=after)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid model request") from None

    @app.post("/v1/projects/{project_id}/models/{model_id}/completions")
    async def model_complete(project_id: str, model_id: str, body: CompletionWrite,
                             authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "model.generate")
        if gateway is None:
            raise HTTPException(503, "Model gateway is not configured")
        try:
            return await gateway.complete(principal, project_id, model_id,
                [message.model_dump() for message in body.messages], max_tokens=body.max_tokens)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid completion request") from None

    @app.get("/v1/projects/{project_id}/agents")
    async def agent_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                         after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "agent.read")
        if agents is None:
            raise HTTPException(503, "Agent registry is not configured")
        try:
            return await asyncio.to_thread(agents.list, principal, project_id, limit=limit, after=after)
        except AccessDenied:
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid agent request") from None

    async def action_principal(authorization, scope):
        principal = await principal_for(authorization, scope)
        if actions is None:
            raise HTTPException(503, "Approved actions are not configured")
        return principal

    @app.post("/v1/projects/{project_id}/actions", status_code=201)
    async def action_submit(project_id: str, body: ActionWrite, authorization: list[str] | None = Header(default=None)):
        principal = await action_principal(authorization, "action.submit")
        try:
            return await asyncio.to_thread(actions.submit,principal,project_id,body.kind,body.payload,body.idempotency_key)
        except (AccessDenied,NotFound,Conflict,ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/actions")
    async def action_list(project_id: str, limit: Annotated[int, Query(ge=1,le=100)] = 100,
                          after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await action_principal(authorization, "action.read")
        try:
            return await asyncio.to_thread(actions.list,principal,project_id,limit=limit,after=after)
        except (AccessDenied,NotFound,Conflict,ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/actions/{action_id}")
    async def action_get(project_id: str, action_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await action_principal(authorization, "action.read")
        try:
            return await asyncio.to_thread(actions.get,principal,project_id,action_id)
        except (AccessDenied,NotFound,Conflict,ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/actions/{action_id}/decision")
    async def action_decide(project_id: str, action_id: str, body: TaskDecision,
                            authorization: list[str] | None = Header(default=None)):
        principal = await action_principal(authorization, "action.approve")
        try:
            return await asyncio.to_thread(actions.decide,principal,project_id,action_id,body.approved,
                                            expected_revision=body.expected_revision)
        except (AccessDenied,NotFound,Conflict,ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/actions/{action_id}/run")
    async def action_run(project_id: str, action_id: str, body: TaskRevision,
                         authorization: list[str] | None = Header(default=None)):
        principal = await action_principal(authorization, "action.execute")
        try:
            return await actions.run(principal,project_id,action_id,expected_revision=body.expected_revision)
        except (AccessDenied,NotFound,Conflict,ValueError) as exc:
            raise task_error(exc) from None
        except Exception:
            raise HTTPException(503, "Action execution failed; inspect its durable state before taking further action") from None

    async def task_principal(authorization, required_scope):
        principal = await principal_for(authorization, required_scope)
        if tasks is None:
            raise HTTPException(503, "Task execution is not configured")
        return principal

    def task_error(exc):
        if isinstance(exc, (AccessDenied, NotFound)):
            return HTTPException(404, "Not found")
        if isinstance(exc, Conflict):
            return HTTPException(409, "Task state changed or idempotency conflict")
        return HTTPException(422, "Invalid task request")

    @app.post("/v1/projects/{project_id}/tasks", status_code=201)
    async def task_submit(project_id: str, body: TaskWrite, authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.submit")
        try:
            return await asyncio.to_thread(tasks.submit, principal, project_id, body.agent_id, body.objective,
                body.idempotency_key, body.capabilities, [ref.model_dump() for ref in body.context_refs],
                max_tokens=body.max_tokens, max_runtime_seconds=body.max_runtime_seconds)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/tasks/{parent_task_id}/delegate", status_code=201)
    async def task_delegate(project_id: str, parent_task_id: str, body: TaskWrite,
                            authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.delegate")
        try:
            return await asyncio.to_thread(tasks.delegate, principal, project_id, parent_task_id, body.agent_id,
                body.objective, body.idempotency_key, body.capabilities, [ref.model_dump() for ref in body.context_refs],
                max_tokens=body.max_tokens,max_runtime_seconds=body.max_runtime_seconds)
        except (AccessDenied,NotFound,Conflict,ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/tasks")
    async def task_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                         after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.read")
        try:
            return await asyncio.to_thread(tasks.list, principal, project_id, limit=limit, after=after)
        except (AccessDenied, ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/task-events")
    async def task_events(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                           after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.read")
        try:
            return await asyncio.to_thread(tasks.events, principal, project_id, limit=limit, after=after)
        except (AccessDenied, ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/tasks/{task_id}")
    async def task_get(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.read")
        try:
            return await asyncio.to_thread(tasks.get, principal, project_id, task_id)
        except (AccessDenied, NotFound, ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/tasks/{task_id}/cost")
    async def task_cost(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.read")
        try:
            return await asyncio.to_thread(tasks.costs.get, principal, project_id, task_id)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/tasks/{task_id}/decision")
    async def task_decide(project_id: str, task_id: str, body: TaskDecision,
                           authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.approve")
        try:
            return await asyncio.to_thread(tasks.decide, principal, project_id, task_id, body.approved,
                                           expected_revision=body.expected_revision)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/tasks/{task_id}/cancel")
    async def task_cancel(project_id: str, task_id: str, body: TaskRevision,
                           authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.cancel")
        try:
            return await asyncio.to_thread(tasks.cancel, principal, project_id, task_id,
                                           expected_revision=body.expected_revision)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/tasks/{task_id}/recover")
    async def task_recover(project_id: str, task_id: str, body: TaskRevision,
                            authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.manage")
        try:
            return await asyncio.to_thread(tasks.recover_expired, principal, project_id, task_id,
                                           expected_revision=body.expected_revision)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/tasks/{task_id}/run")
    async def task_run(project_id: str, task_id: str, body: TaskRevision,
                        authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.execute")
        try:
            return await runner.run(principal, project_id, task_id, expected_revision=body.expected_revision)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.post("/v1/projects/{project_id}/tasks/{task_id}/dispatch", status_code=202)
    async def task_dispatch(project_id: str, task_id: str, body: TaskRevision,
                             authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.execute")
        if orchestrator is None:
            raise HTTPException(503, "Workflow dispatch is not configured")
        try:
            return await orchestrator.start(principal, project_id, task_id, expected_revision=body.expected_revision)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    @app.get("/v1/projects/{project_id}/tasks/{task_id}/workflow")
    async def task_workflow_status(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await task_principal(authorization, "task.read")
        if orchestrator is None:
            raise HTTPException(503, "Workflow dispatch is not configured")
        try:
            return await orchestrator.status(principal, project_id, task_id)
        except (AccessDenied, NotFound, Conflict, ValueError) as exc:
            raise task_error(exc) from None

    return app
