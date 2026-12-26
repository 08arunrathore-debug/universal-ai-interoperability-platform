"""Explicit native PostgreSQL context/document HTTP resource server.

No SQLite content fallback, identity provisioning, workload bearer downgrade,
automatic migrations, task dispatch or global app. Trusted operator-supplied
connection factories must use independently verified restricted runtime roles.
"""
import asyncio
import base64
import binascii
from contextlib import contextmanager
from types import MappingProxyType
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .api import ArtifactWrite, ContextWrite, HandoffWrite, _BEARER
from .artifact_store import MAX_ARTIFACT_BYTES
from .body_limit import BodyLimitMiddleware
from .context_store import AccessDenied, Conflict, ContextStore, IntegrityError, NotFound, Principal, _identifier
from .http_audit import HTTPAuditMiddleware, verified_actor
from .postgres_context_store import PostgresContextStore
from .postgres_document_store import PostgresArtifactStore, PostgresHandoffStore
from .postgres_persistence import PersistenceError, PostgresDatabase
from .telemetry import TelemetryMiddleware
from .token_verifier import InsufficientScope, IntrospectionUnavailable, InvalidToken, TokenVerifier


class NativeHumanBindings:
    """Immutable operator startup mappings; never infer tenant from token claims."""

    def __init__(self, bindings):
        if type(bindings) is not dict or not 1<=len(bindings)<=10000:
            raise ValueError("bounded explicit native identity bindings required")
        copied={}
        for identity,principal in bindings.items():
            if type(identity) is not tuple or len(identity)!=2 or type(principal) is not Principal:
                raise ValueError("explicit issuer/subject and principal required")
            for value in (*identity,principal.tenant_id,principal.user_id):
                _identifier(value,"identity binding")
            copied[identity]=principal
        self._bindings=MappingProxyType(copied)

    def resolve(self,issuer,subject):
        principal=self._bindings.get((issuer,subject))
        if principal is None:
            raise AccessDenied("identity not mapped")
        return principal


class _HumanDatabase(PostgresDatabase):
    """Check human eligibility inside the same transaction as the native store."""

    _subject_type="human"

    def __init__(self,database,principal):
        self.target=database.target
        self._base=database
        self._principal=principal

    @contextmanager
    def transaction(self,*,read_only=False,migration=False):
        if migration:
            raise PersistenceError("API migration forbidden")
        with self._base.transaction(read_only=read_only) as conn:
            principal=self._principal
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_hold",)).fetchone()[0] is not None:
                raise PersistenceError("offline recovery hold")
            if conn.execute("""SELECT subject_type FROM uai_persistence.principal_attributes
                WHERE tenant_id=%s AND user_id=%s""",(principal.tenant_id,principal.user_id)).fetchone()!=(self._subject_type,):
                raise AccessDenied("explicit eligible principal required")
            if conn.execute("""SELECT 1 FROM uai_persistence.principal_suspensions
                WHERE tenant_id=%s AND user_id=%s""",(principal.tenant_id,principal.user_id)).fetchone():
                raise AccessDenied("access denied")
            yield conn


def _native_http_base(bindings,verifier,audit_store,*,database_type,workloads=None,max_body_bytes=2*1024*1024):
    """Internal shared HTTP controls; factories choose the fixed subject type."""
    app=FastAPI(title="Native PostgreSQL context API prototype",docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(TelemetryMiddleware)
    app.add_middleware(BodyLimitMiddleware,max_body_bytes=max_body_bytes)
    if workloads is not None:
        from .workload_identity import WorkloadMiddleware
        app.add_middleware(WorkloadMiddleware,registry=workloads)
    app.add_middleware(HTTPAuditMiddleware,store=audit_store)

    @app.middleware("http")
    async def no_cache(request,call_next):
        response=await call_next(request)
        response.headers["Cache-Control"]="no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request,exc: RequestValidationError):
        return JSONResponse(status_code=422,content={"detail":"Invalid request"})

    @app.exception_handler(IntegrityError)
    async def integrity_failure(request: Request,exc: IntegrityError):
        return JSONResponse(status_code=500,content={"detail":"Stored content failed integrity verification"})

    @app.exception_handler(PersistenceError)
    async def persistence_failure(request: Request,exc: PersistenceError):
        return JSONResponse(status_code=503,content={"detail":"Persistence unavailable or outcome unknown"})

    @app.exception_handler(Conflict)
    async def conflict_failure(request: Request,exc: Conflict):
        return JSONResponse(status_code=409,content={"detail":"Transaction conflicted; inspect current state"})

    async def principal_for(authorization,required_scope):
        if not authorization or len(authorization)!=1 or len(authorization[0])>4103:
            raise HTTPException(401,"Invalid credentials",headers={"WWW-Authenticate":"Bearer"})
        match=_BEARER.fullmatch(authorization[0])
        if not match:
            raise HTTPException(401,"Invalid credentials",headers={"WWW-Authenticate":"Bearer"})
        required=(required_scope,) if isinstance(required_scope,str) else required_scope
        scope_text=" ".join(required)
        challenge={"WWW-Authenticate":f'Bearer error="insufficient_scope", scope="{verifier.config.required_scope} {scope_text}"'}
        try:
            claims=await verifier.verify(match.group(1))
        except InsufficientScope:
            raise HTTPException(403,"Insufficient scope",headers=challenge) from None
        except InvalidToken:
            raise HTTPException(401,"Invalid credentials",headers={"WWW-Authenticate":"Bearer"}) from None
        except IntrospectionUnavailable:
            raise HTTPException(503,"Authentication service unavailable") from None
        if not all(scope in claims.scopes for scope in required):
            raise HTTPException(403,"Insufficient scope",headers=challenge)
        try:
            principal=bindings.resolve(claims.issuer,claims.subject)
            if workloads is not None:
                from .workload_identity import require_matching_workload
                require_matching_workload(principal)
        except AccessDenied:
            raise HTTPException(403,"Access denied") from None
        verified_actor(principal)
        return principal

    async def invoke(store_type,database,method,principal,*args,**kwargs):
        def operation():
            store=store_type(database_type(database,principal))
            return getattr(store,method)(principal,*args,**kwargs)
        return await asyncio.to_thread(operation)

    return app,principal_for,invoke


def create_postgres_app(context_database,document_database,bindings,verifier,*,audit_store,knowledge_database=None,promotion_database=None,
                        semantic_database=None,embedder=None,organization_database=None,browser_port=None):
    """Opt-in HTTP subset; explicit SQLite store is security-event metadata only.

    The operator must verify both native targets/role profiles and use the
    same independently pinned database endpoint. This factory never provisions
    roles or native data. Static human mappings require coordinated restart
    for changes; live membership/suspension/subject checks remain native.
    """
    if (not isinstance(context_database,PostgresDatabase) or not isinstance(document_database,PostgresDatabase)
            or context_database.target.database!=document_database.target.database
            or context_database.target.role==document_database.target.role
            or type(bindings) is not NativeHumanBindings or not isinstance(verifier,TokenVerifier)
            or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit native role targets, bindings, verifier and security audit store required")
    if browser_port is not None and (knowledge_database is None or promotion_database is None):
        raise ValueError("knowledge workspace requires both native knowledge roles")
    # Enable the knowledge slice only with both dedicated roles. No implicit fallback.
    if knowledge_database is not None or promotion_database is not None:
        targets=(context_database,document_database,knowledge_database,promotion_database)
        if (any(not isinstance(db,PostgresDatabase) for db in targets)
                or len({db.target.database for db in targets})!=1
                or len({db.target.role for db in targets})!=len(targets)):
            raise ValueError("distinct native knowledge and promotion role targets required")
    from .postgres_semantic_api import semantic_configuration, register_semantic_routes
    semantic_factory=semantic_configuration(semantic_database,embedder,
        (context_database,document_database,knowledge_database,promotion_database))
    from .postgres_organization_api import validate_organization_target, register_organization_routes
    org_targets=(context_database,document_database,knowledge_database,promotion_database)
    if semantic_database is not None:
        org_targets+=(semantic_database,)
    validate_organization_target(organization_database,org_targets)
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    if semantic_factory is not None:
        register_semantic_routes(app,principal_for,invoke,semantic_database,semantic_factory)

    from .postgres_discovery_api import register_discovery_routes
    register_discovery_routes(app,principal_for,invoke,context_database,application_database=knowledge_database)

    @app.get("/healthz")
    async def health():
        return {"status":"ok"}

    @app.get("/v1/projects/{project_id}/contexts/{context_id}")
    async def context_get(project_id: str, context_id: str, version: Annotated[int | None, Query(ge=1, lt=2**63)] = None,
                          authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        try:
            return await invoke(PostgresContextStore, context_database, "get", principal, project_id, context_id, version=version)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid identifier") from None

    @app.post("/v1/projects/{project_id}/contexts", status_code=201)
    async def context_publish(project_id: str, body: ContextWrite, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.write")
        try:
            return await invoke(PostgresContextStore, context_database, "publish", principal, project_id, body.summary, body.content,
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
            return await invoke(PostgresContextStore, context_database, "list_latest_page", principal, project_id, limit=limit, after=after)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.get("/v1/projects/{project_id}/context-search")
    async def context_search(project_id: str, q: str, limit: Annotated[int, Query(ge=1, le=100)] = 100,
                             after: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        try:
            return await invoke(PostgresContextStore, context_database, "search_page", principal, project_id, q, limit=limit, after=after)
        except (AccessDenied, NotFound):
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
            item = await invoke(PostgresArtifactStore, document_database, "publish", principal, project_id, body.title, content)
            return {key: value for key, value in item.items() if key != "content"}
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except (ValueError, binascii.Error):
            raise HTTPException(422, "Invalid artifact") from None

    @app.get("/v1/projects/{project_id}/artifacts/{artifact_id}")
    async def artifact_get(project_id: str, artifact_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "artifact.read")
        try:
            item = await invoke(PostgresArtifactStore, document_database, "get", principal, project_id, artifact_id)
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
            return await invoke(PostgresArtifactStore, document_database, "list", principal, project_id, limit=limit, cursor=cursor)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    @app.post("/v1/projects/{project_id}/handoffs", status_code=201)
    async def handoff_create(project_id: str, body: HandoffWrite, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "handoff.write")
        try:
            return await invoke(PostgresHandoffStore, document_database, "create", principal, project_id, body.summary, body.instructions,
                                           [ref.model_dump() for ref in body.context_refs])
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid handoff") from None

    @app.get("/v1/projects/{project_id}/handoffs/{handoff_id}")
    async def handoff_get(project_id: str, handoff_id: str, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "handoff.read")
        try:
            return await invoke(PostgresHandoffStore, document_database, "get", principal, project_id, handoff_id)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid identifier") from None

    @app.get("/v1/projects/{project_id}/handoffs")
    async def handoff_list(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 50,
                           cursor: str | None = None, authorization: list[str] | None = Header(default=None)):
        principal = await principal_for(authorization, "handoff.read")
        try:
            return await invoke(PostgresHandoffStore, document_database, "list", principal, project_id, limit=limit, cursor=cursor)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid page") from None

    if organization_database is not None:
        register_organization_routes(app,principal_for,invoke,organization_database)
    if knowledge_database is not None:
        from .postgres_knowledge_api import register_native_knowledge_routes
        register_native_knowledge_routes(app,principal_for,invoke,knowledge_database,promotion_database,browser_port=browser_port)

    return app
