"""Authenticated knowledge routes; all resource checks remain in KnowledgeStore."""
import asyncio
from typing import Annotated

from fastapi import Header, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Strict

from .context_store import AccessDenied, Conflict, NotFound
from .knowledge_store import KnowledgeStore
from .knowledge_lifecycle import KnowledgeLifecycle
from .knowledge_organization import OrganizationKnowledge


class KnowledgeWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str
    content: str
    request_key: str


class KnowledgeUpdate(KnowledgeWrite):
    expected_version: Annotated[int, Strict()]


class KnowledgeSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    limit: Annotated[int, Strict()] = 20
    after: str | None = None


class PromotionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_namespace: str
    knowledge_id: str
    source_version: Annotated[int, Strict()]
    request_key: str


class PromotionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: Annotated[bool, Strict()]
    expected_revision: Annotated[int, Strict()]
    binding_hash: str


class PromotionRevoke(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: Annotated[int, Strict()]


class KnowledgeImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    source_id: str
    source_version: Annotated[int, Strict()]
    request_key: str
    consent: Annotated[bool, Strict()]


class KnowledgeSemanticSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    limit: Annotated[int, Strict()] = 10
    mode: str = "semantic"


def register_knowledge_routes(app, store, principal_for, *, semantic=None):
    kb = KnowledgeStore(store)
    lifecycle = KnowledgeLifecycle(kb)
    organization = OrganizationKnowledge(kb)
    root = "/v1/projects/{project_id}/knowledge"
    ns = root + "/{namespace_id}"

    @app.exception_handler(RequestValidationError)
    async def safe_validation(request, exc):
        route = request.scope.get("route")
        if getattr(route, "path", "").startswith(root):
            return JSONResponse(status_code=422, content={"detail": "Invalid knowledge request"},
                                headers={"Cache-Control": "no-store"})
        return await request_validation_exception_handler(request, exc)

    async def call(authorization, scope, fn, project, *args, **kwargs):
        principal = await principal_for(authorization, scope)
        try:
            result = await asyncio.to_thread(fn, principal, project, *args, **kwargs)
            return result
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except Conflict:
            raise HTTPException(409, "Knowledge revision or request conflict") from None
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid knowledge request") from None

    @app.get(root+"/organization")
    async def knowledge_org_collections(project_id: str, limit: Annotated[int, Query(ge=1,le=50)]=20,
                                       after: str | None=None, authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"knowledge.organization.read",organization.collections,project_id,limit=limit,after=after)

    @app.post(root+"/organization/{collection_id}/search")
    async def knowledge_org_search(project_id: str, collection_id: str, body: KnowledgeSearch,
                                   authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"knowledge.organization.read",organization.search,project_id,collection_id,
                          body.query,limit=body.limit,after=body.after)

    @app.get(root+"/organization/{collection_id}/exports/{export_id}")
    async def knowledge_org_get(project_id: str, collection_id: str, export_id: str,
                                authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"knowledge.organization.read",organization.get,project_id,collection_id,export_id)

    @app.get(root)
    async def knowledge_namespaces(project_id: str, authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", kb.namespaces, project_id)

    @app.post(ns + "/search")
    async def knowledge_search(project_id: str, namespace_id: str, body: KnowledgeSearch,
                               authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", kb.search, project_id, namespace_id,
                          body.query, limit=body.limit, after=body.after)

    @app.get(ns + "/items")
    async def knowledge_browse(project_id: str, namespace_id: str,
                               limit: Annotated[int, Query(ge=1,le=50)] = 20, after: str | None = None,
                               authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.read",kb.browse,project_id,namespace_id,limit=limit,after=after)

    @app.post(ns + "/ingest", status_code=201)
    async def knowledge_ingest(project_id: str, namespace_id: str, body: KnowledgeImport,
                               authorization: list[str] | None = Header(default=None)):
        # Import is a separate deliberate permission, in addition to write scope.
        return await call(authorization,("knowledge.write","knowledge.ingest"),lifecycle.ingest,project_id,namespace_id,
                          body.kind,body.source_id,body.source_version,body.request_key,consent=body.consent)

    @app.post(ns + "/items", status_code=201)
    async def knowledge_publish(project_id: str, namespace_id: str, body: KnowledgeWrite,
                                authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.write", kb.publish, project_id, namespace_id,
                          body.title, body.content, body.request_key)

    @app.get(ns + "/items/{knowledge_id}")
    async def knowledge_get(project_id: str, namespace_id: str, knowledge_id: str,
                            version: Annotated[int | None, Query(ge=1, lt=2**63-1)] = None,
                            authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", kb.get, project_id, namespace_id,
                          knowledge_id, version=version)

    @app.put(ns + "/items/{knowledge_id}")
    async def knowledge_update(project_id: str, namespace_id: str, knowledge_id: str,
                               body: KnowledgeUpdate, authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.write", kb.publish, project_id, namespace_id,
                          body.title, body.content, body.request_key, knowledge_id=knowledge_id,
                          expected_version=body.expected_version)

    @app.get(ns + "/items/{knowledge_id}/history")
    async def knowledge_history(project_id: str, namespace_id: str, knowledge_id: str,
                                limit: Annotated[int, Query(ge=1, le=50)] = 20,
                                after: Annotated[int, Query(ge=0, lt=2**63-1)] = 0,
                                authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", kb.history, project_id, namespace_id,
                          knowledge_id, limit=limit, after=after)

    @app.get(ns + "/promotions")
    async def knowledge_pending_promotions(project_id: str, namespace_id: str,
            limit: Annotated[int, Query(ge=1,le=50)] = 20, after: str | None = None,
            authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.approve",kb.pending_promotions,project_id,namespace_id,
                          limit=limit,after=after)

    @app.post(ns + "/promotions", status_code=201)
    async def knowledge_promote_request(project_id: str, namespace_id: str, body: PromotionRequest,
                                        authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.share",kb.request_promotion,project_id,
                          body.source_namespace,body.knowledge_id,body.source_version,namespace_id,body.request_key)

    @app.get(ns + "/promotions/{promotion_id}")
    async def knowledge_promote_review(project_id: str, namespace_id: str, promotion_id: str,
                                       authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.approve",kb.review_promotion,project_id,namespace_id,promotion_id)

    @app.post(ns + "/promotions/{promotion_id}/decision")
    async def knowledge_promote_approve(project_id: str, namespace_id: str, promotion_id: str,
                                        body: PromotionDecision, authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.approve",kb.decide_promotion,project_id,namespace_id,
                          promotion_id,body.approved,expected_revision=body.expected_revision,binding_hash=body.binding_hash)

    @app.post(ns + "/promotions/{promotion_id}/revoke")
    async def knowledge_revoke(project_id: str, namespace_id: str, promotion_id: str,
                               body: PromotionRevoke, authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.share",kb.revoke_promotion,project_id,namespace_id,
                          promotion_id,expected_revision=body.expected_revision)

    @app.post(ns + "/semantic-index/{knowledge_id}")
    async def knowledge_semantic_index(project_id: str, namespace_id: str, knowledge_id: str,
                                       authorization: list[str] | None = Header(default=None)):
        if semantic is None:
            await principal_for(authorization,"knowledge.write")
            raise HTTPException(503,"Knowledge semantic memory is not configured")
        return await call(authorization,"knowledge.write",semantic.index,project_id,namespace_id,knowledge_id)

    @app.post(ns + "/semantic-search")
    async def knowledge_semantic_search(project_id: str, namespace_id: str, body: KnowledgeSemanticSearch,
                                        authorization: list[str] | None = Header(default=None)):
        if semantic is None:
            await principal_for(authorization,"knowledge.read")
            raise HTTPException(503,"Knowledge semantic memory is not configured")
        return await call(authorization,"knowledge.read",semantic.search,project_id,namespace_id,
                          body.query,limit=body.limit,mode=body.mode)
