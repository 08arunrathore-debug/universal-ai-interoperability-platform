"""Native knowledge HTTP routes with separate human and workload modes.

Promotion requests originate from an independently authenticated service.
Human reviewers can review, decide and revoke.
Unified reads use the promotion-aware role so approved references remain
visible only while all native source and reviewer checks remain valid.
"""
from typing import Annotated
from fastapi import Header, HTTPException, Query

from .context_store import AccessDenied, Conflict, NotFound
from .knowledge_api import KnowledgeWrite, KnowledgeUpdate, KnowledgeSearch, PromotionDecision, PromotionRevoke, PromotionRequest, KnowledgeImport
from .postgres_knowledge_store import PostgresKnowledgeStore
from .postgres_knowledge_promotion import PostgresKnowledgePromotion


def register_native_knowledge_routes(app,principal_for,invoke,knowledge_database,promotion_database,*,service=False,ingestion_database=None,browser_port=None):
    if service and browser_port is not None:
        raise ValueError("knowledge workspace is human-only")
    root="/v1/projects/{project_id}/knowledge"
    ns=root+"/{namespace_id}"
    async def call(authorization,scope,method,project,*args,**kwargs):
        principal=await principal_for(authorization,scope)
        if method in ("publish","namespaces"):
            store,db=PostgresKnowledgeStore,knowledge_database
        else:
            store,db=PostgresKnowledgePromotion,promotion_database
        try:
            return await invoke(store,db,method,principal,project,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Knowledge revision or request conflict") from None
        except ValueError:
            raise HTTPException(422,"Invalid knowledge request") from None

    @app.get(root)
    async def knowledge_namespaces(project_id: str, authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", "namespaces", project_id)

    @app.post(ns + "/search")
    async def knowledge_search(project_id: str, namespace_id: str, body: KnowledgeSearch,
                               authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", "search", project_id, namespace_id,
                          body.query, limit=body.limit, after=body.after)

    @app.get(ns + "/items")
    async def knowledge_browse(project_id: str, namespace_id: str,
                               limit: Annotated[int, Query(ge=1,le=50)] = 20, after: str | None = None,
                               authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.read","browse",project_id,namespace_id,limit=limit,after=after)

    @app.post(ns + "/items", status_code=201)
    async def knowledge_publish(project_id: str, namespace_id: str, body: KnowledgeWrite,
                                authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.write", "publish", project_id, namespace_id,
                          body.title, body.content, body.request_key)

    @app.get(ns + "/items/{knowledge_id}")
    async def knowledge_get(project_id: str, namespace_id: str, knowledge_id: str,
                            version: Annotated[int | None, Query(ge=1, lt=2**63-1)] = None,
                            authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", "get", project_id, namespace_id,
                          knowledge_id, version=version)

    @app.put(ns + "/items/{knowledge_id}")
    async def knowledge_update(project_id: str, namespace_id: str, knowledge_id: str,
                               body: KnowledgeUpdate, authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.write", "publish", project_id, namespace_id,
                          body.title, body.content, body.request_key, knowledge_id=knowledge_id,
                          expected_version=body.expected_version)

    @app.get(ns + "/items/{knowledge_id}/history")
    async def knowledge_history(project_id: str, namespace_id: str, knowledge_id: str,
                                limit: Annotated[int, Query(ge=1, le=50)] = 20,
                                after: Annotated[int, Query(ge=0, lt=2**63-1)] = 0,
                                authorization: list[str] | None = Header(default=None)):
        return await call(authorization, "knowledge.read", "history", project_id, namespace_id,
                          knowledge_id, limit=limit, after=after)

    if service and ingestion_database is not None:
        @app.post(ns+"/ingest",status_code=201)
        async def ingest(project_id: str,namespace_id: str,body: KnowledgeImport,
                         authorization: list[str] | None=Header(default=None)):
            principal=await principal_for(authorization,("knowledge.write","knowledge.ingest"))
            try:
                if body.consent is not True:
                    raise ValueError("explicit consent required")
                if body.kind=="context":
                    return await invoke(PostgresKnowledgeStore,ingestion_database,"ingest_context",
                        principal,project_id,namespace_id,body.source_id,body.source_version,
                        body.request_key,consent=True)
                methods={"handoff":"ingest_handoff","task":"ingest_task_result"}
                if body.kind not in methods or body.source_version!=1:
                    raise ValueError("invalid immutable source")
                return await invoke(PostgresKnowledgeStore,ingestion_database,methods[body.kind],
                    principal,project_id,namespace_id,body.source_id,body.request_key,consent=True)
            except (AccessDenied,NotFound):
                raise HTTPException(404,"Not found") from None
            except Conflict:
                raise HTTPException(409,"Knowledge revision or request conflict") from None
            except ValueError:
                raise HTTPException(422,"Invalid knowledge ingestion request") from None

    if service:
        @app.post(ns + "/promotions",status_code=201)
        async def request_promotion(project_id: str,namespace_id: str,body: PromotionRequest,
                                    authorization: list[str] | None=Header(default=None)):
            return await call(authorization,"knowledge.share","request_promotion",project_id,
                              body.source_namespace,body.knowledge_id,body.source_version,
                              namespace_id,body.request_key)

        @app.post(ns + "/promotions/{promotion_id}/revoke")
        async def revoke_own_promotion(project_id: str,namespace_id: str,promotion_id: str,
                                       body: PromotionRevoke,authorization: list[str] | None=Header(default=None)):
            return await call(authorization,"knowledge.share","revoke_promotion",project_id,
                              namespace_id,promotion_id,expected_revision=body.expected_revision)

        # No human reviewer endpoints on the service listener.
        return

    @app.get(ns + "/promotions")
    async def knowledge_pending_promotions(project_id: str, namespace_id: str,
            limit: Annotated[int, Query(ge=1,le=50)] = 20, after: str | None = None,
            authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.approve","pending_promotions",project_id,namespace_id,
                          limit=limit,after=after)

    @app.get(ns + "/promotions/{promotion_id}")
    async def knowledge_promote_review(project_id: str, namespace_id: str, promotion_id: str,
                                       authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.approve","review_promotion",project_id,namespace_id,promotion_id)

    @app.post(ns + "/promotions/{promotion_id}/decision")
    async def knowledge_promote_approve(project_id: str, namespace_id: str, promotion_id: str,
                                        body: PromotionDecision, authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.approve","decide_promotion",project_id,namespace_id,
                          promotion_id,body.approved,expected_revision=body.expected_revision,binding_hash=body.binding_hash)

    @app.post(ns + "/promotions/{promotion_id}/revoke")
    async def knowledge_revoke(project_id: str, namespace_id: str, promotion_id: str,
                               body: PromotionRevoke, authorization: list[str] | None = Header(default=None)):
        return await call(authorization,"knowledge.share","revoke_promotion",project_id,namespace_id,
                          promotion_id,expected_revision=body.expected_revision)


    if browser_port is not None:
        from .native_knowledge_workspace import install_knowledge_workspace
        install_knowledge_workspace(app,browser_port,handlers={
            "namespaces":knowledge_namespaces,"search":knowledge_search,"browse":knowledge_browse,
            "get":knowledge_get,"history":knowledge_history,"publish":knowledge_publish,
            "update":knowledge_update,"pending":knowledge_pending_promotions,
            "review":knowledge_promote_review,"decide":knowledge_promote_approve})
