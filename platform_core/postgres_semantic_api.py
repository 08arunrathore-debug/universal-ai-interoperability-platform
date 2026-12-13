"""Opt-in native semantic HTTP routes, sharing the existing transaction guards."""
from fastapi import Header, HTTPException

from .context_store import AccessDenied, Conflict, NotFound
from .knowledge_api import KnowledgeSemanticSearch
from .postgres_knowledge_semantic import PostgresKnowledgeSemantic
from .postgres_persistence import PostgresDatabase
from .semantic_memory import EmbeddingUnavailable


def semantic_configuration(database,embedder,targets):
    if database is None and embedder is None:
        return None
    if (not isinstance(database,PostgresDatabase)
            or any(not isinstance(target,PostgresDatabase) for target in targets)
            or any(database.target.database!=target.target.database
                   or database.target.role==target.target.role for target in targets)):
        raise ValueError("distinct native semantic role and explicit embedder required")
    # Validate the configuration without connecting or embedding at startup.
    PostgresKnowledgeSemantic(database,embedder)
    fingerprint=embedder.fingerprint

    def factory(guarded_database):
        if embedder.fingerprint!=fingerprint:
            raise EmbeddingUnavailable("embedding configuration changed")
        return PostgresKnowledgeSemantic(guarded_database,embedder)
    return factory


def register_semantic_routes(app,principal_for,invoke,database,factory):
    ns="/v1/projects/{project_id}/knowledge/{namespace_id}"

    async def call(authorization,scope,method,project,namespace,*args,**kwargs):
        principal=await principal_for(authorization,scope)
        try:
            return await invoke(factory,database,method,principal,project,namespace,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Knowledge or embedding configuration changed") from None
        except EmbeddingUnavailable:
            raise HTTPException(503,"Knowledge embedding unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid knowledge semantic request") from None

    @app.post(ns+"/semantic-index/{knowledge_id}")
    async def index(project_id: str,namespace_id: str,knowledge_id: str,
                    authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"knowledge.write","index",project_id,namespace_id,knowledge_id)

    @app.post(ns+"/semantic-search")
    async def search(project_id: str,namespace_id: str,body: KnowledgeSemanticSearch,
                     authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"knowledge.read","search",project_id,namespace_id,
                          body.query,limit=body.limit,mode=body.mode)
