"""Read-only native organization knowledge HTTP; administration stays offline."""
from typing import Annotated
from fastapi import Header, HTTPException, Query
from .context_store import AccessDenied, Conflict, NotFound
from .content_policy import ContentRejected
from .knowledge_api import KnowledgeSearch
from .postgres_knowledge_organization import PostgresOrganizationKnowledge
from .postgres_persistence import PostgresDatabase


def validate_organization_target(database,targets):
    if database is None:
        return
    if (not isinstance(database,PostgresDatabase)
            or any(not isinstance(target,PostgresDatabase) for target in targets)
            or any(database.target.database!=target.target.database
                   or database.target.role==target.target.role for target in targets)):
        raise ValueError("distinct native organization read role required")


def register_organization_routes(app,principal_for,invoke,database):
    root="/v1/projects/{project_id}/knowledge/organization"

    async def call(authorization,method,project,*args,**kwargs):
        principal=await principal_for(authorization,("knowledge.read","knowledge.organization.read"))
        try:
            return await invoke(PostgresOrganizationKnowledge,database,method,principal,project,*args,**kwargs)
        except (AccessDenied,NotFound,ContentRejected):
            raise HTTPException(404,"Not found") from None
        except Conflict:
            raise HTTPException(409,"Organization knowledge changed") from None
        except ValueError:
            raise HTTPException(422,"Invalid organization knowledge request") from None

    @app.get(root)
    async def collections(project_id: str,limit: Annotated[int,Query(ge=1,le=50)]=20,
                          after: str | None=None,authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"collections",project_id,limit=limit,after=after)

    @app.post(root+"/{collection_id}/search")
    async def search(project_id: str,collection_id: str,body: KnowledgeSearch,
                     authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"search",project_id,collection_id,body.query,
                          limit=body.limit,after=body.after)

    @app.get(root+"/{collection_id}/exports/{export_id}")
    async def get(project_id: str,collection_id: str,export_id: str,
                  authorization: list[str] | None=Header(default=None)):
        return await call(authorization,"get",project_id,collection_id,export_id)
