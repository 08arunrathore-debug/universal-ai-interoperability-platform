"""Read-only scoped native project/application discovery HTTP routes."""
from typing import Annotated
from fastapi import Header, HTTPException, Query
from .context_store import AccessDenied, NotFound
from .postgres_discovery import PostgresDiscovery


def register_discovery_routes(app,principal_for,invoke,project_database,*,application_database=None,service=False):
    @app.get("/v1/projects")
    async def projects(limit: Annotated[int,Query(ge=1,le=100)]=100,after: str | None=None,
                       authorization: list[str] | None=Header(default=None)):
        principal=await principal_for(authorization,"project.read")
        try:
            return await invoke(PostgresDiscovery,project_database,"projects",principal,limit=limit,after=after)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Not found") from None
        except ValueError:
            raise HTTPException(422,"Invalid page") from None

    if application_database is not None:
        @app.get("/v1/projects/{project_id}/applications")
        async def applications(project_id: str,limit: Annotated[int,Query(ge=1,le=100)]=50,
                               after: str | None=None,authorization: list[str] | None=Header(default=None)):
            principal=await principal_for(authorization,"application.read")
            try:
                return await invoke(PostgresDiscovery,application_database,"applications",principal,
                                    project_id,limit=limit,after=after,service=service)
            except (AccessDenied,NotFound):
                raise HTTPException(404,"Not found") from None
            except ValueError:
                raise HTTPException(422,"Invalid page") from None
