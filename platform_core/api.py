"""Experimental FastAPI resource-server foundation; no global app or server.

An operator must explicitly provide a configured token verifier and trusted
identity mappings. This module does not provide TLS termination, an identity
provider, remote MCP, request size limits, or production deployment controls.
Never bind it to an untrusted network until those controls have been provided.
"""

import asyncio
import re
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Strict

from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .identity_map import IdentityMap, IdentityNotMapped
from .token_verifier import IntrospectionUnavailable, InvalidToken, TokenVerifier


_BEARER = re.compile(r"(?i:Bearer) ([A-Za-z0-9._~+/-]+=*)\Z")


class ContextWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str
    content: str
    context_id: str | None = None
    expected_version: Annotated[int, Strict()] = 0


def create_app(store: ContextStore, identities: IdentityMap, verifier: TokenVerifier) -> FastAPI:
    """Construct an app only with trusted, explicitly configured dependencies.

    Each request re-introspects the token, maps its issuer and subject, and then
    checks current project membership. Mapping and project checks use separate
    transactions, so an already-started request may finish after revocation.
    """
    if not isinstance(store, ContextStore) or not isinstance(identities, IdentityMap):
        raise TypeError("store and identities must be configured explicitly")
    if identities._store is not store or not isinstance(verifier, TokenVerifier):
        raise ValueError("identity map must use this store and verifier must be configured")
    app = FastAPI(title="Local context API prototype", docs_url=None, redoc_url=None, openapi_url=None)

    async def principal_for(authorization: str | None, required_scope: str):
        if not authorization or len(authorization) > 4103:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        match = _BEARER.fullmatch(authorization)
        if not match:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = await verifier.verify(match.group(1))
        except InvalidToken:
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"}) from None
        except IntrospectionUnavailable:
            raise HTTPException(503, "Authentication service unavailable") from None
        if required_scope not in claims.scopes:
            raise HTTPException(403, "Insufficient scope", headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
        try:
            return await asyncio.to_thread(identities.resolve, claims.issuer, claims.subject)
        except (IdentityNotMapped, ValueError):
            raise HTTPException(403, "Access denied") from None

    @app.get("/healthz")
    async def health():
        return {"status": "ok"}

    @app.get("/v1/projects/{project_id}/contexts/{context_id}")
    async def context_get(project_id: str, context_id: str, authorization: str | None = Header(default=None)):
        principal = await principal_for(authorization, "context.read")
        try:
            return await asyncio.to_thread(store.get, principal, project_id, context_id)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except ValueError:
            raise HTTPException(422, "Invalid identifier") from None

    @app.post("/v1/projects/{project_id}/contexts", status_code=201)
    async def context_publish(project_id: str, body: ContextWrite, authorization: str | None = Header(default=None)):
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

    return app
