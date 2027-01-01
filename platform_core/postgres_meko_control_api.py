"""Private opt-in human PostgreSQL Meko control listener candidate.

No worker claims, provider endpoints, credentials or evidence submission.
The reviewed native services remain the only authority for state changes.
"""
import asyncio
from typing import Annotated

from fastapi import Header, HTTPException, Path
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .meko_sync import ExportScope, _HASH, _hash, _json
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_meko import PostgresMekoAuthority
from .postgres_meko_deletion import PostgresMekoDeletion
from .postgres_meko_journal import PostgresMekoJournal
from .postgres_meko_review import PostgresMekoExportReviews
from .postgres_persistence import PostgresDatabase
from .token_verifier import TokenVerifier

Digest = Annotated[str, Field(strict=True, pattern="^"+_HASH+"$")]
Operation = Annotated[str, Path(pattern="^"+_HASH+"$")]
Revision = Annotated[int, Field(strict=True, ge=1, le=8)]
RequestKey = Annotated[str, Field(strict=True, min_length=1, max_length=128)]
Authorization = Annotated[list[str] | None, Header()]


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    consent: Annotated[bool, Field(strict=True)]
    request_key: RequestKey


class ExportReview(ReviewRequest):
    expected_payload_hash: Digest


class DeleteReview(ReviewRequest):
    expected_revision: Revision
    expected_document_binding: Digest


class RevisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: Revision


class RetentionSweepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    execute: Annotated[bool, Field(strict=True)]


class PostgresMekoControlPlane:
    """Two explicit restricted human-role targets on a pinned native database.

    Operators must verify actual role inventory and endpoint identity. The
    maintenance connection may append quarantine events but cannot review,
    stage, claim, or record provider receipts; no grants are modified here.
    """
    def __init__(self, review_database, maintenance_database, scope):
        if (not isinstance(review_database, PostgresDatabase)
                or not isinstance(maintenance_database, PostgresDatabase)
                or review_database.target.database != maintenance_database.target.database
                or review_database.target.role == maintenance_database.target.role
                or not isinstance(scope, ExportScope) or not scope.enabled or scope.dispatch_enabled):
            raise ValueError("distinct restricted role targets and enabled non-dispatch scope required")
        self._review_database = review_database
        self._maintenance_database = maintenance_database
        self.scope = scope

    def _review(self, principal, *, maintenance=False):
        database = self._maintenance_database if maintenance else self._review_database
        # Human eligibility, suspension and offline recovery hold checked in
        # the very transaction that reads or mutates native control state.
        return PostgresMekoExportReviews(PostgresMekoAuthority(_HumanDatabase(database, principal), self.scope))

    def _deletion(self, principal, *, maintenance=False):
        # No HTTP caller can invoke a provider receipt or supply a verifier.
        return PostgresMekoDeletion(PostgresMekoJournal(self._review(principal, maintenance=maintenance)),
                                    verify_deleted=lambda *_: False)

    def check_scope(self, principal, project, namespace):
        if (principal.tenant_id, project, namespace) != (self.scope.tenant, self.scope.project, self.scope.namespace):
            raise AccessDenied("Meko control unavailable")

    def preview_export(self, principal, knowledge_id):
        return self._review(principal).authority.preview_export(principal, knowledge_id)

    def review_export(self, principal, knowledge_id, body):
        return self._review(principal).review_export(principal, knowledge_id,
            expected_payload_hash=body.expected_payload_hash, request_key=body.request_key, consent=body.consent)

    @staticmethod
    def _summary(row):
        return {key: row[key] for key in ("operation", "state", "revision")}

    @staticmethod
    def _document_binding(row):
        return _hash(_json([row["operation"], row["revision"], row["document_id"]]))

    def _operation(self, principal, operation):
        review = self._review(principal)
        journal = PostgresMekoJournal(review)
        with journal._transaction(read_only=True) as conn:
            review._reviewer(conn, principal)
            return journal._read(conn, operation)

    def preview_operation(self, principal, operation):
        row = self._operation(principal, operation)
        result = self._summary(row)
        if row["state"] == "quarantined" and row["document_id"]:
            result["document_binding"] = self._document_binding(row)
        return result

    def review_delete(self, principal, operation, body):
        row = self._operation(principal, operation)
        if (row["state"] != "quarantined" or not row["document_id"]
                or row["revision"] != body.expected_revision
                or self._document_binding(row) != body.expected_document_binding):
            raise Conflict("deletion preview changed")
        # The service repeats exact state, document, native grant and hold
        # checks in its serializable review transaction.
        return self._deletion(principal).review(principal, operation, expected_revision=body.expected_revision,
            expected_document_id=row["document_id"], request_key=body.request_key, consent=body.consent)

    def revoke_export(self, principal, review_id, body):
        self._review(principal).revoke(principal, review_id, expected_revision=body.expected_revision)
        return {"revoked": True}

    def revoke_delete(self, principal, review_id):
        self._deletion(principal).revoke(principal, review_id)
        return {"revoked": True}

    def quarantine(self, principal, operation, body):
        row = self._deletion(principal, maintenance=True).quarantine(
            principal, operation, expected_revision=body.expected_revision)
        return self._summary(row)

    def sweep(self, principal, body):
        return self._deletion(principal, maintenance=True).sweep(principal, execute=body.execute)


def create_postgres_meko_control_app(review_database, maintenance_database, scope, bindings, verifier, *, audit_store):
    """Explicit private resource server; never mounted on default native API.

    No worker or provider gateway, startup schema changes, or global app.
    Authenticated principals are resolved only from operator identity bindings.
    """
    if (type(bindings) is not NativeHumanBindings or not isinstance(verifier, TokenVerifier)
            or not isinstance(audit_store, ContextStore)):
        raise ValueError("native identity bindings, verifier and security audit store required")
    control = PostgresMekoControlPlane(review_database, maintenance_database, scope)
    app, principal_for, _ = _native_http_base(bindings, verifier, audit_store, database_type=_HumanDatabase,
                                              max_body_bytes=16384)
    root = "/v1/projects/{project_id}/knowledge/{namespace_id}/meko"

    async def call(authorization, project, namespace, method, *args, created=False):
        try:
            principal = await principal_for(authorization, "knowledge.approve")
            control.check_scope(principal, project, namespace)
            result = await asyncio.to_thread(method, principal, *args)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found") from None
        except Conflict:
            raise HTTPException(409, "Meko review or revision conflict") from None
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid Meko request") from None
        if created:
            result = {"review_id": result, "revision": 1}
        return JSONResponse(result, status_code=201 if created else 200, headers={"Cache-Control": "no-store"})

    @app.get(root+"/exports/{knowledge_id}/preview")
    async def export_preview(project_id: str, namespace_id: str, knowledge_id: str,
                             authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.preview_export, knowledge_id)

    @app.post(root+"/exports/{knowledge_id}/reviews", status_code=201)
    async def export_review(project_id: str, namespace_id: str, knowledge_id: str, body: ExportReview,
                            authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review_export, knowledge_id, body, created=True)

    @app.post(root+"/reviews/{review_id}/revoke")
    async def export_revoke(project_id: str, namespace_id: str, review_id: str, body: RevisionRequest,
                            authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.revoke_export, review_id, body)

    @app.get(root+"/operations/{operation}/preview")
    async def operation_preview(project_id: str, namespace_id: str, operation: Operation,
                                authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.preview_operation, operation)

    @app.post(root+"/operations/{operation}/quarantine")
    async def quarantine(project_id: str, namespace_id: str, operation: Operation, body: RevisionRequest,
                         authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.quarantine, operation, body)

    @app.post(root+"/operations/{operation}/delete-reviews", status_code=201)
    async def delete_review(project_id: str, namespace_id: str, operation: Operation, body: DeleteReview,
                            authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review_delete, operation, body, created=True)

    @app.post(root+"/delete-reviews/{review_id}/revoke")
    async def delete_revoke(project_id: str, namespace_id: str, review_id: str,
                            authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.revoke_delete, review_id)

    @app.post(root+"/retention/sweep")
    async def retention_sweep(project_id: str, namespace_id: str, body: RetentionSweepRequest,
                              authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.sweep, body)

    return app
