"""Opt-in authenticated human control plane for one trusted local Meko journal.

There are deliberately no HTTP endpoints for staging, dispatch, reconciliation,
provider configuration or credentials. Native review and worker fences remain
the authority; HTTP authorization never substitutes for dispatch-time checks.
"""
import asyncio
from typing import Annotated, Literal

from fastapi import Header, HTTPException, Path
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .context_store import AccessDenied, Conflict, NotFound
from .meko_lifecycle_audit import MekoLifecycleAudit
from .meko_provider import MekoUnavailable
from .meko_review import NativeMekoReview
from .meko_retention import MekoRetentionSweep
from .meko_sync import MekoSync, _HASH, _hash, _json


Digest = Annotated[str, Field(strict=True, pattern="^" + _HASH + "$")]
Operation = Annotated[str, Path(pattern="^" + _HASH + "$")]
Revision = Annotated[int, Field(strict=True, ge=1)]
Authorization = Annotated[list[str] | None, Header()]
_NO_STORE = {"Cache-Control": "no-store"}


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    consent: Annotated[bool, Field(strict=True)]


class ExportReview(ReviewRequest):
    expected_payload_hash: Digest


class DeleteReview(ReviewRequest):
    expected_revision: Revision
    expected_document_binding: Digest


class RecoveryReview(ReviewRequest):
    expected_revision: Revision
    expected_state: Literal["exporting", "deleting", "reconciling"]


class RevokeReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: Revision


class AuditBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: Annotated[int, Field(strict=True, ge=1, le=100)] = 50


class RetentionSweepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    execute: Annotated[bool, Field(strict=True)]


class MekoControlPlane:
    """Trusted composition only; requires native callbacks and managed fencing."""

    def __init__(self, review, sync):
        if (not isinstance(review, NativeMekoReview) or not isinstance(sync, MekoSync)
                or review.scope != sync.scope or review.kb is not sync._store
                or not sync.scope.enabled or sync._fence_binding is None
                or sync._approve_export != review.authorize_export
                or sync._approve_delete != review.authorize_delete
                or sync._approve_recovery != review.authorize_recovery):
            raise ValueError("matching enabled managed journal and native review required")
        self.review, self.sync = review, sync
        self.audit = MekoLifecycleAudit(review, sync)
        self.retention = MekoRetentionSweep(review, sync)

    @property
    def store(self):
        return self.review.kb.store

    def authorize(self, principal, project, namespace):
        scope = self.review.scope
        if (project, namespace) != (scope.project, scope.namespace):
            raise AccessDenied("Meko control unavailable")
        with self.store._connect() as db:
            db.execute("BEGIN")
            self.review._reviewer(db, principal)

    @staticmethod
    def _document_binding(row):
        return _hash(_json([row["operation"], row["revision"], row["document_id"]]))

    def preview_operation(self, principal, operation):
        # The route already checked current native reviewer status. Keep this
        # check here too for trusted local callers of this preview helper.
        self.authorize(principal, self.review.scope.project, self.review.scope.namespace)
        row = self.sync.status(operation)
        result = {name: row[name] for name in ("operation", "state", "revision")}
        if row["state"] == "quarantined" and row["document_id"]:
            result["document_binding"] = self._document_binding(row)
        return result

    def review_delete(self, principal, operation, body):
        self.authorize(principal, self.review.scope.project, self.review.scope.namespace)
        row = self.sync.status(operation)
        if (row["state"] != "quarantined" or not row["document_id"]
                or row["revision"] != body.expected_revision
                or self._document_binding(row) != body.expected_document_binding):
            raise Conflict("deletion preview changed")
        return self.review.review_delete(principal, self.sync, operation,
                                         expected_revision=body.expected_revision,
                                         expected_document_id=row["document_id"], consent=body.consent)


def register_meko_control_routes(app, control, principal_for):
    root = "/v1/projects/{project_id}/knowledge/{namespace_id}/meko"

    async def call(authorization, project, namespace, fn, *args, created=False, **kwargs):
        try:
            principal = await principal_for(authorization, "knowledge.approve")
            await asyncio.to_thread(control.authorize, principal, project, namespace)
            result = await asyncio.to_thread(fn, principal, *args, **kwargs)
        except HTTPException as exc:
            raise HTTPException(exc.status_code, exc.detail,
                                headers={**(exc.headers or {}), **_NO_STORE}) from None
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Not found", headers=_NO_STORE) from None
        except Conflict:
            raise HTTPException(409, "Meko review or revision conflict", headers=_NO_STORE) from None
        except MekoUnavailable:
            raise HTTPException(503, "Meko control unavailable", headers=_NO_STORE) from None
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid Meko request", headers=_NO_STORE) from None
        if created:
            result = {"review_id": result, "revision": 1}
        return JSONResponse(result, status_code=201 if created else 200, headers=_NO_STORE)

    @app.get(root + "/exports/{knowledge_id}/preview")
    async def export_preview(project_id: str, namespace_id: str, knowledge_id: str,
                             authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review.preview_export, knowledge_id)

    @app.post(root + "/exports/{knowledge_id}/reviews", status_code=201)
    async def export_review(project_id: str, namespace_id: str, knowledge_id: str, body: ExportReview,
                            authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review.review_export,
                          knowledge_id, expected_payload_hash=body.expected_payload_hash,
                          consent=body.consent, created=True)

    @app.get(root + "/operations/{operation}/preview")
    async def operation_preview(project_id: str, namespace_id: str, operation: Operation,
                                authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.preview_operation, operation)

    @app.post(root + "/operations/{operation}/delete-reviews", status_code=201)
    async def delete_review(project_id: str, namespace_id: str, operation: Operation, body: DeleteReview,
                            authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review_delete,
                          operation, body, created=True)

    @app.post(root + "/operations/{operation}/recovery-reviews", status_code=201)
    async def recovery_review(project_id: str, namespace_id: str, operation: Operation, body: RecoveryReview,
                              authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review.review_recovery,
                          control.sync, operation, expected_revision=body.expected_revision,
                          expected_state=body.expected_state, consent=body.consent, created=True)

    @app.post(root + "/reviews/{review_id}/revoke")
    async def revoke(project_id: str, namespace_id: str, review_id: str, body: RevokeReview,
                     authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review.revoke,
                          review_id, expected_revision=body.expected_revision)

    @app.post(root + "/recovery-reviews/{review_id}/revoke")
    async def revoke_recovery(project_id: str, namespace_id: str, review_id: str, body: RevokeReview,
                              authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.review.revoke_recovery,
                          review_id, expected_revision=body.expected_revision)

    @app.post(root + "/audit/import")
    async def import_audit(project_id: str, namespace_id: str, body: AuditBatch,
                           authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.audit.import_batch, limit=body.limit)


    @app.post(root + "/retention/sweep")
    async def retention_sweep(project_id: str, namespace_id: str, body: RetentionSweepRequest,
                              authorization: Authorization = None):
        return await call(authorization, project_id, namespace_id, control.retention.sweep,
                          execute=body.execute)
