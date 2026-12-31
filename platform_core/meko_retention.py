"""Bounded, explicit local revocation/retention maintenance.

No provider calls, retries, native purge, or deletion authority. Quarantine
denied exports even if nobody invokes search; preserve unknown remote outcomes.
"""
import re
import sqlite3

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound
from .meko_provider import MekoUnavailable
from .meko_review import NativeMekoReview
from .meko_sync import MekoSync, _HASH, _MAX_EXPORTS


class MekoRetentionSweep:
    def __init__(self, review, sync):
        if (not isinstance(review, NativeMekoReview) or not isinstance(sync, MekoSync)
                or review.scope != sync.scope or review.kb is not sync._store
                or not sync.scope.enabled or sync._fence_binding is None
                or sync._approve_export != review.authorize_export
                or sync._approve_delete != review.authorize_delete
                or sync._approve_recovery != review.authorize_recovery):
            raise ValueError("matching enabled managed journal and native review required")
        self.review, self.sync = review, sync

    def _allowed(self, native, row):
        try:
            return self.review._authorize_in(native, self.sync.scope, row, "export")
        except (AccessDenied, NotFound, ContentRejected, IntegrityError):
            return False

    def sweep(self, principal, *, execute=False):
        """Preview or atomically quarantine known denied queued/active exports.

        The complete journal is capped at 100 rows, so healthy records cannot
        starve denied ones. Journal writes and event evidence commit together.
        Infrastructure errors abort the entire sweep instead of being mistaken
        for a proven policy denial. Search/dispatch still fail closed separately.
        """
        if type(execute) is not bool:
            raise ValueError("explicit execute boolean required")
        try:
            with self.review.kb.store._connect() as native:
                native.execute("BEGIN")
                self.review._reviewer(native, principal)
            # Same lock ordering as managed dispatch: journal before native.
            # Protect the snapshot against other journal writers (including
            # staging and search quarantine); do not hold locks across I/O.
            with self.sync._worker_fence(require=True), self.sync._db() as journal:
                with self.review.kb.store._connect() as native:
                    native.execute("BEGIN IMMEDIATE")
                    self.review._reviewer(native, principal)
                    rows = journal.execute("SELECT * FROM meko_exports ORDER BY operation LIMIT ?",
                                           (_MAX_EXPORTS+1,)).fetchall()
                    if len(rows) > _MAX_EXPORTS:
                        raise Conflict("journal capacity exceeded")
                    try:
                        self.review._retention(native)
                        may_review_delete = True
                    except AccessDenied:
                        may_review_delete = False
                    items, changed = [], 0
                    for original in rows:
                        row = dict(original)
                        if not re.fullmatch(_HASH, row["operation"]):
                            raise Conflict("invalid journal operation")
                        item = {k: row[k] for k in ("operation", "state", "revision")}
                        state = row["state"]
                        if state in ("queued", "active"):
                            if self._allowed(native, row):
                                item["disposition"] = "current"
                                items.append(item)
                                continue
                            item["would_quarantine"] = True
                            if execute:
                                journal.execute("""UPDATE meko_exports
                                    SET state='quarantined',revision=revision+1 WHERE operation=?""",
                                                (row["operation"],))
                                self.sync._event(journal, row["operation"], "quarantined",
                                                 "authorization_changed")
                                item.update(state="quarantined", revision=row["revision"]+1)
                                changed += 1
                            state = "quarantined"  # projected state for preview
                        if state == "quarantined":
                            if not row["document_id"]:
                                disposition = "no_verified_document"
                            elif may_review_delete:
                                disposition = "independent_delete_review_required"
                            else:
                                disposition = "retention_policy_blocks_delete"
                        elif state == "deleted":
                            disposition = "verified_deleted"
                        else:
                            # Never infer what happened remotely or change these
                            # states; use existing recovery/reconciliation gates.
                            disposition = "manual_reconciliation_required"
                        item["disposition"] = disposition
                        items.append(item)
                    return {"executed": execute, "checked": len(items),
                            "quarantined": changed, "items": items}
        except sqlite3.Error:
            raise MekoUnavailable("retention sweep unavailable") from None
