"""Native, read-only pre-dispatch authorization for a trusted future gateway.

No network, provider client, claim issuance, automatic retry or external
fencing. A positive result is only a fresh native transaction snapshot.
"""
from dataclasses import dataclass, field

from .context_store import AccessDenied, Conflict
from .meko_sync import _export_envelope, _hash
from .postgres_meko_deletion import PostgresMekoDeletion
from .postgres_meko_journal import PostgresMekoJournal, _BLOCKED


@dataclass(frozen=True)
class ExportDispatch:
    scope_binding: str
    operation: str
    revision: int
    payload_hash: str
    payload: bytes = field(repr=False)


@dataclass(frozen=True)
class DeleteDispatch:
    scope_binding: str
    operation: str
    revision: int
    review_id: str = field(repr=False)
    retention_revision: int
    document_id: str = field(repr=False)


class PostgresMekoDispatchGate:
    """Require native scope, current claim and independently reviewed target.

    The trusted worker must recheck immediately before each outbound effect.
    These snapshots are not permits transferable to an agent or proof of
    external fencing. No database transaction spans a network call.
    """
    def __init__(self, journal, *, deletion=None):
        if (type(journal) is not PostgresMekoJournal or not journal.scope.dispatch_enabled
                or (deletion is not None and (type(deletion) is not PostgresMekoDeletion
                                             or deletion.journal is not journal))):
            raise ValueError("explicit native dispatch composition required")
        self.journal, self.deletion = journal, deletion
        self.scope = journal.scope

    def _exclusive(self, conn, row):
        journal = self.journal
        owner = conn.execute(
            "SELECT tenant_id,project_id,namespace_id,scope_binding FROM "
            "uai_persistence.meko_sync_scopes WHERE datapack_binding=%s",
            (journal._datapack,)).fetchone()
        if not owner or tuple(owner) != journal._binding:
            raise AccessDenied("datapack reservation unavailable")
        if any(r["operation"] != row["operation"] and r["state"] in _BLOCKED
               for r in journal._operations(conn)):
            raise Conflict("datapack dispatch fenced")

    def prepare_export(self, principal, operation, claim):
        """Return only the exact approved immutable payload to the native worker."""
        journal = self.journal
        try:
            with journal._transaction(read_only=True) as conn:
                row = journal._claimed(conn, principal, operation, claim)
                self._exclusive(conn, row)
                if not journal.reviews._authorize_in(conn, row):
                    raise AccessDenied("export review unavailable")
                authority = journal.reviews.authority
                worker, key = authority._worker(conn)
                record = authority._record(conn, worker, key, row["knowledge_id"])
                op, payload, content_hash, promotion = _export_envelope(
                    self.scope, row["knowledge_id"], record["title"], record["content"],
                    record["content_hash"], record["promotion_binding"])
                digest = _hash(payload)
                if (op, content_hash, promotion, digest) != (
                        operation, row["content_hash"], row["promotion_binding"], row["payload_hash"]):
                    raise AccessDenied("export payload changed")
                return ExportDispatch(self.scope.binding, operation, row["revision"], digest, payload)
        except (AccessDenied, Conflict):
            raise
        except Exception:
            raise AccessDenied("native export authorization unavailable") from None

    def recheck_export(self, principal, claim, candidate):
        if (type(candidate) is not ExportDispatch or type(candidate.payload) is not bytes
                or type(candidate.revision) is not int
                or any(type(v) is not str for v in (candidate.scope_binding, candidate.operation, candidate.payload_hash))
                or candidate.scope_binding != self.scope.binding):
            raise AccessDenied("export candidate scope denied")
        if candidate != self.prepare_export(principal, candidate.operation, claim):
            raise AccessDenied("export candidate changed")
        return True

    def prepare_delete(self, principal, operation, claim):
        """Return the exact reviewed provider document, never native content."""
        if self.deletion is None:
            raise AccessDenied("deletion dispatch unavailable")
        try:
            with self.journal._transaction(read_only=True) as conn:
                row, review = self.deletion._claimed(conn, principal, operation, claim)
                self._exclusive(conn, row)
                self.deletion._authorize(conn, review, row)
                if (not row["document_id"] or row["revision"] != review["target_revision"] + 1):
                    raise AccessDenied("deletion target changed")
                return DeleteDispatch(self.scope.binding, operation, row["revision"],
                                      review["review_id"], review["retention_revision"], row["document_id"])
        except (AccessDenied, Conflict):
            raise
        except Exception:
            raise AccessDenied("native deletion authorization unavailable") from None

    def recheck_delete(self, principal, claim, candidate):
        if (type(candidate) is not DeleteDispatch or type(candidate.revision) is not int
                or type(candidate.retention_revision) is not int
                or any(type(v) is not str for v in (candidate.scope_binding, candidate.operation,
                                                    candidate.review_id, candidate.document_id))
                or candidate.scope_binding != self.scope.binding):
            raise AccessDenied("deletion candidate scope denied")
        if candidate != self.prepare_delete(principal, candidate.operation, claim):
            raise AccessDenied("deletion candidate changed")
        return True
