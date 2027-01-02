"""Native pre-dispatch authorization and durable reservation for a trusted future gateway.

No network, provider client, claim issuance, automatic retry or external
fencing. A positive result is only a fresh native transaction snapshot.
"""
from dataclasses import dataclass, field
import re

from .context_store import AccessDenied, Conflict
from .meko_sync import _export_envelope, _hash, _json, _HASH
from .postgres_meko_deletion import PostgresMekoDeletion
from .postgres_meko_journal import PostgresMekoJournal, _BLOCKED
from .postgres_meko_review import _SCOPE
from .postgres_persistence import PersistenceError


# Candidate only: provision after JOURNAL_SCHEMA in an isolated rehearsal.
DISPATCH_SCHEMA = (
    """CREATE TABLE uai_persistence.meko_dispatch_intents (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL,
        kind TEXT COLLATE "C" NOT NULL CHECK(kind IN ('export','delete')),
        claim_revision BIGINT NOT NULL CHECK(claim_revision BETWEEN 2 AND 8),
        claim_hash TEXT COLLATE "C" NOT NULL CHECK(claim_hash ~ '^sha256:[a-f0-9]{64}$'),
        candidate_hash TEXT COLLATE "C" NOT NULL CHECK(candidate_hash ~ '^sha256:[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation,kind),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,claim_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
    """CREATE TABLE uai_persistence.meko_wire_checkpoints (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL,
        kind TEXT COLLATE "C" NOT NULL CHECK(kind IN ('export','delete')),
        phase BIGINT NOT NULL CHECK((kind='export' AND phase BETWEEN 1 AND 4) OR
                                    (kind='delete' AND phase BETWEEN 1 AND 2)),
        detail_hash TEXT COLLATE "C" NOT NULL CHECK(detail_hash ~ '^sha256:[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation,kind,phase),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,kind)
            REFERENCES uai_persistence.meko_dispatch_intents(tenant_id,project_id,namespace_id,scope_binding,operation,kind)
    )""",
)

_PHASES = {"export": ("prepare_started", "upload_identified", "post_started", "positive_observation"),
           "delete": ("delete_started", "positive_observation")}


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

    def _prepare_export_in(self, conn, principal, operation, claim):
        journal = self.journal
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

    def prepare_export(self, principal, operation, claim):
        """Return only the exact approved immutable payload to the native worker."""
        try:
            with self.journal._transaction(read_only=True) as conn:
                return self._prepare_export_in(conn, principal, operation, claim)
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

    def _prepare_delete_in(self, conn, principal, operation, claim):
        if self.deletion is None:
            raise AccessDenied("deletion dispatch unavailable")
        row, review = self.deletion._claimed(conn, principal, operation, claim)
        self._exclusive(conn, row)
        self.deletion._authorize(conn, review, row)
        if (not row["document_id"] or row["revision"] != review["target_revision"] + 1):
            raise AccessDenied("deletion target changed")
        return DeleteDispatch(self.scope.binding, operation, row["revision"],
                              review["review_id"], review["retention_revision"], row["document_id"])

    def prepare_delete(self, principal, operation, claim):
        """Return the exact reviewed provider document, never native content."""
        try:
            with self.journal._transaction(read_only=True) as conn:
                return self._prepare_delete_in(conn, principal, operation, claim)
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


    def _intent_digest(self, candidate, kind):
        target = ([candidate.payload_hash] if kind == "export" else
                  [candidate.review_id, candidate.retention_revision, candidate.document_id])
        return _hash(_json(["meko-dispatch-intent-v1", *self.journal._binding,
                            candidate.operation, kind, candidate.revision, *target]))

    def _reserve(self, principal, operation, claim, kind):
        """Commit a single intent before releasing the fresh snapshot.

        A crash or ambiguous commit must not cause re-dispatch. This ledger
        does not establish provider-side idempotency or remote fencing.
        """
        try:
            with self.journal._transaction(read_only=False) as conn:
                if kind == "export":
                    candidate = self._prepare_export_in(conn, principal, operation, claim)
                else:
                    candidate = self._prepare_delete_in(conn, principal, operation, claim)
                binding = self.journal._binding
                key = (*binding, operation, kind)
                if conn.execute("SELECT 1 FROM uai_persistence.meko_dispatch_intents WHERE "
                                + _SCOPE + " AND operation=%s AND kind=%s", key).fetchone():
                    raise Conflict("dispatch intent already reserved; do not retry")
                digest = self._intent_digest(candidate, kind)
                conn.execute("INSERT INTO uai_persistence.meko_dispatch_intents "
                             "(tenant_id,project_id,namespace_id,scope_binding,operation,kind,"
                             "claim_revision,claim_hash,candidate_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                             (*key, candidate.revision, _hash(claim.encode()), digest))
            return candidate
        except (AccessDenied, Conflict, PersistenceError):
            raise
        except Exception:
            raise AccessDenied("native dispatch reservation unavailable") from None

    def reserve_export(self, principal, operation, claim):
        """Reserve one export intent, returning the snapshot only after commit."""
        return self._reserve(principal, operation, claim, "export")

    def reserve_delete(self, principal, operation, claim):
        """Reserve one deletion intent, independently of the export intent."""
        return self._reserve(principal, operation, claim, "delete")


    def _wire_rows(self, conn, key, kind):
        rows = conn.execute("SELECT phase,detail_hash FROM uai_persistence.meko_wire_checkpoints WHERE "
                            + _SCOPE + " AND operation=%s AND kind=%s ORDER BY phase", key).fetchall()
        if (len(rows) > len(_PHASES[kind])
                or any(phase != i or type(digest) is not str or not re.fullmatch(_HASH, digest)
                       for i, (phase, digest) in enumerate(rows, 1))
                or (kind == "export" and len(rows) >= 3 and rows[1][1] != rows[2][1])):
            raise AccessDenied("invalid native wire history")
        return rows

    def record_wire_step(self, principal, claim, candidate, kind, phase, detail_hash):
        """Commit one exact ordered checkpoint while the original claim is live.

        A committed start proves only intent to send, never delivery. Only a
        trusted gateway may invoke this method; no public/agent interface.
        """
        if (type(kind) is not str or kind not in _PHASES or type(phase) is not str
                or phase not in _PHASES[kind] or type(detail_hash) is not str
                or not re.fullmatch(_HASH, detail_hash)
                or type(candidate) is not (ExportDispatch if kind == "export" else DeleteDispatch)):
            raise AccessDenied("invalid wire checkpoint")
        with self.journal._transaction(read_only=False) as conn:
            fresh = (self._prepare_export_in if kind == "export" else self._prepare_delete_in)(
                conn, principal, candidate.operation, claim)
            if candidate != fresh:
                raise AccessDenied("wire candidate changed")
            key = (*self.journal._binding, fresh.operation, kind)
            intent = conn.execute("SELECT claim_revision,claim_hash,candidate_hash FROM "
                "uai_persistence.meko_dispatch_intents WHERE " + _SCOPE +
                " AND operation=%s AND kind=%s", key).fetchone()
            if not intent or tuple(intent) != (fresh.revision, _hash(claim.encode()),
                                               self._intent_digest(fresh, kind)):
                raise AccessDenied("exact dispatch intent unavailable")
            rows = self._wire_rows(conn, key, kind)
            ordinal = _PHASES[kind].index(phase) + 1
            if ordinal != len(rows) + 1:
                raise Conflict("wire checkpoint already used or out of order")
            if kind == "export" and ordinal == 3 and rows[1][1] != detail_hash:
                raise AccessDenied("provider key changed before upload")
            conn.execute("INSERT INTO uai_persistence.meko_wire_checkpoints VALUES "
                         "(%s,%s,%s,%s,%s,%s,%s,%s)", (*key, ordinal, detail_hash))

    def wire_progress(self, principal, operation, kind):
        """Reviewed read-only redacted evidence for independent investigation."""
        if type(kind) is not str or kind not in _PHASES:
            raise AccessDenied("invalid wire checkpoint kind")
        with self.journal._transaction(read_only=True) as conn:
            self.journal.reviews._reviewer(conn, principal)
            row = self.journal._read(conn, operation)
            key = (*self.journal._binding, operation, kind)
            intent = conn.execute("SELECT claim_revision,claim_hash,candidate_hash FROM "
                "uai_persistence.meko_dispatch_intents WHERE " + _SCOPE +
                " AND operation=%s AND kind=%s", key).fetchone()
            if not intent:
                raise AccessDenied("dispatch intent unavailable")
            prior = conn.execute("SELECT state,claim_hash FROM uai_persistence.meko_sync_events WHERE "
                + _SCOPE + " AND operation=%s AND revision=%s",
                (*self.journal._binding, operation, intent[0])).fetchone()
            if (not prior or tuple(prior) != ("exporting" if kind == "export" else "deleting", intent[1])
                    or any(type(d) is not str or not re.fullmatch(_HASH, d) for d in intent[1:])):
                raise AccessDenied("invalid native dispatch intent")
            return {"operation": operation, "kind": kind, "state": row["state"],
                    "revision": row["revision"], "claim_revision": intent[0],
                    "candidate_hash": intent[2],
                    "checkpoints": tuple((_PHASES[kind][phase-1], digest)
                                         for phase, digest in self._wire_rows(conn, key, kind))}
