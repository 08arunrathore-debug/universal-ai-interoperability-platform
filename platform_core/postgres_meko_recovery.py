"""Isolated distributed positive-receipt recovery; no provider I/O or retry.

The trusted evidence verifier must independently establish permanent fencing of
the former worker and positive indexed receipt provenance. It is not supplied
by the platform or an HTTP/model caller. Production activation remains gated.
"""
from dataclasses import dataclass
import re
from uuid import uuid4

from .context_store import AccessDenied, Conflict, Principal, _identifier
from .meko_sync import IndexedReceipt, _HASH, _hash, _json
from .postgres_knowledge_promotion import _audit_actor
from .postgres_meko_journal import PostgresMekoJournal
from .postgres_meko_review import _SCOPE

RECOVERY_SCHEMA = (
    """CREATE TABLE uai_persistence.meko_recovery_reviews (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, reviewer TEXT COLLATE "C" NOT NULL,
        request_hash TEXT COLLATE "C" NOT NULL CHECK(request_hash ~ '^sha256:[a-f0-9]{64}$'),
        operation TEXT COLLATE "C" NOT NULL,
        target_revision BIGINT NOT NULL CHECK(target_revision IN (2,3)),
        evidence_binding TEXT COLLATE "C" NOT NULL CHECK(evidence_binding ~ '^sha256:[a-f0-9]{64}$'),
        approver_revision BIGINT NOT NULL CHECK(approver_revision>0),
        reviewer_grant_revision BIGINT NOT NULL CHECK(reviewer_grant_revision>0),
        worker_grant_revision BIGINT NOT NULL CHECK(worker_grant_revision>0),
        namespace_revision BIGINT NOT NULL CHECK(namespace_revision>0),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,reviewer,request_hash),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,target_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
    """CREATE TABLE uai_persistence.meko_recovery_revocations (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, actor TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_recovery_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id)
    )""",
    """CREATE TABLE uai_persistence.meko_recovery_consumptions (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, operation TEXT COLLATE "C" NOT NULL,
        result_revision BIGINT NOT NULL CHECK(result_revision=4),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,operation),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_recovery_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,result_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
)
_COLUMNS = ("review_id", "reviewer", "operation", "target_revision", "evidence_binding",
            "approver_revision", "reviewer_grant_revision", "worker_grant_revision", "namespace_revision")
_RECOVERABLE = {"exporting": 2, "uncertain": 3}


@dataclass(frozen=True)
class RecoveryEvidence:
    receipt: IndexedReceipt
    stopped_worker_hash: str
    indexed_evidence_hash: str

    def __post_init__(self):
        if not isinstance(self.receipt, IndexedReceipt):
            raise ValueError("positive indexed receipt required")
        for value in (self.stopped_worker_hash, self.indexed_evidence_hash):
            if not isinstance(value, str) or not re.fullmatch(_HASH, value):
                raise ValueError("exact evidence digest required")


class PostgresMekoRecovery:
    """Independent human review and single-use, append-only reconciliation.

    The callback is a trusted local verifier (no network or side effects in
    this transaction). It must check permanent old-worker fencing and the
    indexed receipt against independent evidence, not merely accept a hash.
    """
    def __init__(self, journal, *, verify_evidence):
        if not isinstance(journal, PostgresMekoJournal) or not callable(verify_evidence):
            raise TypeError("trusted journal and independent evidence verifier required")
        self.journal = journal
        self.reviews = journal.reviews
        self.scope = journal.scope
        self._binding = journal._binding
        self._transaction = journal._transaction
        self._verify = verify_evidence

    def _load(self, conn, where, params):
        row = conn.execute("SELECT "+",".join(_COLUMNS)+" FROM uai_persistence.meko_recovery_reviews WHERE "+
                           _SCOPE+where, (*self._binding, *params)).fetchone()
        return dict(zip(_COLUMNS, row, strict=True)) if row else None

    def _terminal(self, conn, review_id):
        for table in ("meko_recovery_revocations", "meko_recovery_consumptions"):
            if conn.execute("SELECT 1 FROM uai_persistence."+table+" WHERE "+_SCOPE+" AND review_id=%s",
                            (*self._binding, review_id)).fetchone():
                return True
        return False

    def _target(self, conn, row, evidence):
        if (row["state"] not in _RECOVERABLE or row["revision"] != _RECOVERABLE[row["state"]]
                or row["document_id"] is not None):
            raise Conflict("recovery target changed")
        if not isinstance(evidence, RecoveryEvidence):
            raise AccessDenied("verified recovery evidence required")
        self.journal._validate_receipt(row, evidence.receipt)
        prior = conn.execute("SELECT claim_hash FROM uai_persistence.meko_sync_events WHERE "+
                             _SCOPE+" AND operation=%s AND revision=2",
                             (*self._binding, row["operation"])).fetchone()
        if not prior or not isinstance(prior[0], str) or not re.fullmatch(_HASH, prior[0]):
            raise AccessDenied("original claim unavailable")
        binding = _hash(_json([self.scope.binding, row["operation"], row["revision"], row["state"],
                               row["knowledge_id"], row["content_hash"], row["promotion_binding"],
                               row["payload_hash"], row["reviewer"], row["review_id"], prior[0],
                               evidence.receipt.document_id, evidence.stopped_worker_hash,
                               evidence.indexed_evidence_hash]))
        try:
            verified = self._verify(self.scope, row["operation"], prior[0], evidence)
        except Exception:
            verified = False
        if verified is not True:
            raise AccessDenied("independent recovery evidence unavailable")
        return binding

    @staticmethod
    def _preview_binding(binding, pins):
        return _hash(_json([binding, pins]))

    def preview(self, principal, operation, evidence):
        """Read-only verified evidence metadata, pinned to current authority."""
        with self._transaction(read_only=True) as conn:
            pins = self.reviews._pins(conn, principal)
            row = self.journal._read(conn, operation)
            binding = self._target(conn, row, evidence)
            return {"operation": operation, "state": row["state"], "revision": row["revision"],
                    "evidence_binding": self._preview_binding(binding, pins)}

    def review(self, principal, operation, *, expected_revision, expected_state,
               evidence, request_key, consent, expected_preview_binding=None):
        if consent is not True:
            raise AccessDenied("explicit recovery consent required")
        _identifier(request_key, "request key")
        if type(expected_revision) is not int or expected_revision != _RECOVERABLE.get(expected_state):
            raise Conflict("recovery target changed")
        with self._transaction(read_only=False) as conn:
            pins = self.reviews._pins(conn, principal)
            row = self.journal._read(conn, operation)
            if (row["revision"], row["state"]) != (expected_revision, expected_state):
                raise Conflict("recovery target changed")
            binding = self._target(conn, row, evidence)
            if (expected_preview_binding is not None and
                    expected_preview_binding != self._preview_binding(binding, pins)):
                raise Conflict("recovery evidence preview changed")
            request_hash = _hash(_json([request_key]))
            prior = self._load(conn, " AND reviewer=%s AND request_hash=%s",
                               (principal.user_id, request_hash))
            if prior:
                if (prior["evidence_binding"] != binding or prior["operation"] != operation
                        or tuple(prior[k] for k in _COLUMNS[5:]) != pins
                        or self._terminal(conn, prior["review_id"])):
                    raise Conflict("recovery review changed or unavailable")
                return prior["review_id"]
            review_id = str(uuid4())
            conn.execute("INSERT INTO uai_persistence.meko_recovery_reviews VALUES ("+
                         ",".join(["%s"]*14)+")", (*self._binding, review_id, principal.user_id,
                             request_hash, operation, expected_revision, binding, *pins))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.review.recovery", review_id, 1)
            return review_id

    def revoke(self, principal, review_id):
        _identifier(review_id, "recovery review")
        with self._transaction(read_only=False) as conn:
            self.reviews._reviewer(conn, principal)
            review = self._load(conn, " AND review_id=%s", (review_id,))
            if not review or self._terminal(conn, review_id):
                raise Conflict("recovery review unavailable")
            row = self.journal._read(conn, review["operation"])
            if row["revision"] != review["target_revision"]:
                raise Conflict("recovery target changed")
            conn.execute("INSERT INTO uai_persistence.meko_recovery_revocations VALUES (%s,%s,%s,%s,%s,%s)",
                         (*self._binding, review_id, principal.user_id))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.review.recovery_revoked", review_id, 2)

    def reconcile(self, principal, review_id, evidence):
        """Resolve only with positive evidence; never requeue or upload again."""
        _identifier(review_id, "recovery review")
        with self._transaction(read_only=False) as conn:
            self.journal._worker(conn, principal)
            review = self._load(conn, " AND review_id=%s", (review_id,))
            if not review or self._terminal(conn, review_id):
                raise Conflict("recovery review unavailable")
            row = self.journal._read(conn, review["operation"])
            if row["revision"] != review["target_revision"]:
                raise Conflict("recovery target changed")
            pins = self.reviews._pins(conn, Principal(self.scope.tenant, review["reviewer"]))
            if pins != tuple(review[k] for k in _COLUMNS[5:]):
                raise AccessDenied("recovery authority changed")
            if self._target(conn, row, evidence) != review["evidence_binding"]:
                raise AccessDenied("recovery evidence changed")
            # Retire the former claim before recording the positive receipt.
            # Both events, receipt, consumption and audit are one transaction.
            if row["state"] == "exporting":
                self.journal._append(conn, row["operation"], "uncertain", 3)
                row = self.journal._read(conn, row["operation"])
            result = self.journal._accept_in(conn, row, evidence.receipt)
            conn.execute("INSERT INTO uai_persistence.meko_recovery_consumptions VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         (*self._binding, review_id, row["operation"], result["revision"]))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.recovery.consumed", review_id, 2)
            return result
