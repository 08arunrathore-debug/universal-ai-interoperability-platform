"""Reviewed positive deletion reconciliation and permanent collision retirement.

No provider I/O, retries, remapping or inference from missing documents.
A trusted independent local evidence verifier is mandatory.
"""
from dataclasses import dataclass
import re
from uuid import uuid4

from .context_store import AccessDenied, Conflict, Principal, _identifier
from .meko_sync import DeletedReceipt, _HASH, _hash, _json
from .postgres_knowledge_promotion import _audit_actor
from .postgres_meko_deletion import PostgresMekoDeletion
from .postgres_meko_review import _SCOPE

RECONCILIATION_SCHEMA = (
    """CREATE TABLE uai_persistence.meko_reconcile_reviews (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, reviewer TEXT COLLATE "C" NOT NULL,
        request_hash TEXT COLLATE "C" NOT NULL CHECK(request_hash ~ '^sha256:[a-f0-9]{64}$'),
        operation TEXT COLLATE "C" NOT NULL, target_revision BIGINT NOT NULL CHECK(target_revision BETWEEN 3 AND 7),
        kind TEXT COLLATE "C" NOT NULL CHECK(kind IN ('deletion','collision')),
        binding TEXT COLLATE "C" NOT NULL CHECK(binding ~ '^sha256:[a-f0-9]{64}$'),
        retention_revision BIGINT NOT NULL CHECK(retention_revision>=0),
        approver_revision BIGINT NOT NULL CHECK(approver_revision>0),
        reviewer_grant_revision BIGINT NOT NULL CHECK(reviewer_grant_revision>0),
        worker_grant_revision BIGINT NOT NULL CHECK(worker_grant_revision>0),
        namespace_revision BIGINT NOT NULL CHECK(namespace_revision>0),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,reviewer,request_hash),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,target_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
    """CREATE TABLE uai_persistence.meko_reconcile_revocations (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, actor TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_reconcile_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id)
    )""",
    """CREATE TABLE uai_persistence.meko_reconcile_consumptions (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, operation TEXT COLLATE "C" NOT NULL,
        result_revision BIGINT NOT NULL CHECK(result_revision BETWEEN 4 AND 8),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,operation),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_reconcile_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,result_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
)
_COLUMNS = ("review_id", "reviewer", "operation", "target_revision", "kind", "binding",
            "retention_revision", "approver_revision", "reviewer_grant_revision",
            "worker_grant_revision", "namespace_revision")


@dataclass(frozen=True)
class ReconciliationEvidence:
    fence_hash: str
    outcome_hash: str
    receipt: DeletedReceipt | None = None

    def __post_init__(self):
        for value in (self.fence_hash, self.outcome_hash):
            if not isinstance(value, str) or not re.fullmatch(_HASH, value):
                raise ValueError("exact evidence digest required")
        if self.receipt is not None and not isinstance(self.receipt, DeletedReceipt):
            raise ValueError("invalid deletion receipt")


class PostgresMekoReconciliation:
    """Separate review and consumption of independently proven outcomes.

    The verifier must prove former worker fencing plus positive deletion
    receipt, or permanent isolation of the collided datapack. Hashes alone
    are not proof. No network call or side effect belongs in the callback.
    """
    def __init__(self, deletion, *, verify_evidence):
        if not isinstance(deletion, PostgresMekoDeletion) or not callable(verify_evidence):
            raise TypeError("trusted deletion service and independent verifier required")
        self.deletion, self.journal = deletion, deletion.journal
        self.reviews, self.scope = deletion.reviews, deletion.scope
        self._binding, self._transaction = deletion._binding, deletion._transaction
        self._verify = verify_evidence

    def _load(self, conn, where, params):
        row = conn.execute("SELECT "+",".join(_COLUMNS)+" FROM uai_persistence.meko_reconcile_reviews WHERE "+
                           _SCOPE+where, (*self._binding, *params)).fetchone()
        return dict(zip(_COLUMNS, row, strict=True)) if row else None

    def _terminal(self, conn, review_id):
        return any(conn.execute("SELECT 1 FROM uai_persistence."+table+" WHERE "+_SCOPE+" AND review_id=%s",
                                (*self._binding, review_id)).fetchone() for table in
                   ("meko_reconcile_revocations", "meko_reconcile_consumptions"))

    def _target(self, conn, row, kind, evidence):
        if not isinstance(evidence, ReconciliationEvidence):
            raise AccessDenied("verified evidence required")
        if kind == "deletion":
            if row["state"] not in ("deleting", "delete_uncertain") or not row["document_id"]:
                raise Conflict("reconciliation target changed")
            receipt = evidence.receipt
            if (not receipt or receipt.deleted is not True or
                    (receipt.operation, receipt.datapack, receipt.document_id) !=
                    (row["operation"], self.scope.datapack, row["document_id"])):
                raise AccessDenied("positive deletion receipt required")
            claim = self.deletion._claim_row(conn, row["operation"])
            if not claim or row["revision"] != claim[1]+(row["state"] == "delete_uncertain"):
                raise AccessDenied("original deletion claim unavailable")
            fence = conn.execute("SELECT claim_hash FROM uai_persistence.meko_sync_events WHERE "+
                                 _SCOPE+" AND operation=%s AND revision=%s",
                                 (*self._binding, row["operation"], claim[1])).fetchone()
            if not fence or not isinstance(fence[0], str) or not re.fullmatch(_HASH, fence[0]):
                raise AccessDenied("original deletion fence unavailable")
            snapshot = (row["state"], self.deletion._target_binding(row, row["revision"]), *claim, fence[0],
                        receipt.operation, receipt.datapack, receipt.document_id)
            retention = self.deletion._retention(conn)
        elif kind == "collision":
            if row["state"] != "collision" or evidence.receipt is not None:
                raise Conflict("collision target changed")
            rows = self.journal._operations(conn)
            if any(r["state"] in ("exporting", "uncertain", "deleting", "delete_uncertain", "collision_retired")
                   for r in rows):
                raise Conflict("isolated collision retirement unavailable")
            collisions = conn.execute("SELECT operation,owner_operation,document_id FROM uai_persistence.meko_sync_collisions WHERE "+
                                      _SCOPE+" ORDER BY operation", self._binding).fetchall()
            by_id = {r["operation"]: r for r in rows}
            covered = set()
            for op, owner, doc in collisions:
                if (op not in by_id or owner not in by_id or by_id[op]["state"] != "collision"
                        or by_id[owner]["state"] not in ("collision", "deleted")
                        or by_id[owner]["document_id"] != doc or by_id[op]["document_id"] is not None):
                    raise AccessDenied("invalid collision history")
                covered.update((op, owner))
            if not collisions or any(r["operation"] not in covered for r in rows if r["state"] == "collision"):
                raise AccessDenied("collision evidence unavailable")
            snapshot = (tuple((r["operation"], r["state"], r["revision"], r["document_id"],
                               r["payload_hash"]) for r in rows), tuple(tuple(c) for c in collisions))
            retention = 0  # retirement does not destroy data, even under hold
        else:
            raise ValueError("unsupported reconciliation kind")
        try:
            verified = self._verify(self.scope, kind, snapshot, evidence)
        except Exception:
            verified = False
        if verified is not True:
            raise AccessDenied("independent reconciliation evidence unavailable")
        return _hash(_json([self.scope.binding, kind, row["operation"], row["revision"], snapshot,
                            evidence.fence_hash, evidence.outcome_hash])), retention

    @staticmethod
    def _preview_binding(binding, retention, pins):
        return _hash(_json([binding, retention, pins]))

    def preview(self, principal, operation, *, kind, evidence):
        """Read-only verified evidence metadata, including current hold pin."""
        with self._transaction(read_only=True) as conn:
            pins = self.reviews._pins(conn, principal)
            row = self.journal._read(conn, operation)
            binding, retention = self._target(conn, row, kind, evidence)
            return {"operation": operation, "state": row["state"], "revision": row["revision"],
                    "evidence_binding": self._preview_binding(binding, retention, pins)}

    def review(self, principal, operation, *, kind, expected_revision, evidence, request_key, consent,
               expected_preview_binding=None):
        if consent is not True:
            raise AccessDenied("explicit reconciliation consent required")
        _identifier(request_key, "request key")
        with self._transaction(read_only=False) as conn:
            pins = self.reviews._pins(conn, principal)
            row = self.journal._read(conn, operation)
            if type(expected_revision) is not int or row["revision"] != expected_revision:
                raise Conflict("reconciliation target changed")
            binding, retention = self._target(conn, row, kind, evidence)
            if (expected_preview_binding is not None and
                    expected_preview_binding != self._preview_binding(binding, retention, pins)):
                raise Conflict("reconciliation evidence preview changed")
            request_hash = _hash(_json([request_key]))
            prior = self._load(conn, " AND reviewer=%s AND request_hash=%s", (principal.user_id, request_hash))
            if prior:
                if (prior["binding"] != binding or prior["retention_revision"] != retention
                        or tuple(prior[k] for k in _COLUMNS[7:]) != pins or self._terminal(conn, prior["review_id"])):
                    raise Conflict("reconciliation review changed")
                return prior["review_id"]
            review_id = str(uuid4())
            conn.execute("INSERT INTO uai_persistence.meko_reconcile_reviews VALUES ("+",".join(["%s"]*16)+")",
                         (*self._binding, review_id, principal.user_id, request_hash, operation,
                          expected_revision, kind, binding, retention, *pins))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.review.reconcile", review_id, 1)
            return review_id

    def revoke(self, principal, review_id):
        _identifier(review_id, "review ID")
        with self._transaction(read_only=False) as conn:
            self.reviews._reviewer(conn, principal)
            review = self._load(conn, " AND review_id=%s", (review_id,))
            if not review or self._terminal(conn, review_id):
                raise Conflict("reconciliation review unavailable")
            conn.execute("INSERT INTO uai_persistence.meko_reconcile_revocations VALUES (%s,%s,%s,%s,%s,%s)",
                         (*self._binding, review_id, principal.user_id))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.review.reconcile_revoked", review_id, 2)

    def reconcile(self, principal, review_id, evidence):
        _identifier(review_id, "review ID")
        with self._transaction(read_only=False) as conn:
            self.journal._worker(conn, principal)
            review = self._load(conn, " AND review_id=%s", (review_id,))
            if not review or self._terminal(conn, review_id):
                raise Conflict("reconciliation review unavailable")
            row = self.journal._read(conn, review["operation"])
            if row["revision"] != review["target_revision"]:
                raise Conflict("reconciliation target changed")
            if self.reviews._pins(conn, Principal(self.scope.tenant, review["reviewer"])) != tuple(review[k] for k in _COLUMNS[7:]):
                raise AccessDenied("reconciliation authority changed")
            if self._target(conn, row, review["kind"], evidence) != (review["binding"], review["retention_revision"]):
                raise AccessDenied("reconciliation evidence changed")
            revision = row["revision"]+1
            if review["kind"] == "deletion":
                self.journal._append(conn, row["operation"], "deleted", revision)
                conn.execute("INSERT INTO uai_persistence.meko_delete_receipts VALUES (%s,%s,%s,%s,%s,%s,%s)",
                             (*self._binding, row["operation"], revision, evidence.outcome_hash))
            else:
                for item in self.journal._operations(conn):
                    if item["state"] == "collision":
                        self.journal._append(conn, item["operation"], "collision_retired", item["revision"]+1)
            conn.execute("INSERT INTO uai_persistence.meko_reconcile_consumptions VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         (*self._binding, review_id, row["operation"], revision))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.reconcile.consumed", review_id, 2)
            return self.journal._public(self.journal._read(conn, row["operation"]))
