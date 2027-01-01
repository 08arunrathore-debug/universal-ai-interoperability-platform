"""Isolated native retention quarantine and independently reviewed deletion.

No provider I/O, native purge, automatic retries or production activation.
"""
import re
import secrets
from uuid import uuid4

from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier
from .meko_sync import DeletedReceipt, _HASH, _hash, _json
from .postgres_knowledge_promotion import _audit_actor
from .postgres_meko_journal import PostgresMekoJournal, _BLOCKED
from .postgres_meko_review import _SCOPE

DELETE_SCHEMA = (
    """CREATE TABLE uai_persistence.meko_delete_reviews (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, reviewer TEXT COLLATE "C" NOT NULL,
        request_hash TEXT COLLATE "C" NOT NULL CHECK(request_hash ~ '^sha256:[a-f0-9]{64}$'),
        operation TEXT COLLATE "C" NOT NULL, target_revision BIGINT NOT NULL CHECK(target_revision BETWEEN 3 AND 5),
        target_binding TEXT COLLATE "C" NOT NULL CHECK(target_binding ~ '^sha256:[a-f0-9]{64}$'),
        retention_revision BIGINT NOT NULL CHECK(retention_revision>0),
        approver_revision BIGINT NOT NULL CHECK(approver_revision>0),
        reviewer_grant_revision BIGINT NOT NULL CHECK(reviewer_grant_revision>0),
        worker_grant_revision BIGINT NOT NULL CHECK(worker_grant_revision>0),
        namespace_revision BIGINT NOT NULL CHECK(namespace_revision>0),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,reviewer,request_hash),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,target_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
    """CREATE TABLE uai_persistence.meko_delete_revocations (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, actor TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_delete_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id)
    )""",
    """CREATE TABLE uai_persistence.meko_delete_claims (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL, review_id TEXT COLLATE "C" NOT NULL,
        claim_revision BIGINT NOT NULL CHECK(claim_revision BETWEEN 4 AND 6),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_delete_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,claim_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
    """CREATE TABLE uai_persistence.meko_delete_receipts (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL, result_revision BIGINT NOT NULL CHECK(result_revision BETWEEN 5 AND 7),
        evidence_hash TEXT COLLATE "C" NOT NULL CHECK(evidence_hash ~ '^sha256:[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation)
            REFERENCES uai_persistence.meko_delete_claims(tenant_id,project_id,namespace_id,scope_binding,operation),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation,result_revision)
            REFERENCES uai_persistence.meko_sync_events(tenant_id,project_id,namespace_id,scope_binding,operation,revision)
    )""",
)
_COLUMNS = ("review_id", "reviewer", "operation", "target_revision", "target_binding",
            "retention_revision", "approver_revision", "reviewer_grant_revision",
            "worker_grant_revision", "namespace_revision")


class PostgresMekoDeletion:
    """Trusted candidate; verifier checks independent positive deletion evidence.

    The local verifier must be bounded and side-effect-free. It is not a
    provider gateway, and a deletion claim alone never authorizes provider I/O.
    """
    def __init__(self, journal, *, verify_deleted):
        if not isinstance(journal, PostgresMekoJournal) or not callable(verify_deleted):
            raise TypeError("trusted journal and deletion evidence verifier required")
        self.journal, self.reviews, self.scope = journal, journal.reviews, journal.scope
        self._binding, self._transaction = journal._binding, journal._transaction
        self._verify = verify_deleted

    def _retention(self, conn):
        row = conn.execute("""SELECT hold,revision,archived_at FROM uai_persistence.project_retention
            WHERE tenant_id=%s AND project_id=%s""", self.journal.key[:2]).fetchone()
        if (not row or type(row[0]) is not int or row[0] != 0 or row[2] is not None
                or type(row[1]) is not int or row[1] < 1):
            raise AccessDenied("explicit unheld retention policy required")
        return row[1]

    def _load(self, conn, where, params):
        row = conn.execute("SELECT "+",".join(_COLUMNS)+" FROM uai_persistence.meko_delete_reviews WHERE "+
                           _SCOPE+where, (*self._binding, *params)).fetchone()
        return dict(zip(_COLUMNS, row, strict=True)) if row else None

    def _revoked(self, conn, review_id):
        return conn.execute("SELECT 1 FROM uai_persistence.meko_delete_revocations WHERE "+
                            _SCOPE+" AND review_id=%s", (*self._binding, review_id)).fetchone() is not None

    def _claim_row(self, conn, operation):
        return conn.execute("SELECT review_id,claim_revision FROM uai_persistence.meko_delete_claims WHERE "+
                            _SCOPE+" AND operation=%s", (*self._binding, operation)).fetchone()

    def _target_binding(self, row, revision):
        return _hash(_json([self.scope.binding, row["operation"], revision, row["document_id"],
                            row["knowledge_id"], row["payload_hash"], row["content_hash"],
                            row["promotion_binding"], row["reviewer"], row["review_id"]]))

    def sweep(self, principal, *, execute=False):
        """Bounded policy-denial quarantine, never infer remote effects."""
        if type(execute) is not bool:
            raise ValueError("explicit execute flag required")
        with self._transaction(read_only=not execute) as conn:
            self.reviews._reviewer(conn, principal)
            rows = self.journal._operations(conn)
            changed, items = 0, []
            try:
                self._retention(conn)
                unheld = True
            except AccessDenied:
                unheld = False
            for row in rows:
                state = row["state"]
                item = {k: row[k] for k in ("operation", "state", "revision")}
                if state in ("active", "queued"):
                    try:
                        allowed = self.reviews._authorize_in(conn, row)
                    except (AccessDenied, NotFound, IntegrityError, ContentRejected):
                        allowed = False
                    if allowed:
                        items.append({**item, "disposition": "current"})
                        continue
                    item["would_quarantine"] = True
                    if execute:
                        self.journal._append(conn, row["operation"], "quarantined", row["revision"]+1,
                                             actor=principal.user_id)
                        item.update(state="quarantined", revision=row["revision"]+1)
                        changed += 1
                    state = "quarantined"
                if state == "quarantined":
                    disposition = ("no_verified_document" if not row["document_id"] else
                                   "independent_delete_review_required" if unheld else "retention_policy_blocks_delete")
                elif state == "deleted":
                    disposition = "verified_deleted"
                else:
                    disposition = "manual_reconciliation_required"
                items.append({**item, "disposition": disposition})
            return {"executed": execute, "checked": len(items), "quarantined": changed, "items": items}

    def quarantine(self, principal, operation, *, expected_revision):
        with self._transaction(read_only=False) as conn:
            self.reviews._reviewer(conn, principal)
            row = self.journal._read(conn, operation)
            if (type(expected_revision) is not int or row["revision"] != expected_revision
                    or row["state"] not in ("queued", "active")):
                raise Conflict("quarantine target changed")
            self.journal._append(conn, operation, "quarantined", expected_revision+1,
                                 actor=principal.user_id)
            return self.journal._public(self.journal._read(conn, operation))

    def review(self, principal, operation, *, expected_revision, expected_document_id, request_key, consent):
        if consent is not True:
            raise AccessDenied("explicit deletion consent required")
        _identifier(request_key, "request key")
        _identifier(expected_document_id, "document")
        with self._transaction(read_only=False) as conn:
            pins = self.reviews._pins(conn, principal)
            retention = self._retention(conn)
            row = self.journal._read(conn, operation)
            if (type(expected_revision) is not int or row["revision"] != expected_revision
                    or row["state"] != "quarantined" or row["document_id"] != expected_document_id):
                raise Conflict("deletion target changed")
            binding = self._target_binding(row, expected_revision)
            request_hash = _hash(_json([request_key]))
            prior = self._load(conn, " AND reviewer=%s AND request_hash=%s",
                               (principal.user_id, request_hash))
            if prior:
                if (prior["target_binding"] != binding or prior["retention_revision"] != retention
                        or tuple(prior[k] for k in _COLUMNS[6:]) != pins or self._revoked(conn, prior["review_id"])):
                    raise Conflict("deletion review changed")
                return prior["review_id"]
            review_id = str(uuid4())
            conn.execute("INSERT INTO uai_persistence.meko_delete_reviews VALUES ("+",".join(["%s"]*15)+")",
                         (*self._binding, review_id, principal.user_id, request_hash, operation,
                          expected_revision, binding, retention, *pins))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.review.delete", review_id, 1)
            return review_id

    def revoke(self, principal, review_id):
        _identifier(review_id, "deletion review")
        with self._transaction(read_only=False) as conn:
            self.reviews._reviewer(conn, principal)
            review = self._load(conn, " AND review_id=%s", (review_id,))
            if not review or self._revoked(conn, review_id):
                raise Conflict("deletion review unavailable")
            row = self.journal._read(conn, review["operation"])
            if (row["state"] not in ("quarantined", "deleting")
                    or row["revision"] not in (review["target_revision"], review["target_revision"]+1)):
                raise Conflict("deletion target changed")
            conn.execute("INSERT INTO uai_persistence.meko_delete_revocations VALUES (%s,%s,%s,%s,%s,%s)",
                         (*self._binding, review_id, principal.user_id))
            _audit_actor(conn, self.journal.key, principal.user_id, "meko.review.delete_revoked", review_id, 2)

    def _authorize(self, conn, review, row):
        if (not review or self._revoked(conn, review["review_id"])
                or review["operation"] != row["operation"]
                or self._target_binding(row, review["target_revision"]) != review["target_binding"]
                or self._retention(conn) != review["retention_revision"]
                or self.reviews._pins(conn, Principal(self.scope.tenant, review["reviewer"]))
                != tuple(review[k] for k in _COLUMNS[6:])):
            raise AccessDenied("deletion authority changed")

    def claim(self, principal, review_id):
        if not self.scope.dispatch_enabled:
            raise AccessDenied("explicit claim opt-in required")
        _identifier(review_id, "deletion review")
        with self._transaction(read_only=False) as conn:
            self.journal._worker(conn, principal)
            review = self._load(conn, " AND review_id=%s", (review_id,))
            if not review:
                raise AccessDenied("deletion review unavailable")
            row = self.journal._read(conn, review["operation"])
            if (row["state"] != "quarantined" or row["revision"] != review["target_revision"]
                    or not row["document_id"] or self._claim_row(conn, row["operation"])
                    or any(r["state"] in _BLOCKED for r in self.journal._operations(conn))):
                raise Conflict("deletion claim unavailable")
            self._authorize(conn, review, row)
            token = secrets.token_hex(32)
            revision = row["revision"]+1
            self.journal._append(conn, row["operation"], "deleting", revision, claim_hash=_hash(token.encode()))
            conn.execute("INSERT INTO uai_persistence.meko_delete_claims VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         (*self._binding, row["operation"], review_id, revision))
        return token

    def _claimed(self, conn, principal, operation, claim):
        self.journal._worker(conn, principal)
        row = self.journal._read(conn, operation)
        claimed = self._claim_row(conn, operation)
        if (row["state"] != "deleting" or not claimed or claimed[1] != row["revision"]
                or not isinstance(claim, str) or not re.fullmatch(r"[a-f0-9]{64}", claim)
                or not secrets.compare_digest(row["claim_hash"], _hash(claim.encode()))):
            raise Conflict("deletion claim unavailable")
        return row, self._load(conn, " AND review_id=%s", (claimed[0],))

    def mark_uncertain(self, principal, operation, claim):
        with self._transaction(read_only=False) as conn:
            row, _ = self._claimed(conn, principal, operation, claim)
            self.journal._append(conn, operation, "delete_uncertain", row["revision"]+1)

    def accept_deleted(self, principal, operation, claim, receipt, *, evidence_hash):
        """Record independently verified positive deletion, not absence inference."""
        with self._transaction(read_only=False) as conn:
            row, review = self._claimed(conn, principal, operation, claim)
            self._authorize(conn, review, row)
            if (not isinstance(receipt, DeletedReceipt) or receipt.deleted is not True
                    or (receipt.operation, receipt.datapack, receipt.document_id)
                    != (operation, self.scope.datapack, row["document_id"])
                    or not isinstance(evidence_hash, str) or not re.fullmatch(_HASH, evidence_hash)):
                raise AccessDenied("unverified deletion receipt")
            try:
                verified = self._verify(self.scope, operation, row["claim_hash"], receipt, evidence_hash)
            except Exception:
                verified = False
            if verified is not True:
                raise AccessDenied("independent deletion evidence unavailable")
            revision = row["revision"]+1
            self.journal._append(conn, operation, "deleted", revision)
            conn.execute("INSERT INTO uai_persistence.meko_delete_receipts VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         (*self._binding, operation, revision, evidence_hash))
            return self.journal._public(self.journal._read(conn, operation))
