"""Trusted local native review authority for the optional Meko journal.

No HTTP/MCP tool or automatic approval. Callers must establish the human
Principal outside this module; native grants are rechecked on every decision.
"""
from uuid import uuid4

from .context_store import AccessDenied, Conflict, Principal, _identifier
from .content_policy import check_content
from .knowledge_store import KnowledgeStore
from .meko_sync import ExportScope, MekoSync, _export_envelope, _hash, _json, _INTERRUPTED


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meko_native_reviews (
    review_id TEXT PRIMARY KEY,
    scope_binding TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('export','delete')),
    reviewer TEXT NOT NULL,
    target_binding TEXT NOT NULL,
    journal_revision INTEGER,
    retention_revision INTEGER,
    approver_revision INTEGER NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    revision INTEGER NOT NULL CHECK(revision>=1)
);
CREATE TABLE IF NOT EXISTS meko_native_recovery_reviews (
    review_id TEXT PRIMARY KEY,
    scope_binding TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    target_binding TEXT NOT NULL,
    approver_revision INTEGER NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    revision INTEGER NOT NULL CHECK(revision>=1)
)
"""


class NativeMekoReview:
    """Opt-in SQLite review records; never creates credentials or grants."""

    def __init__(self, kb, scope):
        if not isinstance(kb, KnowledgeStore) or not isinstance(scope, ExportScope):
            raise TypeError("native knowledge store and trusted scope required")
        self.kb, self.scope = kb, scope
        self.key = (scope.tenant, scope.project, scope.namespace)
        with kb.store._connect() as db:
            db.executescript(_SCHEMA)

    def _reviewer(self, db, principal):
        s = self.scope
        if not s.enabled or not isinstance(principal, Principal) or principal.tenant_id != s.tenant:
            raise AccessDenied("Meko review unavailable")
        _, ns = self.kb._reviewer(db, principal, s.project, s.namespace, s.worker)
        if ns["classification"] != 0:
            raise AccessDenied("public shared namespace required")
        row = db.execute("""SELECT revision FROM knowledge_approvers WHERE tenant_id=?
            AND project_id=? AND target_namespace=? AND principal_id=? AND enabled=1""",
                         (*self.key, principal.user_id)).fetchone()
        return row["revision"]

    def _native_export(self, db, knowledge_id, principal):
        _identifier(knowledge_id, "promotion")
        s = self.scope
        worker = Principal(s.tenant, s.worker)
        self.kb._authorize(db, worker, s.project, s.namespace)
        if self.kb._subject(db, s.tenant, s.project, s.worker)["subject_type"] != "service":
            raise AccessDenied("dedicated service worker required")
        record = self.kb._promoted_record(db, worker, s.project, self.key, knowledge_id)
        # The reviewer must also have current rights to the public promotion.
        reviewed = self.kb._promoted_record(db, principal, s.project, self.key, knowledge_id)
        if not record or record != reviewed or record["classification"] != "public":
            raise AccessDenied("approved public promotion unavailable")
        title, content = record["title"], record["content"]
        check_content(title, content, personal_data=True)
        self.kb.store._check_content(db, principal, s.project, title, content)
        digest, binding = record["content_hash"], record["promotion_binding"]
        operation, payload, digest, binding = _export_envelope(
            s, knowledge_id, title, content, digest, binding)
        return dict(operation=operation, knowledge_id=knowledge_id, content_hash=digest,
                    promotion_binding=binding, payload_hash=_hash(payload))

    @staticmethod
    def _binding(kind, row):
        fields = ("operation", "knowledge_id", "content_hash", "promotion_binding", "payload_hash")
        values = [row[name] for name in fields]
        if kind == "delete":
            values.append(row["document_id"])
        return _hash(_json(values))

    def preview_export(self, principal, knowledge_id):
        """Return metadata to pin the exact approved bytes before human consent."""
        with self.kb.store._connect() as db:
            db.execute("BEGIN")
            self._reviewer(db, principal)
            return self._native_export(db, knowledge_id, principal)

    def _insert(self, db, principal, kind, row, approver_revision, journal_revision=None, retention_revision=None):
        review_id = str(uuid4())
        db.execute("INSERT INTO meko_native_reviews VALUES (?,?,?,?,?,?,?,?,1,1)",
                   (review_id, self.scope.binding, kind, principal.user_id,
                    self._binding(kind, row), journal_revision, retention_revision, approver_revision))
        self.kb._audit(db, self.key, principal.user_id, "meko.review." + kind, review_id, 1)
        return review_id

    def review_export(self, principal, knowledge_id, *, expected_payload_hash, consent):
        """Persist a separate, explicit human egress review after inspecting native content."""
        if consent is not True:
            raise AccessDenied("explicit export consent required")
        with self.kb.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            grant = self._reviewer(db, principal)
            row = self._native_export(db, knowledge_id, principal)
            if row["payload_hash"] != expected_payload_hash:
                raise Conflict("export preview changed")
            return self._insert(db, principal, "export", row, grant)

    def _retention(self, db):
        row = db.execute("""SELECT hold,revision,archived_at FROM project_retention
            WHERE tenant_id=? AND project_id=?""", self.key[:2]).fetchone()
        if row is None or row["hold"] or row["archived_at"] is not None:
            raise AccessDenied("explicit unheld retention policy required")
        return row["revision"]

    def review_delete(self, principal, sync, operation, *, expected_revision, expected_document_id, consent):
        """Review removal of the exact external copy, not native-source purge."""
        if consent is not True or not isinstance(sync, MekoSync) or sync.scope != self.scope or sync._store is not self.kb:
            raise AccessDenied("trusted journal and explicit delete consent required")
        # Read the journal before opening the native write transaction; callbacks
        # can take the opposite lock order. Recheck exact row at actual dispatch.
        row = sync.status(operation)
        if (row["state"] != "quarantined" or not row["document_id"]
                or type(expected_revision) is not int or row["revision"] != expected_revision
                or row["document_id"] != expected_document_id):
            raise Conflict("deletion preview changed")
        with self.kb.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            grant = self._reviewer(db, principal)
            retention = self._retention(db)
            return self._insert(db, principal, "delete", row, grant, expected_revision, retention)

    @staticmethod
    def _recovery_binding(row):
        fields = ("worker_fence_binding", "operation", "knowledge_id", "content_hash",
                  "promotion_binding", "payload_hash", "reviewer", "review_id",
                  "state", "revision", "document_id", "delete_reviewer", "delete_review_id")
        return _hash(_json([row[name] for name in fields]))

    def review_recovery(self, principal, sync, operation, *, expected_revision, expected_state, consent):
        """Approve a local state repair only while the managed worker lock is free."""
        if (consent is not True or not isinstance(sync, MekoSync) or sync.scope != self.scope
                or sync._store is not self.kb):
            raise AccessDenied("trusted journal and explicit recovery consent required")
        # No native transaction is open while acquiring the journal fence.
        # Keep the lock through issuance so a live managed worker cannot race.
        with sync._worker_fence(require=True) as binding:
            row = sync.status(operation)
            if (expected_state not in _INTERRUPTED or row["state"] != expected_state
                    or type(expected_revision) is not int or row["revision"] != expected_revision):
                raise Conflict("recovery preview changed")
            row["worker_fence_binding"] = binding
            with self.kb.store._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                grant = self._reviewer(db, principal)
                review_id = str(uuid4())
                db.execute("INSERT INTO meko_native_recovery_reviews VALUES (?,?,?,?,?,1,1)",
                           (review_id, self.scope.binding, principal.user_id,
                            self._recovery_binding(row), grant))
                self.kb._audit(db, self.key, principal.user_id, "meko.review.recovery", review_id, 1)
                return review_id

    def authorize_recovery(self, scope, row):
        """Only invoked for the exact managed journal state under its worker fence."""
        try:
            if scope != self.scope or row["state"] not in _INTERRUPTED:
                return False
            reviewer = row["recovery_reviewer"]
            with self.kb.store._connect() as db:
                db.execute("BEGIN")
                review = db.execute("""SELECT * FROM meko_native_recovery_reviews
                    WHERE review_id=? AND scope_binding=? AND reviewer=? AND active=1""",
                    (row["recovery_review_id"], scope.binding, reviewer)).fetchone()
                return bool(review and review["target_binding"] == self._recovery_binding(row)
                            and self._reviewer(db, Principal(scope.tenant, reviewer)) == review["approver_revision"])
        except Exception:
            return False

    def revoke_recovery(self, principal, review_id, *, expected_revision):
        """Revoke independently reviewed local recovery authorization."""
        _identifier(review_id, "recovery review")
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("positive review revision required")
        with self.kb.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._reviewer(db, principal)
            result = db.execute("""UPDATE meko_native_recovery_reviews SET active=0,revision=revision+1
                WHERE review_id=? AND scope_binding=? AND active=1 AND revision=?""",
                (review_id, self.scope.binding, expected_revision))
            if result.rowcount != 1:
                raise Conflict("recovery review changed or unavailable")
            self.kb._audit(db, self.key, principal.user_id, "meko.review.recovery_revoked",
                           review_id, expected_revision+1)

    def revoke(self, principal, review_id, *, expected_revision):
        """Independent current native reviewer can revoke a scope-bound review."""
        _identifier(review_id, "review")
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("positive review revision required")
        with self.kb.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._reviewer(db, principal)
            result = db.execute("""UPDATE meko_native_reviews SET active=0,revision=revision+1
                WHERE review_id=? AND scope_binding=? AND active=1 AND revision=?""",
                                (review_id, self.scope.binding, expected_revision))
            if result.rowcount != 1:
                raise Conflict("review changed or unavailable")
            self.kb._audit(db, self.key, principal.user_id, "meko.review.revoked", review_id, expected_revision+1)

    def _authorize_in(self, db, scope, row, kind):
        """Evaluate exact native review in a caller-owned native transaction."""
        if scope != self.scope:
            return False
        prefix = "" if kind == "export" else "delete_"
        reviewer = row[prefix + "reviewer"]
        review_id = row[prefix + "review_id"]
        principal = Principal(scope.tenant, reviewer)
        review = db.execute("""SELECT * FROM meko_native_reviews WHERE review_id=?
            AND scope_binding=? AND kind=? AND reviewer=? AND active=1""",
                            (review_id, scope.binding, kind, reviewer)).fetchone()
        if not review or review["target_binding"] != self._binding(kind, row):
            return False
        if self._reviewer(db, principal) != review["approver_revision"]:
            return False
        if kind == "export":
            current = self._native_export(db, row["knowledge_id"], principal)
            return self._binding(kind, current) == review["target_binding"]
        revision = review["journal_revision"]
        return (self._retention(db) == review["retention_revision"]
                and ((row["state"], row["revision"]) in
                     (("quarantined", revision), ("deleting", revision+1))))

    def _authorize(self, scope, row, kind):
        if scope != self.scope:
            return False
        with self.kb.store._connect() as db:
            db.execute("BEGIN")
            return self._authorize_in(db, scope, row, kind)

    def authorize_export(self, scope, row):
        try:
            return self._authorize(scope, row, "export")
        except Exception:
            return False

    def authorize_delete(self, scope, row):
        try:
            return self._authorize(scope, row, "delete")
        except Exception:
            return False
